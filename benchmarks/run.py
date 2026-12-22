"""Build the release wheel and run the Criterion processes sequentially."""

import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from statistics import median


def statistics(times: list[float], iters: list[float]) -> tuple[float, float, int]:
    samples = [time / count for time, count in zip(times, iters, strict=True)]
    return median(samples), min(samples), len(samples)


def processes(group: str, threads: int) -> list[tuple[int, int, str]]:
    jobs: list[tuple[int, int, str]] = []
    if group in ("analyze", "all"):
        if threads != 1:
            jobs.append((200, 1, "pair"))
        jobs.append((200, threads, "full"))
    if group in ("scaling", "all"):
        jobs.extend(
            (size, threads, "public")
            for size in (25, 50, 100, 200, 400)
            if size != 200 or group == "scaling"
        )
    if group in ("report", "all"):
        # Inspect in a separate process: neither pypdf nor its allocations
        # should carry over into sampling.
        for size in (25, 500):
            jobs.extend([(size, threads, "inspect"), (size, threads, "report")])
    return jobs


def baseline(root: Path, name: str) -> Path:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name):
        raise ValueError("invalid baseline name")
    return root / "baselines" / name


def directory(root: Path, name: str | None) -> Path:
    root.mkdir(exist_ok=True, parents=True)
    if name is None:
        return Path(tempfile.mkdtemp(dir=root, prefix="run-"))
    path = baseline(root, name)
    path.mkdir(parents=True)
    return path


def change(case: str, current: float, previous: dict[str, float]) -> float | None:
    if case not in previous:
        return None
    return (current / previous[case] - 1) * 100


def output(*args: str | Path) -> str:
    return subprocess.check_output(args, text=True).strip()


def build(root: Path) -> tuple[Path, dict[str, str], str]:
    python = root / "env" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run(
        ["uv", "venv", "--python", sys.executable, python.parents[1]], check=True
    )
    requirements = root / "requirements.txt"
    subprocess.run(
        [
            "uv",
            "export",
            "--locked",
            "--no-emit-project",
            "--no-default-groups",
            "--group",
            "test",
            "--quiet",
            "--output-file",
            requirements,
        ],
        check=True,
    )
    install = ["uv", "pip", "install", "--python", str(python)]
    subprocess.run([*install, "--require-hashes", "-r", requirements], check=True)
    subprocess.run(
        [
            "maturin",
            "build",
            "--profile",
            "release",
            "--locked",
            "--interpreter",
            python,
            "--out",
            root,
        ],
        check=True,
    )
    (wheel,) = root.glob("*.whl")
    subprocess.run([*install, "--no-deps", wheel], check=True)

    # Cargo emits the hashed executable path. Don't guess it from old builds.
    messages = subprocess.check_output(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--features",
            "bench-report",
            "--bench",
            "analysis",
            "--message-format=json-render-diagnostics",
        ],
        env={**os.environ, "PYO3_PYTHON": str(python.resolve())},
        text=True,
    )
    (executable,) = (
        Path(item["executable"])
        for line in messages.splitlines()
        if (item := json.loads(line)).get("executable")
        and item["target"]["name"] == "analysis"
    )
    home, lib, packages, paths = json.loads(
        output(
            python,
            "-I",
            "-c",
            "import json,sys,sysconfig; print(json.dumps([sys.base_prefix, "
            "sysconfig.get_config_var('LIBDIR'), "
            "sysconfig.get_path('purelib'), sys.path]))",
        )
    )
    # Start with no inherited interpreter or dynamic library search paths.
    environment = {
        "PYTHONHOME": home,
        "PYTHONNOUSERSITE": "1",
        "BENCH_PATHS": json.dumps([*paths, str(Path(__file__).resolve().parent)]),
    }
    if os.name == "nt":
        environment.update(PATH=home, SYSTEMROOT=os.environ["SYSTEMROOT"])
    else:
        environment[
            "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
        ] = lib
    return executable, environment, packages


def metadata() -> dict[str, str]:
    packages = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))["package"]
    revision = output("git", "rev-parse", "HEAD")
    if output("git", "status", "--porcelain", "--untracked-files=no"):
        revision += "-dirty"
    cpu = platform.processor() or platform.machine()
    if sys.platform == "linux":
        cpu = next(
            (
                line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.startswith("model name")
            ),
            cpu,
        )
    return {
        "revision": revision,
        "cpu": cpu,
        "os": platform.platform(),
        "python": platform.python_version(),
        "rust": output("rustc", "-V"),
        "criterion": next(p["version"] for p in packages if p["name"] == "criterion"),
        "profile": "release",
    }


def check_workloads(path: Path, saved: Path) -> None:
    for counts in path.glob("counts-*.json"):
        other = saved / counts.name
        if other.exists() and json.loads(
            counts.read_text(encoding="utf-8")
        ) != json.loads(other.read_text(encoding="utf-8")):
            raise ValueError(f"different baseline workload: {counts.name}")


def summarize(path: Path, previous: dict[str, float]) -> None:
    medians: dict[str, float] = {}
    for file in sorted(path.glob("*/*/new/sample.json")):
        case = file.parents[1].relative_to(path).as_posix()
        sample = json.loads(file.read_text(encoding="utf-8"))
        middle, minimum, count = statistics(sample["times"], sample["iters"])
        estimates = json.loads(
            file.with_name("estimates.json").read_text(encoding="utf-8")
        )
        if count < 10 or not math.isclose(
            middle, estimates["median"]["point_estimate"]
        ):
            raise ValueError(f"invalid samples for {case}")
        medians[case] = middle
        delta = change(case, middle, previous)
        comparison = "" if delta is None else f" vs baseline {delta:+.2f}%"
        print(
            f"{case}: median {middle:.2f} ns, minimum {minimum:.2f} ns "
            f"per iteration ({count} samples){comparison}"
        )
    if not medians:
        raise ValueError("missing Criterion samples")
    (path / "medians.json").write_text(json.dumps(medians, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "group",
        choices=("analyze", "scaling", "report", "all"),
        nargs="?",
        default="all",
    )
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--save-baseline")
    options.add_argument("--baseline")
    args = parser.parse_args()
    root = Path("target/benchmarks").resolve()
    previous: dict[str, float] = {}
    if args.baseline is not None:
        previous = json.loads(
            (baseline(root, args.baseline) / "medians.json").read_text(encoding="utf-8")
        )
    path = directory(root, args.save_baseline)
    try:
        measure(root, path, args.group)
        if args.baseline is not None:
            check_workloads(path, baseline(root, args.baseline))
        summarize(path, previous)
    except BaseException:
        # Release only the name reserved by this invocation, also on Ctrl-C.
        if args.save_baseline is not None:
            shutil.rmtree(path)
        raise


def measure(root: Path, path: Path, group: str) -> None:
    info = metadata()
    print(path, info, flush=True)
    (path / "metadata.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    threads = (
        len(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else os.cpu_count() or 1
    )
    with tempfile.TemporaryDirectory(dir=root) as temporary:
        executable, environment, packages = build(Path(temporary))
        for size, count, mode in processes(group, threads):
            print(f"{size} services, {count} threads: {mode}", flush=True)
            subprocess.run(
                [executable, str(size), mode, path, packages],
                cwd=temporary,
                env={**environment, "RAYON_NUM_THREADS": str(count)},
                check=True,
            )


if __name__ == "__main__":
    main()

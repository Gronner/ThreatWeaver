"""Run the Python test suite against an installed wheel.

Usage: python scripts/test_wheel.py <wheel> --requirements <file> [-- pytest args]

The Python that runs this script is the one under test. The script creates a
fresh virtual environment from it (standard library `venv`, so it also works in
bare containers without uv), installs the pinned test dependencies with
`pip --require-hashes` and the wheel without dependencies, checks that
`threatweaver` is imported from the environment and not from the source tree,
and runs pytest from the root of the repository. Only `tests/`, `examples/` and the
resources the tests read come from the checkout, so the repository can be
mounted read-only: no bytecode and no pytest cache are written.

The requirements file comes from `uv export` (see `just test-wheel`). Needs
only the standard library.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def environment_python(environment: Path) -> Path:
    """The interpreter of a virtual environment (`Scripts` on Windows)."""
    if os.name == "nt":
        return environment / "Scripts" / "python.exe"
    return environment / "bin" / "python"


def run(
    command: list[str | Path],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> None:
    print("+", " ".join(str(part) for part in command), flush=True)
    subprocess.run([str(part) for part in command], check=True, cwd=cwd, env=env)


def imported_from(python: Path, environment: Path) -> Path:
    """Where `threatweaver` is imported from, seen from the repository root
    (the working directory of the tests). Fails if it isn't the environment."""
    output = subprocess.run(
        [
            str(python),
            "-c",
            "import threatweaver, threatweaver._core; print(threatweaver.__file__)",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        env=test_environment(),
    ).stdout.strip()
    location = Path(output).resolve()
    if not location.is_relative_to(environment.resolve()):
        raise SystemExit(
            f"threatweaver was imported from {location}, not from the test "
            f"environment {environment}"
        )
    return location


def test_environment() -> dict[str, str]:
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    # Nothing from the caller's environment may add the source tree.
    environment.pop("PYTHONPATH", None)
    return environment


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the Python test suite against an installed wheel.",
        usage="%(prog)s wheel --requirements FILE [-- pytest arguments]",
    )
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--requirements", type=Path, required=True)
    # Arguments for pytest only after `--`, so a glob that matches a second
    # wheel is an error instead of a pytest argument.
    arguments = sys.argv[1:] if arguments is None else arguments
    pytest_args: list[str] = []
    if "--" in arguments:
        separator = arguments.index("--")
        arguments, pytest_args = arguments[:separator], arguments[separator + 1 :]
    options = parser.parse_args(arguments)
    wheel: Path = options.wheel.resolve()
    if not wheel.is_file():
        raise SystemExit(f"no such wheel: {wheel}")

    work = Path(tempfile.mkdtemp(prefix="threatweaver-wheel-test-"))
    try:
        environment = work / "venv"
        run([sys.executable, "-m", "venv", environment])
        python = environment_python(environment)
        pip = [python, "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]
        run([*pip, "install", "--require-hashes", "-r", options.requirements])
        run([*pip, "install", "--no-deps", wheel])
        location = imported_from(python, environment)
        print(f"testing threatweaver from {location}", flush=True)
        run(
            [
                python,
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                *pytest_args,
            ],
            cwd=ROOT,
            env=test_environment(),
        )
    except subprocess.CalledProcessError as error:
        return error.returncode or 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

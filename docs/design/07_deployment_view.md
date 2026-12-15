# 7. Deployment View

<!-- arc42: The technical infrastructure used to execute the system and the mapping of building blocks to it. -->

## 7.1 Infrastructure Level 1

ThreatWeaver is a library. It runs in the user's Python interpreter on a
developer machine or a CI runner. There are no servers or services.

```text
┌───────────── CI (build) ─────────────┐        ┌──────── package index ─────────┐
│ maturin build matrix (abi3, cp312)   │ wheels │ threatweaver-<ver>-cp312-abi3- │
│ Linux x86_64, aarch64:               │───────▶│   <platform>.whl               │
│   manylinux_2_28, musllinux_1_2      │        │ threatweaver-<ver>.tar.gz      │
│ macOS arm64 (x86_64 optional)        │        └────────────────────────────────┘
│ Windows x86_64 (arm64 optional)      │
│ source distribution                  │
└──────────────────────────────────────┘
                                                                 │ pip / uv install
                                                                 ▼
                                        ┌──────── developer machine or CI runner ────────┐
                                        │ Python ≥ 3.12 interpreter                      │
                                        │  ├─ threatweaver (Python front end)            │
                                        │  └─ threatweaver._core (native, incl. Typst,   │
                                        │     diagraph WASM, fonts, default template)    │
                                        │ user repository: model.py, assessment, rules   │
                                        │ output: report.pdf, results.json               │
                                        └────────────────────────────────────────────────┘
```

| Node | Mapped building blocks | Notes |
|------|------------------------|-------|
| CI build | The whole code base | Builds and tests abi3 wheels and a source distribution for the platform matrix below. The CI system is still to be decided. |
| Package index | Wheels | Publishing target (e.g. PyPI) still to be decided. |
| User environment | Python front end, native core, bundled resources | Works offline. Needs no system dependencies. |

### Platform matrix

([ADR-0025](../adr/0025-wheel-platform-matrix.md))

| Platform | Architecture | Wheel tag | Priority |
|----------|--------------|-----------|----------|
| Linux (glibc 2.28+, e.g. RHEL 8+, Debian 10+, Ubuntu 20.04+) | x86_64, aarch64 | `manylinux_2_28` | Must |
| Linux (musl, e.g. Alpine) | x86_64, aarch64 | `musllinux_1_2` | Must |
| macOS | arm64 | `macosx_11_0_arm64` or newer (minimum: the oldest macOS release that still receives security updates from Apple when the version is released) | Must |
| Windows | x86_64 | `win_amd64` | Must |
| Windows | arm64 | `win_arm64` | Should |
| macOS | x86_64 | `macosx_*_x86_64` | Could |
| Any other | — | source distribution (needs a Rust toolchain) | Should |

All wheels are abi3 wheels (`cp312-abi3`), so the matrix varies by platform
only. Free-threaded CPython builds would need separate wheels (see the
[roadmap](../roadmap.md)).

## 7.2 Infrastructure Level 2

> *Not yet documented.* Will describe the wheel layout (native module, package
> data, bundled Typst packages and fonts) and the CI pipeline in detail once
> they're implemented.

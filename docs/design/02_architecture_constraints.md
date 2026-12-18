# 2. Architecture Constraints

<!-- arc42: Any requirement that constrains software architects in their freedom of design and implementation decisions. -->

## 2.1 Technical Constraints

| Constraint | Background |
|------------|------------|
| Users write models, rules and assessments in Python. | Users need only one language ([ADR-0002](../adr/0002-python-modeling-front-end-with-rust-core.md)). |
| Python 3.12 is the minimum supported version. | Users in conservative industries can adopt it, and it is supported by the Python core team until October 2028 ([ADR-0015](../adr/0015-python-3-12-and-abi3-wheels.md)). |
| The core (validation, rule evaluation, rating, checks, reporting) is implemented in Rust and bound to Python with PyO3. | Performance, strong typing and the main developers' experience ([ADR-0002](../adr/0002-python-modeling-front-end-with-rust-core.md)). |
| ThreatWeaver is distributed as prebuilt wheels built with maturin in CI, for Linux, macOS and Windows on x86_64 and aarch64 (see the [platform matrix](07_deployment_view.md#platform-matrix)). | Users must not need a Rust toolchain ([ADR-0025](../adr/0025-wheel-platform-matrix.md)). |
| Reports are PDFs produced by an embedded Typst compiler. Graphs are laid out with Graphviz, compiled to WebAssembly (diagraph Typst package). | No system dependencies and no network access at report time ([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md)). |
| Rules, rating schemes and other extensions must not require Python callbacks in the hot path. | Allows evaluation in Rust in parallel without holding the Python interpreter lock ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)). |

## 2.2 Organizational Constraints

| Constraint | Background |
|------------|------------|
| License: Apache License 2.0. | Least friction for contributors and adopters ([ADR-0016](../adr/0016-apache-2-0-license.md)). |
| Contributions to the core require Rust. | Accepted in exchange for performance and type safety. |
| The repository is a Git repository. Contributors may use any Git-compatible version control tool. | Contributors keep their own tools. |
| Development happens on branches. A branch is merged into `main` only after it has been reviewed and tested. | Keeps `main` in a reviewed, working state. |
| Bundled third-party components (Typst, diagraph, Graphviz, fonts) must have licenses compatible with Apache-2.0 and redistribution, and must be listed in the license notices. | Graphviz is licensed under EPL-2.0. |

## 2.3 Conventions

| Convention | Background |
|------------|------------|
| Documentation is written in Markdown. | Readable in the repository and on code hosting platforms. |
| Architecture documentation follows arc42. | A well-known structure. |
| Architecture decisions are recorded as ADRs using Michael Nygard's template in [`docs/adr`](../adr/README.md). | Decisions and their rationale stay traceable. |
| Stakeholder requirements have stable IDs (`SR-<AREA>-<NN>`). | Design artifacts and tests can be traced to requirements. |

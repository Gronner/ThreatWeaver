# Contributing to ThreatWeaver

Bug reports, fixes and improvements are welcome. Small changes can go straight
into a pull request. Larger ones, such as a new feature or a change of the
public interface, start with an
[issue](https://github.com/Gronner/ThreatWeaver/issues), so that the design is
clear before the work is done.

Report a vulnerability as described in [SECURITY.md](SECURITY.md), never in a
public issue.

## Tools

ThreatWeaver is a mixed Python and Rust project, built with
[maturin](https://www.maturin.rs). You need:

- a stable [Rust toolchain](https://rustup.rs) with clippy and rustfmt;
- [uv](https://docs.astral.sh/uv/getting-started/installation/), which also
  installs Python 3.12 or newer if you have none;
- [just](https://just.systems/man/en/), which runs the recipes in the
  [justfile](justfile). They need bash.

Some recipes need another tool. CI uses these versions:

| Tool | Version | Needed by |
|------|---------|-----------|
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | 0.22.3 | `just audit`, `just ci` |
| [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) | 0.5.10 | `just sbom`, `just ci` |
| [cargo-about](https://github.com/EmbarkStudios/cargo-about) | 0.9.3 | `just notices`, `just notices-check`, `just ci` |

```sh
cargo install --locked cargo-deny@0.22.3 cargo-cyclonedx@0.5.10
cargo install --locked cargo-about@0.9.3 --features cli
```

The recipes for the SBOM and the notices also call the `python3` of your system,
which has to be 3.12 or newer.

## Setup

```sh
git clone https://github.com/Gronner/ThreatWeaver.git
cd ThreatWeaver
just setup
just test
```

`just setup` creates the environment `.venv` with the development tools and
builds the native module. The first build compiles all Rust dependencies and
takes a few minutes.

## Commands

CI runs the same recipes. `just` without arguments lists all of them.

| Command | Purpose |
|---------|---------|
| `just setup` | Install the development environment and build the native module |
| `just fmt` | Format the code and apply the automatic fixes of ruff |
| `just lint` | Check the format, the Rust and Python code, the types and the workflows |
| `just test` | Run the Rust tests, build the native module again and run the Python tests |
| `just audit` | Check the dependencies for vulnerabilities and licenses |
| `just sbom` | Write the SBOM to `sbom.json` |
| `just notices` | Write `THIRD-PARTY-LICENSES.md` again |
| `just docs` | Build the documentation site into `target/docs/html/` |
| `just ci` | Run the lints, the tests, the audit, the SBOM, the check of the notices and the documentation |

[AGENTS.md](AGENTS.md) has the details, the conventions for code, tests and
documents, and the known pitfalls. It is written for people and for coding
agents.

## Design

- The [architecture documentation](docs/design/README.md) says how ThreatWeaver
  works. A change of the behavior updates it.
- The [architecture decision records](docs/adr/README.md) say why. A new
  decision needs a new record.
- The [deployment view](docs/design/07_deployment_view.md) says how wheels are
  built, tested and released.
- The [internal API](https://gronner.github.io/ThreatWeaver/latest/internal/)
  leads from a task to the module, and documents the Rust core and the internal
  Python modules.
- The [roadmap](docs/roadmap.md) says what comes next and what was postponed.

## Pull requests

Before you open one:

- Run `just lint` and `just test`.
- After a change of the dependencies, also run `just notices`, commit the
  result, and run `just ci`.
- Add tests for what you changed, and update the documentation.

You may use AI tools. Review what they write before you submit it: you have to
understand it, answer questions about it and be allowed to contribute it.

A pull request is merged when its checks pass, it is approved, all conversations
are resolved and its branch is up to date with `main`. Rebase the branch for
that, and don't merge `main` into it.

## Commits

Pull requests are merged with a rebase. Each commit lands on `main` with its
message, so each one should be a complete change that passes the tests.

- **Sign your commits.** `main` only accepts
  [signed ones](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
- **Follow
  [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)**, e.g.
  `fix(report): keep long names inside their cell`. The types are `feat`, `fix`,
  `perf`, `docs`, `refactor`, `test`, `build`, `ci`, `chore` and `revert`. The
  changelog is generated from the subjects, so write them for its readers. Don't
  edit `CHANGELOG.md`.
- **Mark a breaking change** with a `!` and a footer that says how to migrate.
  The [stability policy](docs/design/08_14_stability.md) says what is breaking.

  ```text
  feat(rules)!: rename the parameter `when` of `Rule`

  BREAKING CHANGE: Write `Rule(condition=...)` for `Rule(when=...)`. The
  meaning of the condition stays the same.
  ```

  The text of the footer is in the changelog, too. No line of it may start with
  a word and a colon, such as `instead: ...`. That begins a new footer, and the
  rest of the text is lost.

## License

ThreatWeaver is licensed under the [Apache License 2.0](LICENSE). As section 5
of the license says, your contributions are under the same license, unless you
explicitly state otherwise.

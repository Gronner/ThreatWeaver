# 27. Releases on PyPI with trusted publishing

Date: 2026-12-19

## Status

Accepted

## Context

ADR-0025 left the publishing target open. Users install Python packages from
PyPI with pip or uv, so a release that isn't on PyPI doesn't meet SR-DIST-01.
PyPI supports trusted publishing: a GitHub Actions job proves its identity with
an OpenID Connect token, so no API token has to be stored as a secret. The
official upload action then also creates PEP 740 attestations. GitHub can
attest the build provenance of release assets as well.

The package version is `dynamic` in `pyproject.toml`: maturin reads it from
`Cargo.toml`. Cargo versions are SemVer, Python versions follow PEP 440.
maturin converts SemVer pre-releases (`0.1.0-rc.1` becomes `0.1.0rc1`,
`-alpha.N` becomes `aN`, `-beta.N` becomes `bN`). Other pre-release names, such
as the M0 tag `0.0.1-m0`, have no PEP 440 form.

The SBOM workflow already names the Dependency-Track version of a release after
its tag. The commit messages follow Conventional Commits.

PyPI refuses new project names that are too similar to existing ones, ignoring
case and the separators `-`, `_` and `.`. The project `threat-weaver` (an
attack graph tool) exists, so `threatweaver` can't be registered.

## Decision

We will publish releases to PyPI with trusted publishing, from a GitHub
environment `pypi` that needs the maintainer's approval. A manual run of the
release workflow can publish to TestPyPI instead (environment `testpypi`), or
publish nothing (dry run, the default).

- The distribution name is `ThreatWeaverLib` (`pip install threatweaverlib`;
  file names carry it as `threatweaverlib`). The import package stays
  `threatweaver`, and so does the name of the project everywhere else.
- The version lives in `Cargo.toml` (and `Cargo.lock`). The maintainer bumps it
  in a reviewed change. A release tag is exactly that version, without a `v`
  prefix (`0.1.0`, `0.1.0-rc.1`). Pre-releases use `-alpha.N`, `-beta.N` or
  `-rc.N`. The release workflow fails unless the tag, `Cargo.toml` and the
  version in the names of all built files agree.
- Pushing the tag starts the release workflow. It runs the audit and the notices
  check, builds and tests every wheel and the source distribution, generates the
  SBOM of the release, writes `SHA256SUMS` and attests the build provenance of
  all files. It creates a draft GitHub release with these files attached, waits
  for approval, uploads the wheels and the source distribution to PyPI (with
  PEP 740 attestations) and uploads the SBOM to Dependency-Track as the version
  named after the tag. The maintainer publishes the GitHub release.
- `CHANGELOG.md` is generated from the Conventional Commits with git-cliff
  (`just changelog <version>`) before the version bump is reviewed. The release
  notes are its section of the release. A section covers everything since the
  last final version. Tags of pre-releases don't start a section, so
  `CHANGELOG.md` lists at most the newest pre-release, until the next version
  replaces it.
- Publishing jobs run only for tags of this repository, never for pull
  requests or forks.

## Consequences

- No publishing secret exists. The trusted publishers on PyPI and TestPyPI name
  the project `ThreatWeaverLib`, the repository, the workflow file
  `release.yaml` and the environment, so renaming any of them requires
  updating them. A project name that doesn't match the package metadata fails
  the upload ("Non-user identities cannot create new projects").
- Users install a package whose name differs from the one they import, as with
  Pillow and `PIL`. The README and the user guide say so.
- Every file on PyPI and on the GitHub release can be traced to the workflow run
  that built it. The SBOM uploaded to Dependency-Track is the same file that is
  attached to the release.
- The Dependency-Track version of a pre-release is its tag (`0.1.0-rc.1`), the
  PyPI version its PEP 440 form (`0.1.0rc1`). Final releases have the same
  version in both.
- Tags like `0.0.1-m0` can't be published. Milestone tags that aren't releases
  stay possible, since the release workflow only runs for tags that look like a
  version.
- A dry run builds and tests everything a release would, so the expensive part
  of a release is tried before a tag exists.
- The changelog depends on good commit messages. Commits that don't follow
  Conventional Commits are left out of it.

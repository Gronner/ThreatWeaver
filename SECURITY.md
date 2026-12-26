# Security Policy

## Reporting a vulnerability

Report a vulnerability in private, with
[GitHub's form](https://github.com/Gronner/ThreatWeaver/security/advisories/new).
It needs a GitHub account. Never open a public issue for it.

A report should have:

- the version of ThreatWeaver and of Python;
- the platform (operating system and architecture);
- a minimal model or report template that shows the problem;
- the impact: what an attacker can do, and what they need for it.

## Handling of reports

You get an answer within 14 days. This is a goal and not a guarantee.

A confirmed vulnerability is fixed in a new version and published in a security
advisory. The advisory credits you if you want. Please keep the vulnerability
private until then.

## Supported versions

Only the newest version gets fixes. There are no fixes for older versions, so
the fix can come with a minor or a major version. The
[stability policy](docs/design/08_14_stability.md#fixes) has the details.

## Scope

Models, rules, profiles and report templates are code. Only run those that you
trust:

- **Models, rules and profiles** are Python. They can do everything that the
  user who runs them can do.
- **Report templates** are Typst code that runs during report generation. They
  can make it hang or run out of memory, for example with a crafted citation
  style.

What such code can do is no vulnerability in ThreatWeaver by itself. These are
vulnerabilities:

- **Untrusted text in a trusted model** does more than appear as text. Names,
  descriptions and rationales can come from other sources, such as a ticket.
  They must never run as code in a rule or a report. The title and the
  description of a rule are templates and not such text.
- **A report template gets past its limits.** It can read only the report data,
  the files in its own directory and the packages that ThreatWeaver bundles. It
  has no access to the network.

Some dependencies are unmaintained or have known advisories. The
[dependency audit](docs/design/08_13_dependency_audit_and_sbom.md) lists them,
with the reasons for accepting them.

## Verifying a release

The release workflow attests which repository and workflow built the files.

- **Files on PyPI** have attestations that PyPI shows with each file. This
  command downloads a file and checks it:

  ```sh
  uvx pypi-attestations verify pypi \
      --repository https://github.com/Gronner/ThreatWeaver \
      pypi:threatweaverlib-<version>-cp312-abi3-<platform>.whl
  ```

- **Files of a [GitHub release](https://github.com/Gronner/ThreatWeaver/releases)**
  are the wheels, the source distribution, the SBOM, the documentation and
  `SHA256SUMS`. The [GitHub CLI](https://cli.github.com) checks a downloaded
  file:

  ```sh
  gh attestation verify <file> --repo Gronner/ThreatWeaver
  ```

`sbom-<version>.json` in the GitHub release is a CycloneDX SBOM. It lists the
Rust dependencies, the bundled fonts and the bundled Typst package. Each wheel
also contains an SBOM, but only of the Rust dependencies.

# 8.14 Stability

From 1.0 on, ThreatWeaver follows [Semantic Versioning](https://semver.org)
([ADR-0033](../adr/0033-stability-policy-from-1-0-on.md)). A major version may
break the public interface, a minor version adds to it, and a patch version only
fixes. Pre-releases promise nothing.

## Public interface

- **Python names** in the `__all__` of a module whose path has no underscore:
  `threatweaver` and its modules `analysis`, `assessment`, `errors`, `lints`,
  `model`, `profiles` (with `generic` and `simple`), `props`, `rating` (with
  `cvss31` and `cvss40`) and `rules`. The API reference lists them. A name is
  public under every path that exports it.
- **Their parameters, attributes and methods** that the API reference describes,
  and the operators of rule expressions (`&`, `|`, `~` and the comparisons).
- **IDs**: the format of element and threat IDs (8.3), the IDs of the built-in
  rules and profiles (8.7) and of the lints (8.8).
- **Rule templates**: the variables a title or a description can use (8.4).
- **Reports**: the arguments of `Analysis.report`, the report data and what the
  package of the default template exports (8.9).

Everything else is internal, in particular:

- modules with an underscore in their path, the native module and the Rust
  crate, and the IR (8.10);
- the texts of problems, lint findings and exceptions, `Analysis.text()` and the
  `repr` of objects;
- the look and the wording of the default report. The same input gives the same
  bytes only with the same version of the library.

The objects of a result (`Analysis`, `Threat`, `LintFinding`, the views and so
on) are public to read. `analyze` creates them, and they can get new fields.

## Changes by version

| Change | Version |
|--------|---------|
| Remove or rename something public, or change what it means | Major |
| Add a property to a built-in schema, or an attribute to `Asset` or `Props`, since it could collide with one in a subclass of a user | Major |
| Add a member to a scale (`Level`, `RiskLevel`, those of CVSS), since tables and matrices need every member | Major |
| Reject a model that was valid | Major |
| Add a lint at `deny`, or raise one to `deny` | Major |
| Remove a rule of `generic`, or change its ID, target or category | Major |
| Remove a key of the report data, or change what it holds | Major |
| Add a name, an optional parameter, or a field of a result | Minor |
| Add a member to another enum, e.g. `Lint` or `Status` | Minor |
| Add a lint at `allow` or `warn`, or change a level between these two | Minor |
| Add a rule to `generic`, or change the condition, title or description of one | Minor |
| Add keys to the report data | Minor |
| Drop a Python or operating system version that no longer gets security updates | Minor |
| Correct a wrong result, e.g. of a rating, or a crash | Patch |

- Rule IDs that start with `STRIDE.` are reserved for the library, since a minor
  version may add rules. Replacing a built-in rule under its ID stays possible
  (8.7).
- Every change of the report data raises its `format_version` (8.9), also one in
  a minor version. A template should not insist on one number.
- The template package has a version of its own. An incompatible change gets a
  new one, and the library ships the old one next to it until its next major
  version ([ADR-0030](../adr/0030-report-templates-from-facts-and-blocks.md)).
- `ModelError` and `ReportError` can be pickled (8.11). A pickled object can
  only be read by the version that wrote it.

## Deprecation

Something public that will be removed is deprecated first, in a minor version.
It keeps working, raises a `DeprecationWarning` that names the replacement, and
is marked in the API reference and in the changelog. It is removed in the next
major version at the earliest. The template package has no warnings. There, the
old version of the package takes their place.

## Fixes

Only the newest version gets fixes. They are released from `main`, as a patch
version if `main` has nothing but fixes since the last one. If it already has a
new feature or a candidate of the next version, the fix comes with the next
minor version. To keep a rule of `generic` as it is, replace it in a derived
profile (8.7).

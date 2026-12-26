# 8.14 Stability

From 1.0 on, ThreatWeaver follows [Semantic Versioning](https://semver.org)
([ADR-0033](../adr/0033-stability-policy-from-1-0-on.md)). A major version may
break the public interface, a minor version adds to it, and a patch version only
fixes. Pre-releases promise nothing.

## Public interface

- **Python names** in the `__all__` of a module if no part of its path starts
  with an underscore: `threatweaver` and its modules `analysis`, `assessment`,
  `errors`, `lints`, `model`, `profiles` (with `generic` and `simple`), `props`,
  `rating` (with `cvss31` and `cvss40`) and `rules`. The API reference lists
  them. A name is public under every path that exports it.
- **Their parameters, attributes and methods** that the API reference describes,
  and the operators of rule expressions (`&`, `|`, `~` and the comparisons).
- **IDs**: the format of element and threat IDs (8.3), the IDs of the built-in
  rules and profiles (8.7) and of the lints (8.8).
- **Rule templates**: the variables a title or a description can use (8.4).
- **Reports**: the arguments of `Analysis.report`, the report data and what the
  package of the default template exports (8.9).

Everything else is internal, in particular:

- all other modules, the native module, the Rust crate and the IR (8.10);
- the texts of problems, lint findings and exceptions, `Analysis.text()` and the
  `repr` of objects;
- the look and the wording of the default report. The same input gives the same
  bytes only with the same version of the library.

The objects of a result (`Analysis`, `Threat`, `LintFinding`, the views and so
on) are public to read. `analyze` creates them, and they can get new fields.

A call that follows the API reference keeps working and keeps its meaning. This
covers the names, the order and the kind of parameters, the accepted types, the
defaults, the returned types and the exceptions that are raised. The exact
messages of a type checker aren't covered.

## Classes for subclassing

Users derive their own classes from the element types, `Asset`, `Props` and the
built-in property schemas, `Rating`, `Residual` and `Scale`. These get new
properties and attributes only in a major version, since a new name could
collide with one in a user's class. Until then, a subclass can add what is
missing. Other classes aren't made for subclassing, and nothing is promised for
it.

## Changes by version

| Change | Version |
|--------|---------|
| Remove or rename something public, or change what it means | Major |
| Add a property or an attribute to a class for subclassing | Major |
| Add a member to a scale (`Level`, `RiskLevel`, those of CVSS), since tables and matrices need every member | Major |
| Reject a model that was valid | Major |
| Add a lint at `deny`, or raise one to `deny` | Major |
| Turn on a lint that needs a configuration, such as `untreated-risk-above` | Major |
| Add a rule to `generic` or `simple`, remove one, or change its ID, target or category | Major |
| Remove a key of the report data, or change what it holds | Major |
| Add a name, an optional parameter, or a field of a result | Minor |
| Add a member to another enum, e.g. `Lint` or `Status` | Minor |
| Add a lint at `allow` or `warn`, or change a level between these two, if the lint needs no configuration | Minor |
| Change the condition, title or description of a rule of `generic` or `simple` | Minor |
| Add a profile with new rules | Minor |
| Add keys to the report data | Minor |
| Drop a Python or operating system version that no longer gets security updates | Minor |
| Correct a wrong result, e.g. of a rating, or a crash | Patch |

- A model is valid if `analyze` raises no `ModelError`. A minor version can
  still cause a `LintError`: if a user sets `unassessed-threat` to `deny`, a
  changed condition in `generic` that finds a new threat makes the analysis fail
  until the threat is assessed.
- Enums other than scales can grow in a minor version. Code that handles each
  member of `Status`, for example, needs a case for unknown ones.
- Users can extend STRIDE with rules and manual threats of their own, also with
  IDs that start with `STRIDE.`. `generic` and `simple` get no new rules in a
  minor version, so an update can't bring a rule with the same ID. New built-in
  rules come in a new profile, which a model has to choose (8.7).
- Every change of the report data raises its `format_version` (8.9), also one in
  a minor version. A template should not insist on one number.
- The template package has a version of its own. An incompatible change gets a
  new one, and the library ships the old one next to it until its next major
  version ([ADR-0030](../adr/0030-report-templates-from-facts-and-blocks.md)).
- `ModelError` and `ReportError` can be pickled (8.11). A pickled object isn't
  guaranteed to work with another version than the one that wrote it.

## Deprecation

Something public that will be removed is deprecated first, in a minor version.
It keeps working and is marked in the documentation and in the changelog. It is
removed in the next major version at the earliest.

- Python code raises a `DeprecationWarning` that names the replacement and the
  earliest version that removes the old name. Functions and classes use
  `typing_extensions.deprecated` for it, so that type checkers show it, too.
- Keys of the report data and variables of rule templates can't raise a warning.
  Only the documentation and the changelog announce their removal.
- For the template package, the old version that is still shipped takes the
  place of a warning.

## Fixes

Only the newest version gets fixes. They are released from `main`, as a patch
version if `main` has nothing but fixes since the last one. If it already has a
new feature, a breaking change or a candidate, the fix comes with the next
version from `main`, which can be a minor or a major one. An older major version
gets no fixes. To keep a rule of `generic` as it is, replace it in a derived
profile (8.7).

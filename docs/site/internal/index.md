# Internal API

This section is for people who work on ThreatWeaver itself. Nothing in it is
stable: a name can change or disappear in every version, also in a patch. What
users can rely on is in the [Python reference](../reference/index.md).

It describes the current state of `main`. The documentation of a release doesn't
have it.

## Parts

ThreatWeaver has a front end in Python and a core in Rust. The front end lowers
a model to one JSON document, the intermediate representation (IR). The core
checks it, finds the threats and creates the report.

- [Expressions](expressions.md), [fields](fields.md) and [internal names of
  public modules](public-modules.md): what the public classes are built on
- [Lowering](lowering.md): from the Python objects to the IR
- [CVSS vectors](cvss.md): reading vector strings
- [Native module](native-module.md): the functions of the core that Python calls
- [Rust core](rust.md): the modules of the crate, documented with rustdoc

The [building block view](repo:docs/design/05_building_block_view.md) explains
how they work together, and the [boundary between Python and
Rust](repo:docs/design/08_10_python_rust_boundary.md) has the format of the IR.

## Tasks and modules

Where to start for a change. A change of the IR touches both sides, and
[AGENTS.md](repo:AGENTS.md) lists what to update with it.

| Task | Python | Rust |
|------|--------|------|
| Change what an element, an asset or another object of a model has | `threatweaver.model`, [`_lower.objects`](#threatweaver._lower.objects) | [`ir`](rust:ir/index.html), [`validate`](rust:validate/index.html) |
| Support another type of property | [`_lower.schemas`](#threatweaver._lower.schemas) | [`ir::FieldType`](rust:ir/enum.FieldType.html), [`schema`](rust:schema/index.html), [`validate::condition`](rust:validate/condition/index.html), and [`engine`](rust:engine/index.html) for a new kind of value |
| Add an operator for rule conditions | [`_expr`](#threatweaver._expr), [`_lower.rules`](#threatweaver._lower.rules) | [`ir::Expr`](rust:ir/enum.Expr.html), [`validate::condition`](rust:validate/condition/index.html), [`engine`](rust:engine/index.html) |
| Add a relation or a derived value for rule conditions | `threatweaver.model`, [`_fields`](#threatweaver._fields) | [`model`](rust:model/index.html), [`validate::condition`](rust:validate/condition/index.html), [`engine`](rust:engine/index.html) |
| Change the variables of rule texts | | [`render`](rust:render/index.html) |
| Change a built-in rule | `threatweaver.profiles.generic` | |
| Add a lint | `threatweaver.lints` | [`lint`](rust:lint/index.html) |
| Change how an assessment is recorded | `threatweaver.assessment`, [`_lower.assessment`](#threatweaver._lower.assessment) | [`validate::assessment`](rust:validate/assessment/index.html) |
| Change the status of threats, orphans or eliminated threats | `threatweaver.analysis` | [`assessment`](rust:assessment/index.html) |
| Add a step for rating schemes | `threatweaver.rating`, [`_lower.scheme`](#threatweaver._lower.scheme) | [`rating::steps`](rust:rating/steps/index.html) |
| Change the metrics of CVSS | `threatweaver.rating.cvss31` and `cvss40`, which are generated | [`rating::cvss`](rust:rating/cvss/index.html) |
| Change the data of the report | | [`report::data`](rust:report/data/index.html) |
| Change the system overview of the report | | [`report::dot`](rust:report/dot/index.html) |

The look of the report is in the Typst files in `resources/`, not in the core.

## Contributing

- The [guide for contributors](repo:CONTRIBUTING.md) has the setup, the commands
  and the rules for commits and pull requests.
- The [architecture documentation](repo:docs/design/README.md) says how
  ThreatWeaver works. The comments refer to its chapters.
- The [architecture decision records](repo:docs/adr/README.md) (ADR) say why.

```{toctree}
:hidden:

expressions
fields
public-modules
lowering
cvss
native-module
rust
```

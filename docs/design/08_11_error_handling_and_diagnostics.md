# 8.11 Error Handling and Diagnostics

ThreatWeaver tells apart what is wrong with the input, which stops an analysis,
and what the analysis found out, which is part of its result:

- A **problem** makes the model, the assessment or a report option unusable.
  It is raised as an exception, together with the other problems of its stage.
- A **lint finding** is a result (8.8). It only raises if its lint has the level
  `deny`.
- **Undecided threats** (8.4) and **orphaned entries** (8.5) are results, too.
  They are no errors, and lints can report them.

## Exceptions

| Exception | Raised by | Carries |
|-----------|-----------|---------|
| `ModelError` | `analyze`, and some constructors and functions (below) | `problems`, a list of strings |
| `ReportError` | `Analysis.report` | `problems`, a list of strings |
| `LintError` | `analyze`, unless `raise_on_deny=False` | `findings` (those at level `deny`) and `analysis` (the complete result) |

They derive from `ThreatWeaverError`, so a script or a CI job catches all three
with one `except`. The base class is never raised itself. The text of the
exception lists every problem or finding on a line of its own. That of a
`ModelError` starts with `2 problems found:`, since they can be about the model,
the assessment or the arguments of a constructor. The text can always be
printed: a wrong value whose `repr` fails is described by its type, and half of
a surrogate pair is written as an escape. Objects that are fine are never
printed, since the `__repr__` of a class of the user may fail.

`ModelError` and `ReportError` can be pickled and copied, e.g. to come from a
process pool with the same version of the library (8.14). A shallow copy of
`LintError` shares its analysis. It can't be pickled or deep-copied because it
holds the analysis
([ADR-0002](../adr/0002-python-modeling-front-end-with-rust-core.md)). A worker
process calls `analyze` with `raise_on_deny=False` instead and returns the
findings as text, e.g. `[str(finding) for finding in analysis.lints]`. Chapter
8.10 says what holds for processes that are forked.

A problem is a plain string without a code. It names the ID of the object it is
about where there is one, mostly with its kind (`assessment entry 'X': records
nothing`), and doesn't name the place in the Python source. IDs are unique
within their kind (8.3), so kind and ID together identify the object. A message
that gives only an ID is about an element. Lint findings are structured: they
have a stable lint ID and list the IDs they concern.

The core has two exceptions of its own, `ValidationError` and `ReportError` in
`threatweaver._core`, which hold the list of problems as `args[0]`.
`threatweaver.analysis` translates them into the public ones and hides the
originals from the traceback.

## Stages of an analysis

`analyze` stops after the first stage that finds problems. Later stages rely on
what earlier ones checked (5.3), so their messages would be follow-ups.

| Stage | Reports |
|-------|---------|
| Lowering | The problems that need the Python objects ([8.10](08_10_python_rust_boundary.md#lowering-and-the-ir), [8.5](08_05_assessment_and_threat_lifecycle.md#problems)) |
| Parsing the IR | One problem: invalid JSON, another IR version, or the first place where the document doesn't have the expected shape |
| Validation | The problems of the model, rules, scheme, assessment and lint levels ([8.10](08_10_python_rust_boundary.md#lowering-and-the-ir), [8.5](08_05_assessment_and_threat_lifecycle.md#problems)). Rule templates are only rendered if the model and the rules have no other problem; a syntax error in one is always reported. |
| Rule evaluation | Nothing on a validated model. Its errors are a safety net. |
| Merge | Duplicates of duplicates ([8.5](08_05_assessment_and_threat_lifecycle.md#problems)). A rating that can't be computed is an `engine error`, also a safety net. |
| Lints | Findings, no problems |

Lowering and validation collect every problem they can check independently. A
check whose precondition failed is skipped, since its messages would be
follow-ups: without a valid rating scheme, for example, the factors of the
ratings aren't checked. Fixing a problem can therefore reveal others, in the
same stage or in the next. In particular, a problem in lowering hides everything
the core checks, such as the syntax of IDs, a manual threat with the ID of a
rule, or two entries for one threat. This is accepted: a later run shows them.

Lowering meets some mistakes several times, since several passes or repeated
items lead to them. It reports these once: an ID of a component that isn't a
string is one problem, not another one for each element whose path contains it.
A wrong item that is listed twice is one problem, too, also in the constructor
of `Component`.

## Mistakes that raise at once

Constructors mostly store what they are given, and lowering reports what is
wrong with it, so that one run shows as many mistakes as possible. These raise
when they are called. The ones that raise `ModelError` collect the problems of
that call in the same way, except `Flow.pair_with`, which stops at the first:

| Call | Raises |
|------|--------|
| `Component(...)` with wrong items or something else than a list, members that belong to another component, or ports that aren't part of it, aren't elements, are flows or have a name that isn't a string | `ModelError` |
| `Flow(pair=...)` and `Flow.pair_with` with something that isn't a flow, with the flow itself or if one of the two is already paired with another flow | `ModelError` |
| `Profile(template=...)` with something that isn't a path, `Profile.derive` with rules that don't fit | `ModelError` |
| `from_vector` and `residual_from_vector` of the CVSS ratings | `ModelError` |
| A `Prop` declared on a class that is neither a property schema nor an asset | `TypeError` when the class is defined |
| An asset class with a property named `component` (8.2) | `TypeError` when the class is defined |
| A rule expression used as a truth value (`and`, `not`, `if`), also `Flow.pair` or a relation such as `Flow.data` | `TypeError` |
| `Flow.pair` or a relation on either side of `==` or `!=` | `TypeError` |
| `Assessment.threat` with anything but a threat ID string, a manual threat, or a rule and an element, and `Entry.duplicate_of` with anything else before the justification. Whether the threat exists isn't checked here (8.5). | `TypeError` |
| Reading a property that is unset and has no default, or a value only the core derives (`flow.crosses_boundary`) | `AttributeError` |
| Setting `affected_assets` or `pair` | `AttributeError` |
| `Props.is_set` with a property the schema doesn't declare | `AttributeError` |
| `Component.port` and `Analysis.threat` with an unknown name or ID | `KeyError` |

`matrix(...)` and `composed_scheme(...)` don't raise. They keep their problems
on the scheme, and lowering reports them (8.6).

An argument of a wrong type is a problem that names its object, although type
checkers find most of these mistakes before the model runs. This holds for the
constructors of the model, the rules, the profiles and the assessment, for the
methods of an entry except the references to threats (above), and for the model,
assessment and lint settings passed to `analyze`. The type checker checks the
boolean `raise_on_deny`; at runtime Python tests its truth value. Something
other than a list, also a single object, is one problem
(`'orders/api': expected a list of controls, got Control('tls')`). A module that
was given instead of the profile in it, or an assessment instead of the model,
gets a hint.

## How far the checks go

Wrong input that a user can plausibly write is a problem that names its object:
a wrong type, swapped arguments, a missing or misspelled name, a value out of
range. Input that has to be constructed to break the library may raise a raw
Python error, for example an object whose `__repr__` raises, or an integer with
thousands of digits. Some of it is a problem today, but that isn't promised.

Two rules also hold for contrived input:

- A valid model is never rejected.
- Wrong input never changes a result silently.

There is one known exception to the first rule. A constant is rejected if its
annotation is in quotes and in parentheses and its type exists only under
`TYPE_CHECKING` (`"(ClassVar[OrderedDict[str, int]])"`). Without the parentheses
it is accepted, as long as the schema has no property of its own (8.2).

A single expression with tens of thousands of operators in the title or the
description of a rule crashes the process, since the template engine runs out of
stack. Nobody writes such a template, so it isn't checked.

## Reports

Report generation (8.9) checks the language, the template directory and the
fonts first and raises all their problems together. Then it runs the template.
Every error Typst gives comes as `file:line:column: message` if it has a
location, with the hints of Typst in parentheses. The file is relative to the
template directory, or starts with the name of the package. Typst warnings are
dropped.

With `pdf_ua=True`, characters that the fonts can't show are one problem
without a location. Typst reports each at each place in the template. The
combined message reads `the fonts of the report can't show these characters:
💳 (hint: ...)`. It lists up to 20 characters. For a custom template, it also
mentions `fallback: false`, which keeps Typst from using a font the template
doesn't name.

The core returns the PDF, and `Analysis.report` writes it. An error while
writing is therefore the `OSError` of Python and not a `ReportError`.

## Panics

A panic in the core is a bug in ThreatWeaver or in a library it uses, never the
answer to wrong input. The `expect` calls in the core state what they assume:

- validation has checked a value: the status of an assumption, and the treatment
  of an elimination;
- something built into the core exists: the lint `untreated-risk-above`, and a
  valid path for the entry point of a template;
- results and report data can be written as JSON;
- no thread panicked while it held the lock on the sources of a report.

Panics unwind, and PyO3 turns them into a `PanicException` in the calling
thread, also if they started in a worker thread of the rule engine. The process
goes on. `PanicException` derives from `BaseException`, so `except Exception`
doesn't catch it. ThreatWeaver doesn't translate it.

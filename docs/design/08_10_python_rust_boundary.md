# 8.10 Python/Rust Boundary

- The Python front end holds no analysis logic. It builds the IR and calls the
  core **once** per analysis. The core keeps the result and returns an opaque
  handle (`Analysis`). Reports and other follow-up calls pass only this handle
  and don't send the model again. Python reads results through read-only views.
- Python object references are resolved to IDs during lowering. The IR is
  versioned so the two sides can be checked for compatibility.
- The core releases the Python interpreter lock during analysis and report
  generation. Rule evaluation can be parallelized (e.g. with rayon).
- Analyses and reports use the threads of rayon, which Typst uses, too. They are
  started once per process. A forked process doesn't have them, so there each
  call of `analyze` and `report` starts threads of its own and stops them
  afterwards. This matters for programs that use `multiprocessing` with the
  method `fork`, the default on Linux up to Python 3.13, or run in a server that
  forks. ThreatWeaver never starts a process itself. One case can still hang, as
  in any program with threads: a fork while another thread runs an analysis or a
  report. Such a program uses `spawn` or `forkserver`.
- The native module's API is small and has hand-written type stubs. The public
  API lives entirely in the typed Python front end.
- `threatweaver.analyze(model, assessment=None)` lowers the model and the
  assessment into one IR document, passes it as a JSON string to
  `_core.analyze` and wraps the returned handle. The core parses and validates
  the IR, evaluates the rules, merges the assessment and keeps the result.
  Python reads it through read-only views (`Analysis.threats`, `eliminated`,
  `orphans`, see 8.5). The GIL is released during parsing, validation,
  evaluation and the merge, and the handle reads release it as well.
- If the core finds problems, `_core.analyze` raises `ValidationError` with the
  list of problems as `args[0]`, and `analyze` raises them as `ModelError`.
- `analyze(model, assessment=None, *, lints=None, raise_on_deny=True)` also
  takes the lint levels for this call (8.8). The core runs the lints after the
  merge and keeps the findings on the handle. If any finding has the level
  `deny`, `analyze` raises `LintError` (`findings`, `analysis`), unless
  `raise_on_deny` is false. Raising is the only thing the front end does with
  the findings. It doesn't check anything itself.

## Lowering and the IR

`threatweaver._lower.lower(model, assessment=None, lints=None)` converts a
model, its profile, the assessment and the lint levels into the IR (version 7),
a JSON-compatible dict. Everything that needs Python object identity happens
here, so the core only sees IDs.

Lowering collects what the model reaches, builds the full IDs from the
component instances, and reports as `ModelError` (all problems at once):

- two different objects with the same ID in the same kind (element or
  component, asset, boundary, control, assumption, manual threat, rule). Using
  the same object twice is fine. An object that isn't part of the model, but has
  a twin with the same ID there, gets a message that says so. Both happen when a
  part of a model is built twice;
- two different classes with the same type ID, and IDs that aren't strings;
- a control or an asset that two components own, and a `/` in the local ID of
  an owned one (the front end adds the component path, 8.3);
- a control or asset that belongs to a component which isn't part of the model,
  a control that no element of the model has, and an `of_type` class that isn't
  an `Asset` subclass;
- flow endpoints that aren't exposed as ports, that are flows themselves, or
  that aren't elements at all (`flow 'f-order': endpoint 'orders' is a
  component, not a DFD element (connect the flow to one of its ports)`,
  `flow 'f-order': endpoint 'api' is not a DFD element`);
- texts that aren't strings: names, titles, descriptions, justifications,
  rationales, change references and who verified a treatment (`'orders/api':
  the name must be a string, got 5`);
- a rule condition that is nested too deeply for the JSON parser of the core,
  which takes 127 levels: about 60 operators inside each other, not counting the
  length of a chain (`rule 'X': the condition is nested too deeply, simplify it
  or split the rule`);
- a rule condition, or the predicate of `any`, `all` or `where`, that isn't an
  expression (`rule 'X': expected a rule expression, got True`), and something
  else than a list in `in_`, also a string (`rule 'X': in_ takes a list of
  values, got 'https'`);
- an element in boundaries that don't contain each other, flows or boundaries
  in the wrong place, a boundary with two parents;
- an element whose properties aren't exactly of the schema bound to its type
  (a built-in type can't carry an extended schema);
- an element type whose schema doesn't derive from the schema of its parent
  type, e.g. `class OddFlow(Flow[Unrelated])`. Type checkers catch this, Python
  doesn't;
- properties that the schema of an element or the class of an asset doesn't
  declare, with the nearest declared name (8.2);
- values that don't match the declared type of their property, and floats that
  aren't finite (`inf`, `nan` can't be written as JSON);
- integers that don't fit into the 64 bits the core has for them: the value of
  an `int` property, of an enum member, and in a rating scheme. A `float`
  property and a condition also take a larger integer that a float holds exactly
  (`2**64`, but not `2**64 + 1`);
- texts with half of a surrogate pair (`"\ud800"`), which isn't valid Unicode
  and can't be written as JSON for the core;
- a rule that uses a property, relation or derived value its target type
  doesn't have ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md));
- a string where a list of strings is expected, e.g.
  `Rule(references="CWE-319")`. Such parameters stay typed `Sequence[str]`,
  which accepts a `str`, because a string is a sequence of one-character
  strings. pyright can't catch it, so lowering does;
- a string where a list of objects is expected, e.g. `controls="tls"`. pyright
  rejects it. At runtime the string is one wrong item, not one per character,
  so it is reported once (`'orders/api': 'tls' is not a control`). This holds
  for `controls` and `assets` of elements, components and `Model`, `controls`
  of `Mitigate`, `assumptions` of treatments and of `Model`, `relates_to`, the
  children of a boundary, `data` of flows and data stores, the rules of a
  profile, the manual threats of `Model` and the lists of `Model`. For `data`
  and `assets` of elements, it also holds if they are assigned later;
- items of the wrong type in `data` and `assets` (`'f-order': 3 is not an
  asset`), in the `kinds` of a control and the `addressed_by` of a rule (not
  members of an enum) and in the rules of a profile (`profile 'p': 3 is not a
  rule`). A `Component` checks its `elements`, `flows` and `components` when it
  is created and raises `ModelError` with all its problems, like its other
  checks (`component 'c': 3 is not an element`);
- something else than a list where one is expected, and something else than a
  `Model`, `Profile`, `Assessment` or `LintConfig` (`model 'shop': the profile
  must be a Profile, got 'simple'`);
- the assessment problems that need the Python objects (8.5): an assessment of
  another model, rule and element objects that aren't part of it, a method
  called twice on an entry, a rating class of another
  scheme, a factor value from another scale, a control that isn't attached to
  any element, an assumption the model doesn't have, a string instead of a
  list of strings, and a scale whose member values aren't integers;
- assumptions: something in `Model(assumptions=...)` that isn't an
  `Assumption`, a status that isn't an `AssumptionStatus`, and a related
  object that isn't part of the model or isn't a model element
  (`assumption 'vpn-only': element 'backend' is not part of the model`);
- manual threats: something in `Model(threats=...)` that isn't a
  `ManualThreat` (`3 is not a manual threat`), a target that isn't an element
  or isn't part of the model (`manual threat 'X': element 'api' is not part of
  the model`), and references that aren't a list of strings;
- the lint configuration: a level that isn't a `LintLevel`, a risk level
  that isn't a member of a `Scale`, and a profile's `untreated_risk_above`
  that isn't on the level scale of the profile's own scheme (8.8);
- the rating scheme: for `matrix(...)` the rows and cells, for
  `composed_scheme(...)` the rating and residual classes and the step objects
  (8.6), and a `rating_scheme` that isn't a `RatingScheme`;
- CVSS vector strings. These problems aren't collected at lowering: they are
  raised by `from_vector` and `residual_from_vector` as `ModelError` when they
  are called (8.6).

Everything else is up to the core. It first parses the document, and stops at
the first problem there: a document that isn't valid JSON, an IR version it
doesn't understand, unknown keys and values of the wrong type. Then it collects
these problems and reports them together (8.11 says which checks it skips):

- the syntax of element, component, control, asset, assumption, manual threat
  and rule IDs, and elements, controls and assets whose ID doesn't match their
  component (an owned one has the path of its component in front, one without
  an owner has none);
- duplicate IDs per kind, a manual threat with the ID of a rule, and references
  to unknown elements, assets, boundaries, components, controls, assumptions,
  schemas and enums (a manual threat's element too);
- the status of assumptions and empty evidence entries, an empty title of a
  manual threat and its category, which must be an enum value like that of a
  rule;
- property values that don't match their schema (type, enum variant, reference
  target), properties a schema doesn't have, and defaults of the wrong type;
- flows that end at flows, pairs that aren't mutual, boundary cycles;
- rule conditions with unknown relations, derived values or properties, `pair`
  on something other than a flow or nested inside a `pair`, an `of_type` schema
  that isn't an asset schema, wrong argument counts, categories, `kinds` and
  `addressed_by` entries that aren't enum values, and
  properties that don't belong to the schema of the rule or, inside `any` and
  `all`, of the related objects;
- the types of conditions: every operand is checked against the types of the
  properties and literals (`str == bool`, ordering enums of different types,
  `and` over an `int` are problems). This depends neither on the data nor on
  the elements a rule matches, so a rule that matches nothing is checked too;
- the rules against the elements they apply to: the schema of each matching
  element must derive from the schema of the rule, and a relation or derived
  value (`Flow.data`, `Flow.crosses_boundary`) needs a target that has that
  type. Each problem is reported once per rule, with the first element;
- the rating scheme (its kind, level scale, factors and combination steps, as
  listed in 8.6) and the assessment entries: the checks listed in 8.5 that
  don't need the generated threats;
- the lint configuration (8.8): unknown lint IDs and levels, a risk level from
  the model or the call that isn't a variant of the scheme's level scale (one
  from the profile makes `untreated-risk-above` not run instead), and
  `untreated-risk-above` enabled without a risk level.

Evaluation of a validated IR doesn't fail. The errors the engine still has are a
safety net. After evaluation, the core adds the manual threats (6.1), then
merges the assessment: statuses, residual risks, control states, eliminations,
orphans, and which treatments rely on an invalid assumption. The only problem
the merge can report on a validated IR is a duplicate of a duplicate (8.5). The
lints run last, on the validated model and the merged result (8.8).

Required properties are not checked here. That is the lint
`missing-required-property`.

| Key | Content |
|-----|---------|
| `ir_version` | The IR version, so the core can reject IR it doesn't understand |
| `model`, `profile` | ID, name and description of the model, ID of the profile |
| `enums` | Enums used by schemas or expressions: `id` and `variants` (`name`, numeric `value`) |
| `schemas` | Property schemas: `id`, `mro` (the schema and its bases in Python's method resolution order, nearest first) and own `fields` (`name`, `type`, `required`, optional `default`). Inherited fields are looked up in the `mro`, so the nearest declaration wins, including its default. |
| `components` | Component instances: full `id`, `name`, `description`, `parent` and `ports` (name to element ID) |
| `boundaries` | `id`, `name`, `description`, `parent` |
| `assets` | Assets: full `id`, `name`, `description`, `component` (the ID of the owning component, or `null`), `types`, `schema`, `props` |
| `controls` | Full `id`, `name`, `description`, `component` (as for assets), `kinds` (enum values, sorted) and `evidence` (in the user's order) |
| `assumptions` | `id`, `name`, `description`, `status` (`unvalidated`, `validated` or `invalid`, a string checked by validation), the IDs it relates to split by namespace (`elements` with components, `boundaries`, `assets`, `controls`) and `evidence` |
| `elements` | DFD elements and flows: full `id`, `name`, `description`, `types` (the type chain from `Element` down to the element's class), `schema`, `props` (only the values that are set), `component`, innermost `boundary`, `controls` and `assets` (IDs, the named assets only). Flows add `flow`: `source`, `destination`, `data` and `pair`. Data stores add `store`: `data`. |
| `rules` | `id`, `category` (an enum value), `target` (type ID), `schema`, `when` (expression tree or `null`), `title`, `description`, `addressed_by` (enum values, sorted, with the STRIDE default filled in by the front end, 8.4), `references` |
| `manual_threats` | Manual threats: `id` (the full ID, with the component path), `element` (the full ID of its target), `title`, `description` (both plain text), `category` (an enum value or `null`), `addressed_by` (as for rules) and `references`, sorted by ID |
| `rating_scheme` | `id`, `kind` (`composed`, `cvss-3.1` or `cvss-4.0`), `levels` (the enum ID of the level scale), `factors` (`name` and `scale`, an enum ID, in the order of the rating class's fields), `level` and `value` (combination steps, or `null`). Never `null`: a model without a scheme of its own rates with the simple scheme. |
| `assessment` | Assessment entries: `threat` (the threat ID), `triage`, `rating`, `treatment`, `verification` |
| `lints` | The lint levels (8.8): `levels` (lint ID to `allow`, `warn` or `deny`, only the ones the profile, the model or the call set, sorted by ID) and `untreated_risk_above` (`null`, or `id` and `variant` of a member of the level scale, and `layer`: `profile`, `model` or `call`, the layer that set it) |

- A `composed` scheme has a `level` step and, if it has a risk value, a `value`
  step. The simple scheme is `{"kind": "composed", "factors": [{"name":
  "level", "scale": <RiskLevel>}], "level": {"op": "factor", "name": "level"},
  "value": null}`, a matrix has a `matrix` step over its two factors. A step
  is tagged by `op`: `factor` (`name`), `sum`, `max` and `min` (`args`),
  `lookup` (`arg`, `table`: a list of `variant` and `result`), `matrix`
  (`row`, `column`, `cells`: a list of rows, each with the row `variant` and
  the `results` in the order of the column variants by weight) and
  `thresholds` (`arg`, `below`, `bounds`: a list of `at_least` and `result`).
  A result is `{"type": "int", "value": 3}` or an enum value (`{"type":
  "enum", "id": ..., "variant": ...}`), as values are elsewhere in the IR.
- A CVSS scheme has `level` and `value` set to `null`. Its `factors` must be
  the core's fixed list for the version, with the generated scales.
- The front end always writes every key, also an empty one (`[]` or `null`).
  Only `flow` and `store` of an element and the `default` of a field are left
  out if there is none. A model analyzed without an assessment has
  `"assessment": []`, and without a lint configuration `{"levels": {},
  "untreated_risk_above": null}`. The defaults of the lints live in the core
  only.
- The core understands one IR version. Front end and core ship in one wheel, so
  a version bump costs nothing
  ([ADR-0002](../adr/0002-python-modeling-front-end-with-rust-core.md)). Any
  change of the format raises the version.
- IDs of types and schemas are `module.QualName` of the Python class. Lists are
  sorted by ID, so the IR is deterministic. A script run as `python model.py`
  has the module name `__main__`. Its classes get the module name of the file
  (`model`), or the module of `python -m`, so IDs don't depend on how the file
  is started. Classes defined inside functions have `<locals>` in their ID. That
  works if the names are unique, which lowering checks, but module-level classes
  are the supported way. Annotations of schema classes are resolved by name, so
  they must be defined at module level anyway.
- The number of an enum variant (`value`) is what ordering comparisons (`>=`)
  use. If every member value of the enum is an `int`, the values are the
  numbers. Otherwise the numbers are the positions of the members in the
  definition.
- A member of a `StrEnum` or an `IntEnum` is an enum value like any other, in
  conditions, categories, kinds and rating schemes. It is only written as a
  plain value if the property it is given to or compared with is declared as
  `str`, `int` or `float`, or as a list of these. A value of a `Flag` that the
  class doesn't name (`Access(0)`, `Access.READ | Access.WRITE`) has no variant
  and is a problem.
- A value is a tagged object: `{"type": "bool", "value": true}`, and likewise
  for `int`, `float`, `str`, `none`, `ref` (an element or asset ID, with the
  `kind` `element` or `asset`, because the two have separate ID namespaces),
  `enum` (`id` and `variant`) and `list` (`items`). References are only used
  as property values, not in conditions. A field type is `{"type": "bool"}`,
  `enum` with an `id`, `list` and `optional` with an `item`, or `ref` with a
  `target` type ID.
- A float is written with the digits that Python needs to read it back
  unchanged, and the core reads the same number. An integer given to a `float`
  property is written as a float, or as an `int` if a float would round it. An
  integer in a condition is written as an `int`, or as a float if it needs more
  than 64 bits.
- Integers and floats are compared by their exact values, in `==`, `>=` and `in`
  alike. The core doesn't convert an integer to a float, which would round it
  above 2^53.
- Scales are lowered into `enums` like any other enum. Their member values are
  the weights.
- In an assessment entry, `triage`, `rating`, `treatment` and `verification` are
  `null` if not recorded. `triage` is `{"kind": "not_applicable",
  "justification": ...}` or `{"kind": "duplicate", "of": <threat ID>,
  "justification": ...}`. A rating is `{"factors": {<name>: {"value": <enum
  value>, "rationale": <string or null>}}}`. A residual has the same form, but
  only with the factors it changes. `treatment` is tagged by `kind`: `accept`
  (`rationale`, `references`), `mitigate` (`rationale`, `residual`, `controls`,
  `references`), `transfer` (`rationale`, `residual` or `null`, `references`)
  and `eliminate` (`rationale`, `change_reference`, `residual` or `null`,
  `references`). Each kind also has `assumptions` (IDs). `verification` has
  `evidence`, `date` (`YYYY-MM-DD` or `null`) and `by` (a string or `null`).
- Entries are sorted by threat ID, and control and assumption lists by ID, as
  are the related IDs of an assumption. Evidence and
  references keep the user's order, because the order is part of their content.
  The IR therefore depends neither on the order of the `a.threat` calls nor on
  how an entry names its threat.
- An expression is `{"op": ..., "args": [...]}`. The leaves are `lit` (a
  value), `prop` (`schema` and `name`), `rel` and `derived` (`owner` and
  `name`). `any` and `all` have a `relation` and a `predicate` instead of
  `args`. A relation is a `rel` or an `of_type` (`relation` and the `schema`
  ID of the asset class). `pair` has the `owner` `Flow` and a `predicate`
  that is evaluated on the counterpart. `Flow.pair.is_set()` is the existing
  `is_set` over the `rel` `Flow.pair`.
- `and` and `or` have two arguments, so a chain (`a & b & c`) is nested once per
  operator. If a condition is nested too deeply for the core, lowering writes
  each chain of one operator as the flattest tree that keeps the order of the
  operands. A deeply nested operand stays near the top. The length of a chain is
  therefore no limit in practice: it adds a level of operators each time it
  doubles. A condition is only too deep if it doesn't fit with any grouping of
  its chains. One that isn't too deep keeps the tree that Python built.
- The core derives `Flow.crosses_boundary` from the innermost boundaries of the
  flow's endpoints: a flow crosses if they differ. A flow between a boundary and
  a boundary nested in it crosses, too. Evaluation of `any` and `all` over
  `Flow.data`, `DataStore.data`, `Element.assets` and `Element.affected_assets`
  follows three-valued logic
  (8.2): unknown items only decide the result if nothing else does. `of_type`
  skips assets whose type chain lacks the class. `pair` with a predicate is
  unknown for an unpaired flow and the truth of the predicate on the
  counterpart otherwise. `is_set` over `Flow.pair` is true or false, never
  unknown.
- Threats are sorted by element ID, then rule ID (the ID of the manual threat
  for a manual threat). A threat carries `manual`, true for a manual threat
  (never undecided), and `undecided`
  if its condition was *unknown* because a value is missing: a property is
  unset, or an optional one is `none` and the rule compares it by order (`>=`)
  or uses it as a condition (an optional bool on its own, below `~`, `&` and `|`
  or as a predicate). Reviewers can find threats that exist only because data is
  missing. Equality with `none` is decided. `is_set` is `true` for a property
  that has a value or default, including `none` of an optional one. `x in []` is
  `false` even if `x` is unset.
  The title and the description are rendered for the element.
- A threat also carries its `status`, the `controls` of its element (`id`,
  `name`, `description`, `kinds`, `evidence`, `state`), `relevant_controls`
  (the same views of those whose kinds meet the `addressed_by` of its rule or
  manual threat, sorted by ID like `controls`; empty when its `addressed_by` is
  empty), and `triage`, `rating`,
  `treatment`, `residual` and `verification` (8.5), and
  `relies_on_invalid_assumption`. The `treatment` has `kind`, `rationale`,
  `references`, `controls` (the ones it references, with their state),
  `assumptions` (the sorted IDs of the ones it relies on, which
  `assumptions_json` describes) and
  `change_reference`, but not the residual, which is its own field. The residual
  of an `Eliminate` without a residual of its own has no factors, the lowest
  level and no value (8.6). In the result, a rating lists its `factors` as an
  array in the order of the scheme (not alphabetical), each with `name`,
  `scale`, `variant`, `weight`, `rationale` and `changed` (always `false`
  outside a residual), the risk `level` with `scale`, `variant` and `weight`,
  the risk `value` as a decimal string (`"8.7"` for CVSS, `"12"` for a composed
  value, `null` without one) and the `vector` (the CVSS vector string, otherwise
  `null`). A string keeps the value exact and its decimals (`"7.0"`); the front
  end turns it into a `decimal.Decimal`. The front end turns enum IDs back into
  the Python members it lowered (of scales, categories and control kinds), which
  is a lookup, not analysis logic.
- An eliminated threat has `id`, `rule_id`, `element_id`, `rating`,
  `treatment`, `residual`, `verification` and
  `relies_on_invalid_assumption`. An orphan has `threat_id`,
  `reason`, `message` and `suggestions`.
- Eliminated threats and orphans are sorted like threats, by element ID and
  then rule ID, both taken from the threat ID. Suggestions are sorted by edit
  distance, then in the same order. The handle has one read per list:
  `threats_json`, `eliminated_json`, `orphans_json`, `assumptions_json` and
  `lints_json`.
- An assumption in the result has the fields of the IR, with the status as a
  string, plus the `threats` whose surviving treatment relies on it (threats
  and eliminated threats, sorted like threats). Assumptions are sorted by
  ID.
- A golden file of the web shop fixture
  (`tests/data/webshop.md`), including its assessment, is checked in as
  `tests/data/webshop.ir.json` and tested against the front end. The core
  can use it as input.

# 001: descriptor typing under pyright

Throwaway. Checked with pyright 1.1.414 in strict mode, `pythonVersion` 3.12.

```sh
uv run pyright -p spikes/001-descriptor-typing   # must report 0 errors
cd spikes/001-descriptor-typing && uv run python positive.py
```

## Question

Given a property schema class, when a field is read on an instance and on the
class, then pyright sees the plain value (`bool`) and a typed rule expression
(`Expr[bool]`), respectively, and rejects misuse
([ADR-0004](../../docs/adr/0004-typed-extensible-property-schemas.md), ch. 8.2
and 8.4).

## Files

| File | Content |
|------|---------|
| `tw_sketch.py` | `Expr`, `ListExpr`, the `Prop` and `Rel` descriptors, the `Props` base |
| `tw_model.py` | Element types, built-in schemas, `Rule` |
| `positive.py` | The M0 web shop and its four rules, with `assert_type` for every access. Must pass. |
| `negative.py` | 17 misuses. Each carries `# pyright: ignore`, and `reportUnnecessaryTypeIgnoreComment` fails if one is not an error. |
| `gaps.py` | Mistakes pyright accepts |
| `variant_adr_literal.py` | The field style of ch. 8.2 (`x: bool = prop(...)`) |
| `no_default.py` | Generic element types without PEP 696 defaults |
| `scoped_experiment.py` | Stretch: expressions that remember their schema |

## Results

| # | Finding |
|---|---------|
| 1 | **Works.** With the field annotated as the descriptor, `encrypted: Prop[bool] = prop(default=False)`, pyright gives `bool` on instances and `Expr[bool]` on the class, also for inherited fields and in specialized schemas (`MyFlowProps`). |
| 2 | **Constructors work.** `@dataclass_transform` on `Props` gives a keyword-only `__init__`. Pyright takes the parameter type from `Prop.__set__`, so `FlowProps(encrypted="yes")` and unknown keywords are errors. |
| 3 | **The field style in ch. 8.2 does not work.** `hsm_backed: bool = prop(default=False)` declares a `bool`, so `FlowProps.encrypted` is a `bool` to pyright and `.is_()` is an error (`variant_adr_literal.py`). The annotation has to be `Prop[bool]`. |
| 4 | Generic element types with a default schema (`Flow`, `Flow[MyFlowProps]`) need **PEP 696 type variable defaults**. On Python 3.12 that means `typing_extensions.TypeVar`, which is a runtime dependency. Without defaults a bare `Flow` is `Flow[Unknown]` and strict mode rejects it (`no_default.py`). |
| 5 | Operators are checked: `>=` against the wrong type, `&` on non-boolean expressions (both sides), predicates of the wrong type and plain values instead of expressions. `Expr.__bool__ -> Never` makes pyright reject `if expr:`. |
| 6 | **`==` and `!=` are not checked.** Pyright reports nothing for `FlowProps.encrypted == "yes"` (probably because it accepts the reflected comparison of the other operand, not verified). `.is_(value)` is checked. Also, overriding `__eq__` needs a `reportIncompatibleMethodOverride` ignore, and the sketch sets `__hash__ = None`. |
| 7 | `and`, `or` and `not` on expressions pass pyright. Only the runtime `TypeError` from `Expr.__bool__` catches them. |
| 8 | **Schema binding is not checked in the plain design.** A property of `WebAppProps` in a rule for `ExternalEntity` or `Flow` type-checks. It fails at lowering (ADR-0023), as designed. |
| 9 | **Stretch works.** `Prop.__get__` sees the owner class, so `FlowProps.encrypted` can be `Expr[bool, FlowProps]` with a contravariant scope, and `Rule(target: type[Element[P]], when: Expr[bool, P])` then rejects schemas that don't belong to the target (`scoped_experiment.py`: parent schemas are accepted for subtypes, child schemas and unrelated schemas are rejected). Relations (`Flow.data`) join the same scope through `Rel.__get__(owner: type[Element[P]])`. Combining expressions of different but related scopes needs an extra `__rand__` overload so pyright can solve the scope. |

## Verdict: PARTIAL

The typed descriptor API works under pyright strict. The two things that don't
match the design documents are small, and the stretch goal is possible.

### Recommendation for the real build

1. Declare fields as `name: Prop[T] = prop(...)`. Update the snippets in ch. 8.2
   and ADR-0004's consequences accordingly.
2. Add `typing_extensions` as a runtime dependency (pure Python, tiny, PSF
   license), and update ch. 8.13 ("no Python runtime dependencies"). The
   alternative, requiring Python 3.13, contradicts
   [ADR-0015](../../docs/adr/0015-python-3-12-and-abi3-wheels.md).
3. Recommend `.is_()` over `==` in the docs. Keep `__eq__` only if the `==`
   spelling is wanted, knowing it isn't type-checked.
4. Decide whether to adopt the scoped expressions of finding 9. It moves
   ADR-0023's check from lowering to the editor. The price is a second type
   parameter on `Expr`, which shows up in every error message. The lowering
   check stays either way.
5. mypy was not tested. The scoped variant in particular may not work there.

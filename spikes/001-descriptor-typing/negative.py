"""Misuse that pyright must reject. Each marked line is an expected error.

`reportUnnecessaryTypeIgnoreComment` is on, so a marker without an error fails.
"""

from __future__ import annotations

from positive import MyFlow, WebApp, WebAppProps, api, db, props
from tw_model import DataAsset, Flow, FlowProps, Level, Rule

# Instances: values are checked.
FlowProps(encrypted="yes")  # pyright: ignore  # E01 wrong value type
FlowProps(typo=True)  # pyright: ignore  # E02 unknown property
props.audit_logging = "no"  # pyright: ignore  # E03 assignment of the wrong type
print(props.nonexistent)  # pyright: ignore  # E04 unknown attribute

# Element and schema binding.
Flow("f", "x", api, db, props=WebAppProps())  # pyright: ignore  # E05 schema of another element type
MyFlow("f", "x", api, db, props=FlowProps())  # pyright: ignore  # E06 base schema for a specialized type

# Expressions: operand types are checked.
_ = FlowProps.encrypted >= 1  # pyright: ignore  # E07 int is not bool
FlowProps.protocol.is_(3)  # pyright: ignore  # E08
_ = DataAsset.confidentiality >= 5  # pyright: ignore  # E10 plain int for an enum
_ = FlowProps.protocol & FlowProps.encrypted  # pyright: ignore  # E11 logic needs Expr[bool] on the left
_ = FlowProps.encrypted & FlowProps.protocol  # pyright: ignore  # E12 ... and on the right
Flow.data.any(DataAsset.confidentiality)  # pyright: ignore  # E13 predicate must be Expr[bool]
Flow.data.any(Level.HIGH)  # pyright: ignore  # E14 plain value instead of an expression

# Rules.
Rule(id="r", target=Flow, when=FlowProps.protocol, title="t")  # pyright: ignore  # E15 condition is Expr[str]
Rule(id="r", target=int, title="t")  # pyright: ignore  # E16 target is not an element type
Rule(id="r", target=WebApp, when=True, title="t")  # pyright: ignore  # E17 plain bool instead of Expr

# Truthiness: `__bool__` returns Never, so `if` and `while` are rejected.
if FlowProps.encrypted.is_(False):  # pyright: ignore  # E18 `if` on an expression
    pass
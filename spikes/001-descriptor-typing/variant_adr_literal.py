"""The field style written in ch. 8.2: `encrypted: bool = prop(default=False)`.

Here `prop()` has to return `T` (like `dataclasses.field`), so the declared type
is `bool` for instances AND for the class. The class-level expression is lost.
"""

from __future__ import annotations

from typing import Any, assert_type, cast

from tw_sketch import Prop, Props


def field[T](*, default: T) -> T:
    return cast(Any, Prop(default=default))


class LiteralFlowProps(Props):
    encrypted: bool = field(default=False)


assert_type(LiteralFlowProps(encrypted=True).encrypted, bool)
assert_type(LiteralFlowProps.encrypted, bool)  # the class sees a bool, not Expr[bool]
LiteralFlowProps.encrypted.is_(False)  # pyright: ignore  # no attribute `is_` on bool

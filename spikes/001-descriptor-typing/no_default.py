"""Without PEP 696 defaults (3.12 syntax only): what happens to bare `Flow`?"""

from __future__ import annotations

from typing import assert_type


class Props: ...


class FlowProps(Props): ...


class Element[P: Props]:
    def __init__(self, props: P | None = None) -> None:
        self.p = props


class Flow[P: FlowProps](Element[P]): ...


f = Flow()  # pyright: ignore  # P can't be solved
assert_type(f, Flow[FlowProps])  # pyright: ignore  # no fallback to the bound
g: Flow = Flow()  # pyright: ignore  # bare annotation

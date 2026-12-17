"""Run an analysis and read its result.

The model is lowered to the IR and handed to the native core in one call. The
core keeps the result. The classes here are read-only views on it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from threatweaver import _core
from threatweaver._lower import lower
from threatweaver.errors import ModelError

if TYPE_CHECKING:
    from threatweaver.model import Model


@dataclass(frozen=True, slots=True)
class Category:
    """The enum value a rule files its threats under, e.g. a STRIDE category."""

    enum_id: str
    variant: str

    def __str__(self) -> str:
        return f"{self.enum_id.rsplit('.', 1)[-1]}.{self.variant}"


@dataclass(frozen=True, slots=True)
class Threat:
    """A threat a rule produced on an element."""

    id: str
    """`<rule-id>@<full-element-id>`."""
    rule_id: str
    element_id: str
    category: Category | None
    title: str
    """The title template of the rule. Templates aren't rendered yet."""
    description: str
    affected_assets: tuple[str, ...]
    references: tuple[str, ...]
    undecided: bool
    """The condition depends on a missing value, so the threat can't be ruled out.

    A property is missing if it is unset, or if an optional one is `None` and the
    rule compares it by order.
    """

    def __str__(self) -> str:
        note = " (undecided: a value is missing)" if self.undecided else ""
        return f"{self.id}{note}"


class Analysis:
    """The result of analyzing a model."""

    def __init__(self, handle: _core.Analysis) -> None:
        self._handle = handle
        self._threats: tuple[Threat, ...] | None = None

    @property
    def threats(self) -> tuple[Threat, ...]:
        """All threats, sorted by element ID and then by rule ID."""
        if self._threats is None:
            self._threats = tuple(
                Threat(
                    id=record["id"],
                    rule_id=record["rule_id"],
                    element_id=record["element_id"],
                    category=None
                    if record["category"] is None
                    else Category(**record["category"]),
                    title=record["title"],
                    description=record["description"],
                    affected_assets=tuple(record["affected_assets"]),
                    references=tuple(record["references"]),
                    undecided=record["undecided"],
                )
                for record in json.loads(self._handle.threats_json())
            )
        return self._threats

    def threat(self, threat_id: str) -> Threat:
        """The threat with this ID. Raises `KeyError` if there is none."""
        for threat in self.threats:
            if threat.id == threat_id:
                return threat
        raise KeyError(threat_id)

    def text(self) -> str:
        """The threats as plain text, one per line."""
        return "\n".join(str(threat) for threat in self.threats)

    def __repr__(self) -> str:
        return f"Analysis(threats={len(self.threats)})"


def analyze(model: Model) -> Analysis:
    """Analyze a model with the rules of its profile.

    Raises `ModelError` listing all problems if the model is invalid.
    """
    ir = json.dumps(lower(model), allow_nan=False)
    try:
        return Analysis(_core.analyze(ir))
    except _core.ValidationError as error:
        raise ModelError(error.args[0]) from None

"""Vector strings of CVSS (chapter 8.6): a lookup in the generated tables.

`cvss31.py` and `cvss40.py` are rendered from the table of the core and call
`parse_vector` and `parse_residual` with their `Specification`. Nothing is
computed here: a vector string is split into metrics and each value is looked
up. The score, the vector string of a rating and the level are the core's.

Mistakes in a vector raise `ModelError` when `from_vector` is called, with
every problem of the vector, as `Component` does when it is created.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from threatweaver._fields import shown
from threatweaver.errors import ModelError
from threatweaver.rating import Rated, Scale

__all__ = ["Metric", "Specification", "parse_residual", "parse_vector"]


@dataclass(frozen=True, slots=True)
class Metric:
    """A Base metric: its abbreviation, its field and its values by abbreviation."""

    abbreviation: str
    field: str
    values: Mapping[str, Scale]


@dataclass(frozen=True, slots=True)
class Specification:
    """What a version of CVSS says about its vector strings."""

    prefix: str
    """`CVSS:3.1` or `CVSS:4.0`."""
    ordered: bool
    """Whether the metrics must come in the order of the specification."""
    metrics: tuple[Metric, ...]
    """The Base metrics, in the order of the specification."""
    other_metrics: tuple[str, ...]
    """The metrics of the other groups. They may be given as `X` (Not Defined)."""


def _rated(member: Scale, rationale: str | None) -> Scale | Rated[Scale]:
    return member if rationale is None else Rated(member, rationale)


def _components(vector: object, label: str, problems: list[str]) -> list[str]:
    """The parts of a vector string between the slashes, with its prefix."""
    if not isinstance(vector, str):
        problems.append(f"{label}: the vector must be a string, got {shown(vector)}")
        return []
    return vector.split("/")


def _metrics(
    spec: Specification,
    label: str,
    parts: list[str],
    problems: list[str],
) -> tuple[dict[str, str], set[str]]:
    """The Base metrics a vector gives, by abbreviation, with their value.

    Also returns the abbreviations of the Base metrics the vector names at all,
    even with a wrong value, so that a metric isn't reported as missing as well.
    Reports an unknown metric or value, a metric given twice, and a metric of
    another group with another value than `X`.
    """
    by_abbreviation = {metric.abbreviation: metric for metric in spec.metrics}
    given: dict[str, str] = {}
    named: set[str] = set()
    other_named: set[str] = set()
    for part in parts:
        abbreviation, separator, value = part.partition(":")
        if not separator or ":" in value or not abbreviation:
            problems.append(f"{label}: '{part}' is not a metric:value pair")
            continue
        metric = by_abbreviation.get(abbreviation)
        if metric is not None:
            if abbreviation in named:
                problems.append(f"{label}: metric '{abbreviation}' is given twice")
            elif value not in metric.values:
                problems.append(
                    f"{label}: unknown value '{value}' of metric '{abbreviation}'"
                )
            else:
                given[abbreviation] = value
            named.add(abbreviation)
        elif abbreviation in spec.other_metrics:
            if abbreviation in other_named:
                problems.append(f"{label}: metric '{abbreviation}' is given twice")
            other_named.add(abbreviation)
            if value != "X":
                problems.append(
                    f"{label}: metric '{abbreviation}' isn't supported, only Base"
                    " metrics are"
                )
        else:
            problems.append(f"{label}: unknown metric '{abbreviation}'")
    return given, named


def _fields(
    spec: Specification,
    label: str,
    given: dict[str, str],
    named: set[str],
    rationales: object,
    problems: list[str],
) -> dict[str, Any]:
    """The factors of the given metrics, by field, with their rationales."""
    # Whatever the caller passes, so every item is checked.
    if rationales is not None and not isinstance(rationales, Mapping):
        problems.append(
            f"{label}: the rationales must be a mapping of metric abbreviations to"
            f" strings, got {shown(rationales)}"
        )
        rationales = None
    texts: Mapping[str, Any] = cast("Mapping[str, Any]", rationales or {})
    for abbreviation, rationale in texts.items():
        if abbreviation not in named:
            problems.append(
                f"{label}: rationale for '{abbreviation}', which isn't a Base metric of"
                " the vector"
            )
        elif not isinstance(rationale, str):
            problems.append(
                f"{label}: the rationale for '{abbreviation}' isn't a string"
            )
    fields: dict[str, Any] = {}
    for metric in spec.metrics:
        value = given.get(metric.abbreviation)
        if value is not None:
            rationale = texts.get(metric.abbreviation)
            fields[metric.field] = _rated(
                metric.values[value], rationale if isinstance(rationale, str) else None
            )
    return fields


def parse_vector(
    spec: Specification, vector: str, rationales: object
) -> dict[str, Any]:
    """The factors of a full vector string, `CVSS:4.0/AV:N/...`.

    The vector needs every Base metric. Raises `ModelError` with every problem.
    """
    label = f"{spec.prefix} vector"
    problems: list[str] = []
    parts = _components(vector, label, problems)
    if problems:
        raise ModelError(problems)
    metrics = parts
    if parts[0].startswith("CVSS:"):
        metrics = parts[1:]
        if parts[0] != spec.prefix:
            problems.append(
                f"{label}: expected the prefix '{spec.prefix}', got '{parts[0]}'"
            )
    else:
        problems.append(f"{label}: the prefix '{spec.prefix}' is missing")
    given, named = _metrics(spec, label, metrics, problems)
    for metric in spec.metrics:
        if metric.abbreviation not in named:
            problems.append(f"{label}: metric '{metric.abbreviation}' is missing")
    if spec.ordered:
        order = [metric.abbreviation for metric in spec.metrics]
        listed = list(dict.fromkeys(part.partition(":")[0] for part in metrics))
        full_order = [*order, *spec.other_metrics]
        positions = [full_order.index(name) for name in listed if name in full_order]
        if positions != sorted(positions):
            problems.append(
                f"{label}: the metrics must come in the order {', '.join(order)}"
            )
    fields = _fields(spec, label, given, named, rationales, problems)
    if problems:
        raise ModelError(problems)
    return fields


def parse_residual(
    spec: Specification, vector: str, rationales: object
) -> dict[str, Any]:
    """The factors of the metrics a residual changes, `PR:H/AT:P`.

    No prefix, any order, any subset of the Base metrics, at least one. Raises
    `ModelError` with every problem.
    """
    label = f"{spec.prefix} residual vector"
    problems: list[str] = []
    parts = _components(vector, label, problems)
    if problems:
        raise ModelError(problems)
    if parts == [""]:
        parts = []
    given, named = _metrics(spec, label, parts, problems)
    if not named and not problems:
        problems.append(f"{label}: the vector has no Base metric")
    fields = _fields(spec, label, given, named, rationales, problems)
    if problems:
        raise ModelError(problems)
    return fields

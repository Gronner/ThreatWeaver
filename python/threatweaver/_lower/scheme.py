# pyright: reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The rating scheme with its combination steps."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, cast

from threatweaver._fields import as_items, id_text, shown, try_items
from threatweaver._lower.schemas import Schemas
from threatweaver._lower.state import DEEPEST_LEVEL, IR
from threatweaver.rating import (
    Lookup,
    Matrix,
    Max,
    Min,
    RatingScheme,
    Scale,
    Sum,
    Thresholds,
    member_name,
    simple,
)

_STEP_LEVEL = 3
"""The level of the first step, inside the document and the rating scheme."""

_LEVELS_OF_A_STEP: dict[type[Any], int] = {
    Sum: 1,
    Max: 1,
    Min: 1,
    Lookup: 3,
    Matrix: 4,
    Thresholds: 3,
}
"""How deep the lists of a step are nested in it, without its other steps."""


def _kind_of(step: object) -> type[Any] | None:
    """The class of the vocabulary a step belongs to, also for a subclass of it."""
    return next((kind for kind in _LEVELS_OF_A_STEP if isinstance(step, kind)), None)


class Schemes(Schemas):
    """Chooses the rating scheme of the analysis and lowers it."""

    def _scheme(self) -> RatingScheme[Any, Any]:
        """The scheme of the model: its own, else its profile's, else simple."""
        given = self.model.rating_scheme
        if given is not None:
            if isinstance(given, RatingScheme):
                return given
            self._report_once(f"{shown(given)} is not a rating scheme")
            return simple
        own = self._profile_scheme()
        return simple if own is None else own

    def _profile_scheme(self) -> RatingScheme[Any, Any] | None:
        """The scheme of the profile, reported once if it is no scheme."""
        profile = self.profile
        if profile is None:
            return None
        scheme = profile.rating_scheme
        if isinstance(scheme, RatingScheme):
            return scheme
        self._report_once(
            f"profile '{id_text(profile.id)}': {shown(scheme)} is not a rating scheme"
        )
        return None

    def _rating_scheme(self) -> IR:
        """Lower the scheme of the model. That of the profile is checked, too."""
        scheme = self._scheme()
        self._profile_scheme()
        for name in ("id", "kind"):
            if not isinstance(getattr(scheme, name), str):
                self.problems.append(
                    f"rating scheme {shown(scheme.id)}: the {name} must be a string,"
                    f" got {shown(getattr(scheme, name))}"
                )
            else:
                where = f"rating scheme {shown(scheme.id)}"
                self._readable(getattr(scheme, name), where, f"the {name}")
        where = f"rating scheme '{id_text(scheme.id)}'"
        self.problems.extend(scheme.problems)
        named: list[tuple[str, Any]] = []
        if isinstance(scheme.factors, Mapping):
            named = list(cast("Mapping[str, Any]", scheme.factors).items())
        else:
            self.problems.append(
                f"{where}: the factors {shown(scheme.factors)} are no mapping"
            )
        factors: list[IR] = []
        # (factor name or None for the level scale, label, scale)
        labelled: list[tuple[str | None, str, Any]] = [(None, "levels", scheme.levels)]
        labelled += [
            (name, f"factor '{id_text(name)}'", scale) for name, scale in named
        ]
        for name, label, scale in labelled:
            if not (isinstance(scale, type) and issubclass(scale, Scale)):
                self.problems.append(
                    f"{where}: {label}: {shown(scale)} is not a Scale"
                    if name is not None
                    else f"{where}: {label} {shown(scale)} is not a Scale"
                )
                continue
            self._enum(scale)
            if name is not None:
                factors.append({"name": name, "scale": self._type_id_of(scale)})
        level: IR | None = None
        if scheme.kind == "composed":
            if scheme.level is None:
                self.problems.append(f"{where}: a composed scheme needs a level step")
            else:
                level = self._step(
                    scheme.level, where, "level", dict(named), _STEP_LEVEL
                )[0]
        value = (
            None
            if scheme.value is None
            else self._step(scheme.value, where, "value", dict(named), _STEP_LEVEL)[0]
        )
        levels = scheme.levels
        return {
            "id": scheme.id if isinstance(scheme.id, str) else "",
            "kind": scheme.kind if isinstance(scheme.kind, str) else "",
            "levels": self._type_id_of(levels)
            if isinstance(levels, type) and issubclass(levels, Scale)
            else "",
            "factors": factors,
            "level": level,
            "value": value,
        }

    # ---------------------------------------------------------------- steps

    def _step(
        self,
        step: Any,
        where: str,
        place: str,
        factors: Mapping[str, Any],
        level: int,
    ) -> tuple[IR, type[Scale] | None]:
        """A combination step of a scheme, and the scale of the members it gives.

        `None` for a step that gives a number, or that the core rejects. The IR
        has only the names of the keys of a table, so their scale is checked here.
        `level` is how deep the step is nested in the JSON of the IR.
        """
        here = f"{where}, {place}"
        too_deep = f"{here}: the steps are nested too deeply, simplify them"
        if too_deep in self.problems:
            # A step that is used many times would be looked at each time.
            return {"op": "invalid"}, None
        kind = _kind_of(step)
        if level + (0 if kind is None else _LEVELS_OF_A_STEP[kind]) > DEEPEST_LEVEL:
            self.problems.append(too_deep)
            return {"op": "invalid"}, None
        if isinstance(step, str):
            name = self._readable(step, here, "the name of a factor")
            return {"op": "factor", "name": name}, _as_scale(factors.get(step))
        if kind is not None and isinstance(step, (Sum, Max, Min)):
            arguments = [
                self._step(argument, where, place, factors, level + 2)
                for argument in as_items(step.args)
            ]
            scales = [scale for _, scale in arguments]
            return {
                "op": kind.__name__.lower(),
                "args": [argument for argument, _ in arguments],
            }, None if isinstance(step, Sum) else _common(scales)
        if isinstance(step, Lookup):
            argument, scale = self._step(step.step, where, place, factors, level + 1)
            table = self._members(step.table, here, "key", scale)
            return {
                "op": "lookup",
                "arg": argument,
                "table": [
                    {"variant": member.name, "result": self._result(result, here)}
                    for member, result in table
                ],
            }, _scale_of(result for _, result in table)
        if isinstance(step, Matrix):
            row, row_scale = self._step(step.row, where, place, factors, level + 1)
            column, _ = self._step(step.column, where, place, factors, level + 1)
            rows = [
                (member, self._row(member, results, here))
                for member, results in self._members(step.cells, here, "row", row_scale)
            ]
            return {
                "op": "matrix",
                "row": row,
                "column": column,
                "cells": [
                    {
                        "variant": member.name,
                        "results": [self._result(result, here) for result in results],
                    }
                    for member, results in rows
                ],
            }, _scale_of(result for _, results in rows for result in results)
        if isinstance(step, Thresholds):
            argument, _ = self._step(step.step, where, place, factors, level + 1)
            bounds = self._bounds(step.at_least, here)
            return {
                "op": "thresholds",
                "arg": argument,
                "below": self._result(step.below, here),
                "bounds": [
                    {"at_least": bound, "result": self._result(result, here)}
                    for bound, result in bounds
                ],
            }, _scale_of([step.below, *(result for _, result in bounds)])
        self.problems.append(f"{here}: {shown(step)} is not a step")
        return {"op": "invalid"}, None

    def _members(
        self, table: Any, here: str, kind: str, scale: type[Scale] | None
    ) -> list[tuple[Scale, Any]]:
        """The entries of a table whose keys are members of `scale`, by name.

        Without a scale, the members of any. `kind` is what a key stands for.
        """
        if not isinstance(table, Mapping):
            self.problems.append(f"{here}: {shown(table)} is not a mapping")
            return []
        entries: list[tuple[Scale, Any]] = []
        for key, result in cast("Mapping[Any, Any]", table).items():
            if not isinstance(key, Scale):
                self.problems.append(f"{here}: {shown(key)} is not a member of a scale")
            elif scale is not None and not isinstance(key, scale):
                self.problems.append(
                    f"{here}: the {kind} {member_name(key)} is not a member of"
                    f" {scale.__name__}, the scale of the step"
                )
            elif self._has_name(key, here):
                entries.append((key, result))
        return sorted(entries, key=lambda entry: entry[0].name)

    def _row(self, member: Scale, results: Any, here: str) -> list[Any]:
        """The cells of a row. A row that isn't a sequence is one problem."""
        items = None if isinstance(results, str) else try_items(results)
        if items is None:
            self.problems.append(
                f"{here}: the row of {member_name(member)}"
                f" {shown(results)} is not a sequence"
            )
            return []
        return items

    def _bounds(self, at_least: Any, here: str) -> list[tuple[int, Any]]:
        """The bounds with their results, in the order given.

        The core reports bounds that aren't increasing.
        """
        if not isinstance(at_least, Mapping):
            self.problems.append(f"{here}: {shown(at_least)} is not a mapping")
            return []
        bounds: list[tuple[int, Any]] = []
        for bound, result in cast("Mapping[Any, Any]", at_least).items():
            if isinstance(bound, int) and not isinstance(bound, bool):
                self._integer(bound, f"{here}, a bound")
                bounds.append((bound, result))
            else:
                self.problems.append(
                    f"{here}: the bound {shown(bound)} is not an integer"
                )
        return bounds

    def _result(self, result: Any, here: str) -> IR:
        """A number or a scale member in a table or a bound."""
        if isinstance(result, Scale):
            return self._literal(result, here)
        if isinstance(result, int) and not isinstance(result, bool):
            return self._integer(result, here)
        # The same value can be in many cells.
        self._report_once(f"{here}: {shown(result)} is not a number or a scale member")
        return {"type": "invalid"}


def _as_scale(value: Any) -> type[Scale] | None:
    """The value if it is a scale, else `None`."""
    return value if isinstance(value, type) and issubclass(value, Scale) else None


def _common(scales: Sequence[type[Scale] | None]) -> type[Scale] | None:
    """The scale, if all are the same one."""
    first = scales[0] if scales else None
    return first if all(scale is first for scale in scales) else None


def _scale_of(results: Iterable[Any]) -> type[Scale] | None:
    """The scale of the results of a table, if all are members of one."""
    return _common(
        [type(result) if isinstance(result, Scale) else None for result in results]
    )

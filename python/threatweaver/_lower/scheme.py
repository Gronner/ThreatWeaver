# pyright: reportUnnecessaryIsInstance=false
"""The rating scheme with its combination steps."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from threatweaver._fields import as_items, try_items
from threatweaver._lower.schemas import Schemas
from threatweaver._lower.state import IR
from threatweaver.rating import (
    Lookup,
    Matrix,
    Max,
    Min,
    RatingScheme,
    Scale,
    Sum,
    Thresholds,
    simple,
)


class Schemes(Schemas):
    """Chooses the rating scheme of the analysis and lowers it."""

    def _scheme(self) -> RatingScheme[Any, Any]:
        """The scheme of the model: its own, else its profile's, else simple."""
        given = self.model.rating_scheme
        if given is not None:
            if isinstance(given, RatingScheme):
                return given
            if not self.scheme_reported:
                self.scheme_reported = True
                self.problems.append(f"{given!r} is not a rating scheme")
            return simple
        own = self._profile_scheme()
        return simple if own is None else own

    def _profile_scheme(self) -> RatingScheme[Any, Any] | None:
        """The scheme of the profile, reported once if it is no scheme."""
        profile = self.model.profile
        if profile is None:
            return None
        scheme = profile.rating_scheme
        if isinstance(scheme, RatingScheme):
            return scheme
        if not self.profile_scheme_reported:
            self.profile_scheme_reported = True
            self.problems.append(
                f"profile '{profile.id}': {scheme!r} is not a rating scheme"
            )
        return None

    def _rating_scheme(self) -> IR:
        scheme = self._scheme()
        self._profile_scheme()
        for name in ("id", "kind"):
            if not isinstance(getattr(scheme, name), str):
                self.problems.append(
                    f"rating scheme {scheme.id!r}: the {name} must be a string,"
                    f" got {getattr(scheme, name)!r}"
                )
        where = f"rating scheme '{scheme.id}'"
        self.problems.extend(scheme.problems)
        named: list[tuple[str, Any]] = []
        if isinstance(scheme.factors, Mapping):
            named = list(cast("Mapping[str, Any]", scheme.factors).items())
        else:
            self.problems.append(
                f"{where}: the factors {scheme.factors!r} are no mapping"
            )
        factors: list[IR] = []
        # (factor name or None for the level scale, label, scale)
        labelled: list[tuple[str | None, str, Any]] = [(None, "levels", scheme.levels)]
        labelled += [(name, f"factor '{name}'", scale) for name, scale in named]
        for name, label, scale in labelled:
            if not (isinstance(scale, type) and issubclass(scale, Scale)):
                self.problems.append(
                    f"{where}: {label}: {scale!r} is not a Scale"
                    if name is not None
                    else f"{where}: {label} {scale!r} is not a Scale"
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
                level = self._step(scheme.level, where, "level")
        value = (
            None if scheme.value is None else self._step(scheme.value, where, "value")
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

    def _step(self, step: Any, where: str, place: str) -> IR:
        """A combination step of a scheme."""
        here = f"{where}, {place}"
        if isinstance(step, str):
            return {"op": "factor", "name": step}
        if isinstance(step, (Sum, Max, Min)):
            return {
                "op": type(step).__name__.lower(),
                "args": [self._step(arg, where, place) for arg in as_items(step.args)],
            }
        if isinstance(step, Lookup):
            return {
                "op": "lookup",
                "arg": self._step(step.step, where, place),
                "table": [
                    {"variant": member.name, "result": self._result(result, here)}
                    for member, result in self._members(step.table, here)
                ],
            }
        if isinstance(step, Matrix):
            return {
                "op": "matrix",
                "row": self._step(step.row, where, place),
                "column": self._step(step.column, where, place),
                "cells": [
                    {
                        "variant": member.name,
                        "results": [
                            self._result(result, here)
                            for result in self._row(member, results, here)
                        ],
                    }
                    for member, results in self._members(step.cells, here)
                ],
            }
        if isinstance(step, Thresholds):
            return {
                "op": "thresholds",
                "arg": self._step(step.step, where, place),
                "below": self._result(step.below, here),
                "bounds": self._bounds(step.at_least, here),
            }
        self.problems.append(f"{here}: {step!r} is not a step")
        return {"op": "invalid"}

    def _members(self, table: Any, here: str) -> list[tuple[Scale, Any]]:
        """The entries of a table whose keys are scale members, by name."""
        if not isinstance(table, Mapping):
            self.problems.append(f"{here}: {table!r} is not a mapping")
            return []
        entries: list[tuple[Scale, Any]] = []
        for key, result in cast("Mapping[Any, Any]", table).items():
            if isinstance(key, Scale):
                entries.append((key, result))
            else:
                self.problems.append(f"{here}: {key!r} is not a member of a scale")
        return sorted(entries, key=lambda entry: entry[0].name)

    def _row(self, member: Scale, results: Any, here: str) -> list[Any]:
        """The cells of a row. A row that isn't a sequence is one problem."""
        items = None if isinstance(results, str) else try_items(results)
        if items is None:
            self.problems.append(
                f"{here}: the row of {type(member).__name__}.{member.name}"
                f" {results!r} is not a sequence"
            )
            return []
        return items

    def _bounds(self, at_least: Any, here: str) -> list[IR]:
        if not isinstance(at_least, Mapping):
            self.problems.append(f"{here}: {at_least!r} is not a mapping")
            return []
        bounds: list[tuple[int, Any]] = []
        for bound, result in cast("Mapping[Any, Any]", at_least).items():
            if isinstance(bound, int) and not isinstance(bound, bool):
                bounds.append((bound, result))
            else:
                self.problems.append(f"{here}: the bound {bound!r} is not an integer")
        # In the order given: the core reports bounds that aren't increasing.
        return [
            {"at_least": bound, "result": self._result(result, here)}
            for bound, result in bounds
        ]

    def _result(self, result: Any, here: str) -> IR:
        """A number or a scale member in a table or a bound."""
        if isinstance(result, int) and not isinstance(result, bool):
            return {"type": "int", "value": result}
        if isinstance(result, Scale):
            return self._literal(result, here)
        problem = f"{here}: {result!r} is not a number or a scale member"
        if problem not in self.problems:  # The same value in many cells.
            self.problems.append(problem)
        return {"type": "invalid"}

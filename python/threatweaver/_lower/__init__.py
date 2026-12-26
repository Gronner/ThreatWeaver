"""Lowering: converts a `Model` into the intermediate representation (IR).

The IR is a JSON-compatible dict. Its JSON representation is the input to the
native analysis call. The core never calls back into Python (ADR-0002, ADR-0005).
Python object references are resolved to IDs here, so everything that needs
object identity happens in this package: collecting what the model reaches,
namespacing IDs by component, detecting two different objects with the same ID,
checking ports and boundary membership, and checking that a rule only uses
properties of its target type (ADR-0023). Validating values against schemas
and everything else is up to the core.

The format is documented in chapter 8.10 of the design documentation.

Each module holds the passes of one topic as a class. They share the
`state.State` of one lowering, and `_Lowering` puts them together and runs them
in order.
"""

from __future__ import annotations

import types
from enum import Enum
from typing import cast

from threatweaver._fields import id_text, shown
from threatweaver._lower.assessment import Assessments
from threatweaver._lower.lints import Lints
from threatweaver._lower.objects import Objects
from threatweaver._lower.rules import Rules
from threatweaver._lower.state import IR, as_profile, type_id
from threatweaver.assessment import Assessment
from threatweaver.errors import ModelError
from threatweaver.lints import LintConfig
from threatweaver.model import Model

IR_VERSION = 7
"""The version of the format. The core reads only this one."""


def lower(
    model: Model,
    assessment: Assessment | None = None,
    lints: LintConfig | None = None,
) -> IR:
    """Lower `model`, its assessment and the lint levels to the IR.

    `lints` is layered over the lint configuration of the profile and the
    model. Raises `ModelError` listing all problems.
    """
    return lower_with_enums(model, assessment, lints)[0]


def lower_with_enums(
    model: Model,
    assessment: Assessment | None = None,
    lints: LintConfig | None = None,
) -> tuple[IR, dict[str, type[Enum]]]:
    """Like `lower`, and the enums the IR refers to, by enum ID.

    The front end needs them to turn the enum values of a result (factors,
    levels, categories, control kinds) back into the members it lowered.
    """
    given = cast("object", model)
    if not isinstance(given, Model):
        hint = (
            " (the model is the first argument, the assessment the second)"
            if isinstance(given, Assessment)
            else ""
        )
        raise ModelError([f"the model must be a Model, got {shown(model)}{hint}"])
    lowering = _Lowering(model, assessment, lints)
    ir = lowering.run()
    return ir, {enum["id"]: cls for cls, enum in lowering.enums.items()}


class _Lowering(Objects, Rules, Assessments, Lints):
    """All passes together."""

    def run(self) -> IR:
        """Run the passes in order. Raises `ModelError` with all problems at the end."""
        header = self._header()
        self._collect()
        self._assign_ids()
        self._check_ports()
        boundary_of, boundary_parent = self._boundaries()
        elements = [
            self._element(element, boundary_of)
            for element in self.collected.elements.values()
        ]
        assets = [self._asset(asset) for asset in self.collected.assets.values()]
        components = [
            self._component(component)
            for component in self.collected.components.values()
        ]
        boundaries = [
            self._boundary(boundary, boundary_parent)
            for boundary in self.collected.boundaries.values()
        ]
        controls = [
            self._control(control) for control in self.collected.controls.values()
        ]
        assumptions = [
            self._assumption(assumption)
            for assumption in self.collected.assumptions.values()
        ]
        rules = self._rules()
        manual_threats = [
            self._manual_threat(threat)
            for threat in self.collected.manual_threats.values()
        ]
        scheme = self._rating_scheme()
        entries = self._assessment()
        lints = self._lints()
        if self.problems:
            raise ModelError(self.problems)
        return {
            "ir_version": IR_VERSION,
            **header,
            "enums": sorted(self.enums.values(), key=lambda enum: enum["id"]),
            "schemas": sorted(
                (schema for schema in self.schemas.values() if schema is not None),
                key=lambda schema: schema["id"],
            ),
            "components": sorted(components, key=lambda component: component["id"]),
            "boundaries": sorted(boundaries, key=lambda boundary: boundary["id"]),
            "assets": sorted(assets, key=lambda asset: asset["id"]),
            "controls": sorted(controls, key=lambda control: control["id"]),
            "assumptions": sorted(assumptions, key=lambda assumption: assumption["id"]),
            "elements": sorted(elements, key=lambda element: element["id"]),
            "rules": rules,
            "manual_threats": sorted(manual_threats, key=lambda threat: threat["id"]),
            "rating_scheme": scheme,
            "assessment": entries,
            "lints": lints,
        }

    def _header(self) -> IR:
        """The texts of the model, and the ID of its profile."""
        model, profile = self.model, self.profile
        if profile is None and model.profile is not None:
            # Only of a module: reading an attribute of anything else can raise.
            given = cast("object", model.profile)
            names = vars(given) if isinstance(given, types.ModuleType) else {}
            nearest = as_profile(names.get("profile"))
            hint = "" if nearest is None else " (did you mean its 'profile'?)"
            self.problems.append(
                f"model '{id_text(model.id)}': the profile must be a Profile, got"
                f" {shown(model.profile)}{hint}"
            )
        return {
            "model": {
                "id": self._text(model.id, "model", "the ID"),
                **self._names(model, f"model '{id_text(model.id)}'"),
            },
            "profile": None
            if profile is None
            else {"id": self._text(profile.id, "profile", "the ID")},
        }


__all__ = ["IR", "IR_VERSION", "lower", "lower_with_enums", "type_id"]

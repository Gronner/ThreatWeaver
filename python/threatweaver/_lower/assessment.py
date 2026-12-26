# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The assessment entries, and the threats, controls and assumptions they name."""

from __future__ import annotations

import datetime
import functools
import json
from typing import Any

from threatweaver._fields import as_items, id_text, object_id, shown, wrong_item
from threatweaver._lower.scheme import Schemes
from threatweaver._lower.state import IR, TWIN_IN_THE_MODEL
from threatweaver.assessment import (
    Accept,
    Assessment,
    Eliminate,
    Entry,
    Mitigate,
    ThreatReference,
    Transfer,
    Triage,
    Verification,
)
from threatweaver.model import Assumption, Control, Element, Model
from threatweaver.rating import Rated, Rating, Residual, Scale
from threatweaver.rules import ManualThreat, Rule


class Assessments(Schemes):
    """Lowers the entries. Ratings are checked against the rating scheme."""

    def _assessment(self) -> list[IR]:
        """Lower the entries of the assessment, which must belong to this model."""
        if self.assessment is None:
            return []
        if not isinstance(self.assessment, Assessment):
            self.problems.append(
                f"the assessment must be an Assessment, got {shown(self.assessment)}"
            )
            return []
        assessment = self.assessment
        if not isinstance(assessment.model, Model):
            self.problems.append(
                "the assessment must be created for a Model, got"
                f" {shown(assessment.model)}"
            )
            return []
        if assessment.model is not self.model:
            if assessment.model.id == self.model.id:
                self.problems.append(
                    "the assessment was created for another model object with the same"
                    f" ID '{id_text(self.model.id)}'. Create the model once and use"
                    " it for both"
                )
            else:
                self.problems.append(
                    "the assessment was created for model"
                    f" '{id_text(assessment.model.id)}',"
                    f" not for '{id_text(self.model.id)}'"
                )
            return []
        entries = [self._entry(entry) for entry in assessment.entries]
        # Sorted, so the IR doesn't depend on the order of the calls.
        return sorted(
            entries,
            key=lambda entry: (entry["threat"], json.dumps(entry, sort_keys=True)),
        )

    def _entry(self, entry: Entry) -> IR:
        """Lower an entry. It has at most one rating, treatment and so on."""
        threat_id = self._threat_id(entry.threat, "")
        subject = f"assessment entry '{threat_id}'"
        for name, calls in (
            ("rated", entry.ratings),
            ("treated", entry.treatments),
            ("verified", entry.verifications),
            ("triaged", entry.triages),
        ):
            if len(calls) > 1:
                self.problems.append(f"{subject}: {name} twice")
        return {
            "threat": threat_id,
            "triage": self._triage(entry.triages[0], subject)
            if entry.triages
            else None,
            "rating": self._rating(entry.ratings[0], subject, "rating")
            if entry.ratings
            else None,
            "treatment": self._treatment(entry.treatments[0], subject)
            if entry.treatments
            else None,
            "verification": self._verification(entry.verifications[0], subject)
            if entry.verifications
            else None,
        }

    # ------------------------------------------------ references to threats

    @functools.cached_property
    def _profile_rules(self) -> set[int]:
        """The rule objects of the profile, by identity. It keeps them alive."""
        profile = self.profile
        return set() if profile is None else {object_id(rule) for rule in profile.rules}

    def _threat_id(self, reference: ThreatReference, subject: str) -> str:
        """The threat ID of a reference. `subject` starts the problem messages."""
        if reference.id is not None:
            where = subject or f"assessment entry {shown(reference.id)}"
            return self._readable(reference.id, where, "the threat ID")
        if reference.manual is not None:
            return self._manual_threat_id(reference.manual, subject)
        rule, element = reference.rule, reference.element
        assert rule is not None and element is not None
        element_id = self._full_id(element)
        threat_id = f"{id_text(rule.id)}@{element_id}"
        # Messages name the entry by the ID it would have.
        if subject == "":
            subject = f"assessment entry '{threat_id}'"
        profile = self.profile
        if object_id(element) not in self.element_ids:
            self.problems.append(
                f"{subject}: element '{element_id}' is not part of the model"
                f"{self._twin('element', element_id)}"
            )
        if profile is None and self.model.profile is not None:
            pass  # Something else than a profile, which is reported.
        elif profile is None:
            self.problems.append(
                f"{subject}: rule '{id_text(rule.id)}' is not in a profile, the model"
                " has none"
            )
        elif object_id(rule) not in self._profile_rules:
            has_twin = any(
                isinstance(other, Rule) and other.id == rule.id
                for other in profile.rules
            )
            twin = f" ({TWIN_IN_THE_MODEL})" if has_twin else ""
            self.problems.append(
                f"{subject}: rule '{id_text(rule.id)}' is not in the profile"
                f" '{id_text(profile.id)}'{twin}"
            )
        return threat_id

    def _manual_threat_id(self, threat: ManualThreat, subject: str) -> str:
        """The threat ID of a manual threat, which must be part of the model."""
        element = threat.element
        element_id = self._full_id(element) if isinstance(element, Element) else ""
        # A wrong ID was reported when the IDs were assigned.
        full_id = self.manual_threat_ids.get(object_id(threat))
        if full_id is None:
            full_id = self._manual_full_id(threat, id_text(threat.id))
        threat_id = f"{full_id}@{element_id}"
        if subject == "":
            subject = f"assessment entry '{threat_id}'"
        if object_id(threat) not in self.manual_threat_ids:
            self.problems.append(
                f"{subject}: manual threat '{id_text(threat.id)}' is not part of the"
                " model"
                f"{self._twin('manual threat', full_id)}"
            )
        return threat_id

    # ------------------------------------------------------------ decisions

    def _triage(self, triage: Triage, subject: str) -> IR:
        result: IR = {"kind": triage.kind}
        if triage.kind == "duplicate":
            assert triage.of is not None
            result["of"] = self._threat_id(triage.of, f"{subject}, duplicate target")
        result["justification"] = self._text(
            triage.justification, subject, "the justification"
        )
        return result

    def _rating(self, value: Any, subject: str, role: str) -> IR | None:
        """A rating or a residual. `role` is `rating` or `residual`."""
        scheme = self._scheme()
        base = Rating if role == "rating" else Residual
        label = "a rating" if role == "rating" else "a residual"
        if not isinstance(value, base):
            self.problems.append(
                f"{subject}: {type(value).__name__} is not {label} of the"
                f" scheme '{id_text(scheme.id)}'"
            )
            return None
        expected = scheme.rating if role == "rating" else scheme.residual
        if type(value) is not expected:
            self.problems.append(
                f"{subject}: {type(value).__name__} is not {label} of the"
                f" scheme '{id_text(scheme.id)}'"
            )
            return None
        factors: IR = {}
        for name, given in sorted(value.factors().items()):
            rationale: str | None = None
            member = given
            if isinstance(given, Rated):
                member, rationale = given.value, given.rationale
                if rationale is not None and not isinstance(rationale, str):
                    self.problems.append(
                        f"{subject}, {role}, factor '{name}': the rationale must be"
                        f" a string, got {shown(rationale)}"
                    )
                    rationale = None
                if rationale is not None:
                    where = f"{subject}, {role}, factor '{name}'"
                    rationale = self._readable(rationale, where, "the rationale")
            scale = scheme.factors.get(name)
            if scale is None:
                valid = isinstance(member, Scale)
                wanted = "a member of a Scale"
            else:
                valid = isinstance(member, scale)
                wanted = scale.__name__
            if not valid:
                self.problems.append(
                    f"{subject}, {role}, factor '{name}': expected {wanted}, got"
                    f" {shown(member)}"
                )
                continue
            factors[name] = {
                "value": self._literal(member, subject),
                "rationale": rationale,
            }
        return {"factors": factors}

    def _treatment(self, treatment: object, subject: str) -> IR | None:
        """Lower a treatment with its residual and the IDs it refers to."""
        if not isinstance(treatment, (Accept, Mitigate, Transfer, Eliminate)):
            self.problems.append(f"{subject}: {shown(treatment)} is not a treatment")
            return None
        result: IR = {
            "kind": treatment.kind,
            "rationale": self._text(treatment.rationale, subject, "the rationale"),
        }
        if isinstance(treatment, Mitigate):
            result["residual"] = self._rating(treatment.residual, subject, "residual")
            result["controls"] = self._controls(treatment.controls, subject)
        elif isinstance(treatment, (Transfer, Eliminate)):
            if isinstance(treatment, Eliminate):
                result["change_reference"] = self._text(
                    treatment.change_reference, subject, "the change reference"
                )
            result["residual"] = (
                None
                if treatment.residual is None
                else self._rating(treatment.residual, subject, "residual")
            )
        result["references"] = self._strings(
            treatment.references, f"{subject}, treatment", "references"
        )
        result["assumptions"] = self._assumption_references(
            treatment.assumptions, subject
        )
        return result

    def _assumption_references(self, assumptions: Any, subject: str) -> list[str]:
        """The IDs of assumptions of the model, sorted.

        An assumption listed twice stays twice, so the core reports it. Each
        wrong item is reported once.
        """
        found: list[str] = []
        for assumption in as_items(assumptions):
            if not isinstance(assumption, Assumption):
                self._report_once(
                    f"{subject}: {wrong_item(assumption, 'an assumption')}"
                )
            elif object_id(assumption) not in self.assumption_ids:
                self._report_once(
                    f"{subject}: assumption '{id_text(assumption.id)}' is not part of"
                    " the model"
                    f"{self._twin('assumption', assumption.id)}"
                )
            else:
                found.append(self.assumption_ids[object_id(assumption)])
        return sorted(found)

    def _controls(self, controls: Any, subject: str) -> list[str]:
        """The IDs of controls attached to elements of the model, sorted."""
        found: list[str] = []
        for control in as_items(controls):
            if not isinstance(control, Control):
                self._report_once(f"{subject}: {wrong_item(control, 'a control')}")
            elif object_id(control) not in self.control_ids:
                self._report_once(
                    f"{subject}: control '{id_text(control.id)}' is not attached to any"
                    " element of the model"
                    f"{self._twin('control', self._full_id(control))}"
                )
            else:
                found.append(self.control_ids[object_id(control)])
        return sorted(found)

    def _verification(self, verification: object, subject: str) -> IR | None:
        if not isinstance(verification, Verification):
            self.problems.append(
                f"{subject}: {shown(verification)} is not a verification"
            )
            return None
        where = f"{subject}, verification"
        given = verification.date
        date: str | None
        if given is None:
            date = None
        elif isinstance(given, str):
            # A string is left to the core, which checks the format.
            date = self._readable(given, where, "the date")
        elif isinstance(given, datetime.date):
            date = datetime.date.isoformat(given)
        else:
            self.problems.append(
                f"{where}: the date must be a datetime.date, got {shown(given)}"
            )
            date = None
        return {
            "evidence": self._strings(verification.evidence, where, "evidence"),
            "date": date,
            "by": None
            if verification.by is None
            else self._text(verification.by, where, "'by'"),
        }

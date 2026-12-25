"""The public names (chapter 8.14): the `__all__` of the modules whose path has no
part that starts with an underscore. A change here is a change of the public
interface, so from 1.0 on, removing a name needs a major version.
"""

from __future__ import annotations

import importlib
import pkgutil
from enum import Enum
from typing import Any

import pytest

import threatweaver
from threatweaver import (
    Asset,
    ControlKind,
    DataStore,
    DataStoreProps,
    Element,
    Expr,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    ListExpr,
    Model,
    PairExpr,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    Stride,
    analyze,
    prop,
    request_response,
)

ANALYSIS = """
    Analysis AssumptionView ControlState ControlView EliminatedThreat FactorView
    LintFinding Orphan OrphanReason RatingView Status Threat TreatmentView TriageView
    VerificationView analyze
"""
ASSESSMENT = """
    Accept Assessment Eliminate Entry Mitigate Transfer Treatment Verification
"""
ERRORS = "LintError ModelError ReportError ThreatWeaverError"
LINTS = "Lint LintConfig LintLevel"
MODEL = """
    Asset Assumption AssumptionStatus Boundary Component Control ControlKind DataStore
    Element ExternalEntity Flow Model Process RequestResponse request_response
"""
PROPS = "DataStoreProps ExternalEntityProps FlowProps Level ProcessProps Props"
RULES = "Expr ListExpr ManualThreat PairExpr Rule Stride"

PUBLIC = {
    "threatweaver": f"""
        {ANALYSIS} {ASSESSMENT} {ERRORS} {LINTS} {MODEL} {PROPS} {RULES}
        Profile Prop Rated RiskLevel Scale SimpleRating __version__ prop
    """,
    "threatweaver.analysis": ANALYSIS,
    "threatweaver.assessment": ASSESSMENT,
    "threatweaver.errors": ERRORS,
    "threatweaver.lints": LINTS,
    "threatweaver.model": MODEL,
    "threatweaver.profiles": "KEEP Keep Profile",
    "threatweaver.profiles.generic": """
        denial_of_service_data_store denial_of_service_flow denial_of_service_process
        disclosure_data_store disclosure_flow disclosure_process
        elevation_of_privilege_process profile repudiation_data_store
        repudiation_external_entity repudiation_process spoofing_external_entity
        spoofing_process tampering_data_store tampering_flow tampering_process
    """,
    "threatweaver.profiles.simple": "profile",
    "threatweaver.props": PROPS,
    "threatweaver.rating": """
        Factor Lookup Matrix MatrixRating MatrixResidual Max Min Rated Rating
        RatingScheme Residual RiskLevel Scale SimpleRating SimpleResidual Step Sum
        Thresholds composed_scheme matrix simple
    """,
    "threatweaver.rating.cvss31": """
        AttackComplexity AttackVector Cvss31Rating Cvss31Residual Impact
        PrivilegesRequired Scope UserInteraction scheme
    """,
    "threatweaver.rating.cvss40": """
        AttackComplexity AttackRequirements AttackVector Cvss40Rating Cvss40Residual
        Impact PrivilegesRequired UserInteraction scheme
    """,
    "threatweaver.rules": RULES,
}


def test_the_public_modules_are_the_ones_without_an_underscore() -> None:
    found = {
        module.name
        for module in pkgutil.walk_packages(threatweaver.__path__, "threatweaver.")
        if not any(part.startswith("_") for part in module.name.split("."))
    }
    assert found | {"threatweaver"} == set(PUBLIC)


@pytest.mark.parametrize("name", PUBLIC)
def test_a_module_has_exactly_its_public_names(name: str) -> None:
    module = importlib.import_module(name)
    assert sorted(module.__all__) == sorted(PUBLIC[name].split())
    assert [public for public in module.__all__ if not hasattr(module, public)] == []


class Zone(Enum):
    LAB = 1
    PLANT = 2


class VaultProps(DataStoreProps):
    hsm: Prop[bool] = prop()
    zone: Prop[Zone] = prop(default=Zone.LAB)


class Vault(DataStore[VaultProps]):
    pass


class WorkerProps(ProcessProps):
    runtime: Prop[str] = prop()


class Worker(Process[WorkerProps]):
    pass


class PatientRecords(Asset):
    count: Prop[int] = prop()


def carries(level: Level) -> Expr[bool]:
    return Flow.data.any(Asset.confidentiality >= level)


def test_own_rules_need_only_public_names() -> None:
    records: ListExpr[PatientRecords] = Flow.data.of_type(PatientRecords)
    affected: ListExpr[Asset] = Element.affected_assets
    pair: PairExpr = Flow.pair
    rules: list[Rule[Any]] = [
        Rule(
            id="vault",
            target=Vault,
            title="{{ target.name }} has no HSM",
            when=~VaultProps.hsm & (VaultProps.zone >= Zone.PLANT),
            category=Stride.INFORMATION_DISCLOSURE,
        ),
        Rule(
            id="runtime",
            target=Worker,
            title="{{ target.props.runtime }} is old",
            when=WorkerProps.runtime.in_(["py2"]) | ~WorkerProps.runtime.is_set(),
            addressed_by=[ControlKind.INTEGRITY],
        ),
        Rule(
            id="records",
            target=Flow,
            title="Many records",
            when=records.any(PatientRecords.count > 1000)
            & Flow.crosses_boundary.is_(False),
        ),
        Rule(
            id="answer",
            target=Flow,
            title="The answer is sent in the clear",
            when=pair.is_set() & pair.where(~FlowProps.encrypted) & carries(Level.HIGH),
        ),
        Rule(
            id="integrity",
            target=Element,
            title="Integrity matters",
            when=affected.any(Asset.integrity == Level.HIGH),
        ),
    ]
    patients = PatientRecords(
        "patients",
        "Patients",
        confidentiality=Level.HIGH,
        integrity=Level.HIGH,
        count=5000,
    )
    flows = request_response(
        "ask",
        "Ask",
        ExternalEntity("user", "User"),
        Worker("worker", "Worker", WorkerProps(runtime="py2")),
        data=[patients],
        props=FlowProps(encrypted=True),
        response_props=FlowProps(encrypted=False),
    )
    vault = Vault("vault", "Vault", VaultProps(hsm=False, zone=Zone.PLANT))
    profile = Profile("own", rules=rules)
    result = analyze(Model("m", "M", profile=profile, flows=[*flows], elements=[vault]))
    assert [
        (threat.id, threat.title, threat.undecided) for threat in result.threats
    ] == [
        ("answer@ask-request", "The answer is sent in the clear", False),
        ("integrity@ask-request", "Integrity matters", False),
        ("records@ask-request", "Many records", False),
        ("vault@vault", "Vault has no HSM", False),
        ("runtime@worker", "py2 is old", False),
    ]

"""CVSS through the public API: typed fields and vector strings, the views and the
report (chapter 8.6, section 2 of the worked example).

The score formulas are the crate's and aren't tested here. These tests cover
our integration: the fields against the vector strings, rationales by
abbreviation, partial residual vectors, the problems of vector strings, the
level mapping and the value and vector in the views and the report.
"""

from __future__ import annotations

import datetime
import importlib
from dataclasses import dataclass
from decimal import Decimal
from types import ModuleType
from typing import Any

import pytest

import three_rules
from test_report import text_of
from threatweaver import (
    Assessment,
    Eliminate,
    Lint,
    Mitigate,
    Model,
    ModelError,
    RiskLevel,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.rating import Residual, cvss31, cvss40
from webshop import (
    cloud,
    f_confirm,
    f_order,
    internet,
    no_audit_logging,
    order_signing,
)

TAMPERING = "STRIDE.T.flow-tampering@f-order"
DATE = datetime.date(2027, 1, 15)


@dataclass(frozen=True)
class Version:
    """What the tests need to know about one version of CVSS."""

    module: str
    vector: str
    """The rating of the worked example."""
    score: str
    level: RiskLevel
    residual_vector: str
    residual_score: str
    residual_level: RiskLevel
    changes: dict[str, tuple[str, str]]
    """The fields the residual changes: field, scale and member."""
    partial: str
    """The residual vector of the changes above, without the prefix."""
    unknown_value: str
    """A metric with an unknown value: `AV:Q`."""
    prefix: str

    @property
    def scheme_module(self) -> ModuleType:
        return importlib.import_module(f"threatweaver.rating.{self.module}")


V31 = Version(
    module="cvss31",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    score="7.5",
    level=RiskLevel.HIGH,
    residual_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:N",
    residual_score="4.4",
    residual_level=RiskLevel.MEDIUM,
    changes={
        "privileges_required": ("PrivilegesRequired", "HIGH"),
        "attack_complexity": ("AttackComplexity", "HIGH"),
    },
    partial="PR:H/AC:H",
    unknown_value="AV:Q",
    prefix="CVSS:3.1",
)

V40 = Version(
    module="cvss40",
    vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    score="8.7",
    level=RiskLevel.HIGH,
    residual_vector="CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    residual_score="5.9",
    residual_level=RiskLevel.MEDIUM,
    changes={
        "privileges_required": ("PrivilegesRequired", "HIGH"),
        "attack_requirements": ("AttackRequirements", "PRESENT"),
    },
    partial="PR:H/AT:P",
    unknown_value="AV:Q",
    prefix="CVSS:4.0",
)

VERSIONS = [V31, V40]


def classes(version: Version) -> tuple[Any, Any, Any]:
    """The module, the rating class and the residual class of a version."""
    module = version.scheme_module
    stem = {"cvss31": "Cvss31", "cvss40": "Cvss40"}[version.module]
    return module, getattr(module, f"{stem}Rating"), getattr(module, f"{stem}Residual")


def typed_rating(version: Version) -> Any:
    """The rating of the worked example as typed fields, with rationales."""
    module, rating, _ = classes(version)
    fields: dict[str, Any] = {}
    for part in version.vector.split("/")[1:]:
        abbreviation, value = part.split(":")
        for metric in module._SPECIFICATION.metrics:
            if metric.abbreviation == abbreviation:
                fields[metric.field] = metric.values[value].because(
                    f"Reason for {abbreviation}."
                )
    return rating(**fields)


def model_of(version: Version, **keywords: Any) -> Model[Any]:
    return Model(
        "shop",
        "Web shop",
        profile=three_rules.profile.extended("shop", no_audit_logging),
        rating_scheme=version.scheme_module.scheme,
        flows=[f_order, f_confirm],
        boundaries=[internet, cloud],
        **keywords,
    )


def rationales(version: Version) -> dict[str, str]:
    return {
        part.split(":")[0]: f"Reason for {part.split(':')[0]}."
        for part in version.vector.split("/")[1:]
    }


def treated(version: Version) -> tuple[Model[Any], Assessment[Any]]:
    """Section 2: the rating and a mitigation with a residual."""
    module, _, _ = classes(version)
    model = model_of(version)
    assessment = Assessment(model)
    residual_fields: dict[str, Any] = {}
    for field, (scale, member) in version.changes.items():
        residual_fields[field] = getattr(getattr(module, scale), member).because(
            f"Changed {field}."
        )
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        typed_rating(version)
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[order_signing],
            residual=classes(version)[1].residual(**residual_fields),
        )
    )
    return model, assessment


@pytest.fixture(params=VERSIONS, ids=lambda version: version.module)
def version(request: pytest.FixtureRequest) -> Version:
    return request.param


# -- scores, levels and views -----------------------------------------------------


def test_score_level_and_vector_are_in_the_views(version: Version) -> None:
    analysis = analyze(*treated(version))
    threat = analysis.threat(TAMPERING)
    assert threat.rating is not None and threat.residual is not None
    assert threat.rating.value == Decimal(version.score)
    assert threat.rating.level is version.level
    assert threat.rating.vector == version.vector
    assert threat.residual.value == Decimal(version.residual_score)
    assert threat.residual.level is version.residual_level
    assert threat.residual.vector == version.residual_vector
    changed = {factor.name for factor in threat.residual.factors if factor.changed}
    assert changed == set(version.changes)
    assert not any(factor.changed for factor in threat.rating.factors)
    assert (
        str(threat) == f"{TAMPERING}: treated, mitigate, risk {version.level.name}"
        f" ({version.score}) -> {version.residual_level.name}"
        f" ({version.residual_score})"
    )


def test_a_score_keeps_its_decimals(version: Version) -> None:
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(typed_rating(version))
    threat = analyze(model, assessment).threat(TAMPERING)
    assert threat.rating is not None and threat.rating.value is not None
    assert str(threat.rating.value) == version.score
    assert isinstance(threat.rating.value, Decimal)


def test_the_ir_of_a_cvss_scheme_has_no_steps(version: Version) -> None:
    ir = lower(model_of(version))["rating_scheme"]
    assert ir["kind"] == {"cvss31": "cvss-3.1", "cvss40": "cvss-4.0"}[version.module]
    assert ir["level"] is None and ir["value"] is None
    assert ir["levels"] == "threatweaver.rating.RiskLevel"
    module = version.scheme_module
    assert [factor["name"] for factor in ir["factors"]] == [
        metric.field for metric in module._SPECIFICATION.metrics
    ]
    assert ir["id"] == f"threatweaver.rating.{version.module}"


def test_an_elimination_has_no_value_and_no_vector(version: Version) -> None:
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat("STRIDE.R.no-audit-logging@orders/api").treat(
        Eliminate("Audit logging is on.", change_reference="ADR-12")
    )
    threat = analyze(model, assessment).threat("STRIDE.R.no-audit-logging@orders/api")
    residual = threat.residual
    assert residual is not None
    assert (residual.factors, residual.level, residual.value, residual.vector) == (
        (),
        RiskLevel.NONE,
        None,
        None,
    )


def test_a_score_of_zero_is_level_none(version: Version) -> None:
    module, rating, _ = classes(version)
    # Every impact metric `NONE` gives 0.0 in both versions.
    abbreviations = {
        metric.abbreviation: metric for metric in module._SPECIFICATION.metrics
    }
    fields = {
        metric.field: metric.values[
            version.vector.split(f"/{metric.abbreviation}:")[1][0]
        ]
        for metric in abbreviations.values()
    }
    for name, metric in abbreviations.items():
        if name in {"C", "I", "A", "VC", "VI", "VA", "SC", "SI", "SA"}:
            fields[metric.field] = metric.values["N"]
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(rating(**fields))
    threat = analyze(model, assessment).threat(TAMPERING)
    assert threat.rating is not None
    assert str(threat.rating.value) == "0.0"
    assert threat.rating.level is RiskLevel.NONE


# -- vector strings ---------------------------------------------------------------


def test_a_vector_gives_the_typed_rating(version: Version) -> None:
    # Variation 11.
    _, rating, _ = classes(version)
    parsed = rating.from_vector(version.vector, rationales=rationales(version))
    assert parsed == typed_rating(version)
    assert isinstance(parsed, rating)


def test_a_vector_without_rationales_has_none(version: Version) -> None:
    _, rating, _ = classes(version)
    parsed = rating.from_vector(version.vector)
    assert all(not hasattr(value, "rationale") for value in parsed.factors().values())


def test_a_partial_vector_gives_the_residual(version: Version) -> None:
    module, rating, residual_class = classes(version)
    result = rating.residual_from_vector(version.partial)
    assert isinstance(result, residual_class)
    assert isinstance(result, Residual)
    assert set(result.factors()) == set(version.changes)
    with_rationale = rating.residual_from_vector(
        version.partial, rationales={"PR": "Needs the key."}
    )
    assert with_rationale.factors()["privileges_required"].rationale == "Needs the key."
    assert module.scheme.residual is residual_class


def test_a_residual_vector_gives_the_same_ir_as_the_fields(version: Version) -> None:
    _, rating, _ = classes(version)
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(rating.from_vector(version.vector)).treat(
        Mitigate(
            "Signed.",
            controls=[order_signing],
            residual=rating.residual_from_vector(version.partial),
        )
    )
    other = Assessment(model)
    other.threat(TAMPERING).rate(rating.from_vector(version.vector)).treat(
        Mitigate(
            "Signed.",
            controls=[order_signing],
            residual=classes(version)[2](
                **{
                    field: getattr(getattr(classes(version)[0], scale), member)
                    for field, (scale, member) in version.changes.items()
                }
            ),
        )
    )
    assert lower(model, assessment) == lower(model, other)


def problems(call: Any) -> list[str]:
    with pytest.raises(ModelError) as info:
        call()
    return info.value.problems


def test_the_problems_of_a_vector_are_reported_by_the_call(version: Version) -> None:
    # Variation 12, the parts that don't depend on the version's order.
    _, rating, _ = classes(version)
    prefix = f"{version.prefix} vector"
    parts = version.vector.split("/")
    without_last = "/".join(parts[:-1])
    last = parts[-1].split(":")[0]
    assert problems(lambda: rating.from_vector(without_last)) == [
        f"{prefix}: metric '{last}' is missing"
    ]
    replaced = "/".join([parts[0], "AV:Q", *parts[2:]])
    assert problems(lambda: rating.from_vector(replaced)) == [
        f"{prefix}: unknown value 'Q' of metric 'AV'"
    ]
    twice = f"{version.vector}/AV:N"
    assert problems(lambda: rating.from_vector(twice)) == [
        f"{prefix}: metric 'AV' is given twice"
    ]
    unsupported = f"{version.vector}/E:A"
    assert problems(lambda: rating.from_vector(unsupported)) == [
        f"{prefix}: metric 'E' isn't supported, only Base metrics are"
    ]
    assert rating.from_vector(f"{version.vector}/E:X") == rating.from_vector(
        version.vector
    )
    assert problems(
        lambda: rating.from_vector(version.vector, rationales={"XX": "why"})
    ) == [f"{prefix}: rationale for 'XX', which isn't a Base metric of the vector"]
    assert problems(lambda: rating.from_vector(f"{version.vector}/ZZ:N")) == [
        f"{prefix}: unknown metric 'ZZ'"
    ]
    assert problems(lambda: rating.from_vector(f"{version.vector}/AV")) == [
        f"{prefix}: 'AV' is not a metric:value pair"
    ]


def test_a_vector_reports_all_its_problems_at_once(version: Version) -> None:
    _, rating, _ = classes(version)
    prefix = f"{version.prefix} vector"
    parts = version.vector.split("/")
    broken = "/".join(["CVSS:9.9", "AV:Q", *parts[3:], "E:A"])
    found = problems(lambda: rating.from_vector(broken))
    assert f"{prefix}: expected the prefix '{version.prefix}', got 'CVSS:9.9'" in found
    assert f"{prefix}: unknown value 'Q' of metric 'AV'" in found
    assert f"{prefix}: metric 'E' isn't supported, only Base metrics are" in found
    assert f"{prefix}: metric '{parts[2].split(':')[0]}' is missing" in found
    assert len(found) == 4


def test_a_vector_that_is_not_a_string_is_a_problem(version: Version) -> None:
    _, rating, _ = classes(version)
    found = problems(lambda: rating.from_vector(3))
    assert found == [f"{version.prefix} vector: the vector must be a string, got 3"]
    found = problems(lambda: rating.from_vector(version.vector, rationales={"AV": 3}))
    assert found == [f"{version.prefix} vector: the rationale for 'AV' isn't a string"]


def test_the_problems_of_a_residual_vector(version: Version) -> None:
    _, rating, _ = classes(version)
    prefix = f"{version.prefix} residual vector"
    assert problems(lambda: rating.residual_from_vector("")) == [
        f"{prefix}: the vector has no Base metric"
    ]
    assert problems(lambda: rating.residual_from_vector("PR:H/PR:L")) == [
        f"{prefix}: metric 'PR' is given twice"
    ]
    assert problems(lambda: rating.residual_from_vector("PR:Q/E:A/ZZ:N")) == [
        f"{prefix}: unknown value 'Q' of metric 'PR'",
        f"{prefix}: metric 'E' isn't supported, only Base metrics are",
        f"{prefix}: unknown metric 'ZZ'",
    ]
    assert problems(
        lambda: rating.residual_from_vector("PR:H", rationales={"AV": "why"})
    ) == [f"{prefix}: rationale for 'AV', which isn't a Base metric of the vector"]
    assert rating.residual_from_vector("PR:H/E:X") == rating.residual_from_vector(
        "PR:H"
    )
    assert problems(lambda: rating.residual_from_vector("E:X")) == [
        f"{prefix}: the vector has no Base metric"
    ]
    assert problems(
        lambda: rating.residual_from_vector("PR:H/E:X", rationales={"E": "why"})
    ) == [f"{prefix}: rationale for 'E', which isn't a Base metric of the vector"]


def test_a_residual_vector_takes_any_order(version: Version) -> None:
    _, rating, _ = classes(version)
    forward = rating.residual_from_vector("AV:L/PR:H")
    backward = rating.residual_from_vector("PR:H/AV:L")
    assert forward == backward


def problems_of_v40(vector: str) -> list[str]:
    return problems(lambda: cvss40.Cvss40Rating.from_vector(vector))


def test_empty_parts_of_a_vector_are_problems() -> None:
    assert problems_of_v40(V40.vector + "/") == [
        "CVSS:4.0 vector: '' is not a metric:value pair"
    ]
    assert problems_of_v40(V40.vector.replace("/AC", "//AC")) == [
        "CVSS:4.0 vector: '' is not a metric:value pair"
    ]


def test_a_vector_of_another_version_names_the_prefix() -> None:
    found = problems_of_v40(V31.vector)
    assert found[0] == "CVSS:4.0 vector: expected the prefix 'CVSS:4.0', got 'CVSS:3.1'"
    assert "CVSS:4.0 vector: metric 'VI' is missing" in found


def test_another_metric_group_comes_after_the_base_metrics() -> None:
    assert problems_of_v40(V40.vector.replace("CVSS:4.0/", "CVSS:4.0/E:X/")) == [
        "CVSS:4.0 vector: the metrics must come in the order AV, AC, AT, PR, UI, VC,"
        " VI, VA, SC, SI, SA"
    ]
    # After them, in the order of Table 23, it is accepted.
    accepted = cvss40.Cvss40Rating.from_vector(V40.vector + "/E:X/CR:X")
    assert accepted == cvss40.Cvss40Rating.from_vector(V40.vector)


# -- residuals that change the scope ----------------------------------------------

SCOPE_UNCHANGED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
SCOPE_CHANGED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"


def residual_of(vector: str, residual: cvss31.Cvss31Residual) -> tuple[str, str]:
    model = model_of(V31)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        cvss31.Cvss31Rating.from_vector(vector)
    ).treat(Mitigate("m", residual=residual))
    threat = next(
        threat
        for threat in analyze(model, assessment).threats
        if threat.rule_id == "STRIDE.T.flow-tampering"
    )
    assert threat.rating is not None
    assert threat.residual is not None
    return (
        f"{threat.rating.value} {threat.rating.level.name}",
        f"{threat.residual.value} {threat.residual.level.name}"
        f" {threat.residual.vector}",
    )


def test_a_residual_that_changes_scope_rescores_privileges_required() -> None:
    # Scope changes the weight of PR:L (0.62 to 0.68) and the impact formula.
    changed = cvss31.Cvss31Rating.residual(scope=cvss31.Scope.CHANGED)
    assert residual_of(SCOPE_UNCHANGED, changed) == (
        "8.8 HIGH",
        f"9.9 CRITICAL {SCOPE_CHANGED}",
    )
    unchanged = cvss31.Cvss31Rating.residual(scope=cvss31.Scope.UNCHANGED)
    assert residual_of(SCOPE_CHANGED, unchanged) == (
        "9.9 CRITICAL",
        f"8.8 HIGH {SCOPE_UNCHANGED}",
    )


def test_a_residual_value_is_a_decimal_with_one_place() -> None:
    model = model_of(V31)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        cvss31.Cvss31Rating.from_vector(SCOPE_UNCHANGED)
    ).treat(
        Mitigate("m", residual=cvss31.Cvss31Rating.residual(scope=cvss31.Scope.CHANGED))
    )
    threat = next(
        threat
        for threat in analyze(model, assessment).threats
        if threat.rule_id == "STRIDE.T.flow-tampering"
    )
    assert threat.residual is not None
    assert threat.residual.value == Decimal("9.9")
    assert threat.residual.level is RiskLevel.CRITICAL


# -- lints and the report -----------------------------------------------------------


def test_one_finding_lists_the_factors_without_a_rationale(version: Version) -> None:
    # Variation 27.
    module, rating, _ = classes(version)
    kept = {"AV", "PR", "VI" if version.module == "cvss40" else "I"}
    reasons = {
        abbreviation: "Because."
        for abbreviation in rationales(version)
        if abbreviation in kept
    }
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        rating.from_vector(version.vector, rationales=reasons)
    ).treat(
        Mitigate(
            "Signed.",
            controls=[order_signing],
            residual=rating.residual_from_vector(
                version.partial,
                rationales={
                    "PR": "Needs the key.",
                    **{
                        key: "Changed."
                        for key in ("AC", "AT")
                        if key in version.partial
                    },
                },
            ),
        )
    )
    analysis = analyze(model, assessment)
    findings = [
        finding
        for finding in analysis.lints
        if finding.lint is Lint.FACTOR_WITHOUT_RATIONALE
    ]
    missing = [
        metric.field
        for metric in module._SPECIFICATION.metrics
        if metric.abbreviation not in kept
    ]
    listed = ", ".join(f"'{name}'" for name in missing)
    assert [finding.message for finding in findings] == [
        f"threat '{TAMPERING}': the rating factors {listed} have no rationale"
    ]


def test_the_report_names_first_and_shows_score_and_vector(version: Version) -> None:
    pdf = analyze(*treated(version)).report(creation_date=DATE)
    text = "".join(text_of(pdf).split())
    assert "CVSSisownedbyFIRST.Org,Inc.(FIRST)andusedbypermission." in text
    assert f"{version.level.name}({version.score})" in text
    assert (
        f"{version.level.name}({version.score})→{version.residual_level.name}"
        f"({version.residual_score})" in text
    )
    assert f"Vector:{version.vector}" in text
    assert f"Vector:{version.residual_vector}" in text
    assert "(changed)" in text


def test_a_report_without_cvss_has_no_first_note() -> None:
    from test_rating_schemes import section_1

    pdf = analyze(*section_1()).report(creation_date=DATE)
    assert "FIRST" not in text_of(pdf)


def test_untreated_cvss_threats_have_no_residual_and_the_lint_runs() -> None:
    version = V31
    _, rating, _ = classes(version)
    model = model_of(version)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        rating.from_vector(version.vector, rationales=rationales(version))
    )
    analysis = analyze(model, assessment)
    threat = analysis.threat(TAMPERING)
    assert threat.residual is None
    assert str(threat) == f"{TAMPERING}: rated, risk HIGH (7.5)"


def test_a_v31_vector_takes_any_order_but_only_its_own_version() -> None:
    # Variation 13.
    _, rating, _ = classes(V31)
    shuffled = "CVSS:3.1/A:N/I:H/C:N/S:U/UI:N/PR:N/AC:L/AV:N"
    assert rating.from_vector(shuffled) == rating.from_vector(V31.vector)
    old = V31.vector.replace("CVSS:3.1", "CVSS:3.0")
    assert problems(lambda: rating.from_vector(old)) == [
        "CVSS:3.1 vector: expected the prefix 'CVSS:3.1', got 'CVSS:3.0'"
    ]


def test_v40_metrics_must_come_in_the_order_of_the_specification() -> None:
    _, rating, _ = classes(V40)
    parts = V40.vector.split("/")
    swapped = "/".join([parts[0], parts[2], parts[1], *parts[3:]])
    assert problems(lambda: rating.from_vector(swapped)) == [
        "CVSS:4.0 vector: the metrics must come in the order AV, AC, AT, PR, UI,"
        " VC, VI, VA, SC, SI, SA"
    ]


def test_a_residual_with_the_same_level_and_a_higher_score_is_above_the_rating() -> (
    None
):
    # Variation 10: 5.1 MEDIUM rated, 6.9 MEDIUM after the treatment.
    _, rating, _ = classes(V40)
    model = model_of(V40)
    assessment = Assessment(model)
    low = V40.vector.replace("PR:N", "PR:H").replace("VI:H", "VI:L")
    assessment.threat(TAMPERING).rate(rating.from_vector(low)).treat(
        Mitigate(
            "Signed.",
            controls=[order_signing],
            residual=rating.residual_from_vector("PR:N"),
        )
    )
    analysis = analyze(model, assessment)
    threat = analysis.threat(TAMPERING)
    assert threat.rating is not None and threat.residual is not None
    assert (threat.rating.value, threat.residual.value) == (
        Decimal("5.1"),
        Decimal("6.9"),
    )
    assert threat.rating.level is threat.residual.level is RiskLevel.MEDIUM
    messages = [
        finding.message
        for finding in analysis.lints
        if finding.lint is Lint.RESIDUAL_ABOVE_RATING
    ]
    assert messages == [
        f"threat '{TAMPERING}': the residual risk MEDIUM (6.9) is above the rating"
        " MEDIUM (5.1)"
    ]


def test_the_crate_rounding_difference_is_documented_by_the_value() -> None:
    # Variation 14: the crate gives 8.6, FIRST's web calculator shows 8.5.
    _, rating, _ = classes(V40)
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H"
    model = model_of(V40)
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(rating.from_vector(vector))
    threat = analyze(model, assessment).threat(TAMPERING)
    assert threat.rating is not None
    assert threat.rating.value == Decimal("8.6")
    assert threat.rating.level is RiskLevel.HIGH


def test_a_cvss31_residual_in_a_v40_model_is_a_lowering_problem() -> None:
    # Variation 9.
    model = model_of(V40)
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(classes(V40)[1].from_vector(V40.vector)).treat(
        Mitigate(
            "Signed.",
            controls=[order_signing],
            residual=classes(V31)[1].residual(),
        )
    )
    with pytest.raises(ModelError) as info:
        lower(model, assessment)
    assert any(
        "Cvss31Residual is not a residual of the scheme"
        " 'threatweaver.rating.cvss40'" in problem
        for problem in info.value.problems
    )

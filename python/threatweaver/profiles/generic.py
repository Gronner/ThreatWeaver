"""The `generic` profile: STRIDE for each element, rated with CVSS v4.0.

The rules follow the chart of Hernan, Lambert, Ostwald and Shostack ("Uncover
Security Design Flaws Using the STRIDE Approach", MSDN Magazine, 2006; Shostack,
"Threat Modeling: Designing for Security", 2014, Appendix B). An external entity can
have the threats S and R, a process S, T, R, I, D and E, a data store T, R, I and D,
and a flow T, I and D.

A rule without a condition is a reminder: each element of its type gets the threat.
The other rules look at the assets and properties of the element. If one of these is
unset, the threat can be undecided (`Threat.undecided`).

The IDs of the rules are ``STRIDE.<letter>.<element type>``, e.g. ``STRIDE.T.flow`` for
`tampering_flow`.
"""

from __future__ import annotations

from threatweaver.lints import Lint, LintConfig, LintLevel
from threatweaver.model import Asset, DataStore, ExternalEntity, Flow, Process
from threatweaver.profiles import Profile
from threatweaver.props import FlowProps, Level
from threatweaver.rating import RiskLevel
from threatweaver.rating.cvss40 import scheme
from threatweaver.rules import Rule, Stride

__all__ = [
    "denial_of_service_data_store",
    "denial_of_service_flow",
    "denial_of_service_process",
    "disclosure_data_store",
    "disclosure_flow",
    "disclosure_process",
    "elevation_of_privilege_process",
    "profile",
    "repudiation_data_store",
    "repudiation_external_entity",
    "repudiation_process",
    "spoofing_external_entity",
    "spoofing_process",
    "tampering_data_store",
    "tampering_flow",
    "tampering_process",
]

_DATA = "{{ data | map(attribute='name') | join(', ') }}"

spoofing_external_entity = Rule(
    id="STRIDE.S.external-entity",
    category=Stride.SPOOFING,
    target=ExternalEntity,
    title="{{ target.name }} can be spoofed",
    description="An attacker may pose as {{ target.name }}.",
)
"""Someone poses as the external entity. For every external entity."""

repudiation_external_entity = Rule(
    id="STRIDE.R.external-entity",
    category=Stride.REPUDIATION,
    target=ExternalEntity,
    title="{{ target.name }} can deny its actions",
    description=(
        "{{ target.name }} may deny having sent or done something. Check whether"
        " the system can prove otherwise."
    ),
)
"""The external entity denies what it did. For every external entity."""

spoofing_process = Rule(
    id="STRIDE.S.process",
    category=Stride.SPOOFING,
    target=Process,
    title="{{ target.name }} can be spoofed",
    description=(
        "An attacker may pose as {{ target.name }} to the elements it talks to."
    ),
)
"""Someone poses as the process. For every process."""

tampering_process = Rule(
    id="STRIDE.T.process",
    category=Stride.TAMPERING,
    target=Process,
    title="{{ target.name }} can be tampered with",
    description=(
        "An attacker may change the code, the configuration or the memory of"
        " {{ target.name }}."
    ),
)
"""Someone changes the process or its configuration. For every process."""

repudiation_process = Rule(
    id="STRIDE.R.process",
    category=Stride.REPUDIATION,
    target=Process,
    title="Actions of {{ target.name }} can be denied",
    description=(
        "{{ target.name }} may act without leaving a record that ties the action"
        " to whoever caused it."
    ),
)
"""The process acts without a record of who caused it. For every process."""

disclosure_process = Rule(
    id="STRIDE.I.process",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Process,
    title="{{ target.name }} can disclose information",
    description=(
        "{{ target.name }} may reveal information to someone who shouldn't see it,"
        " for example through errors, logs or side channels."
    ),
)
"""The process reveals information. For every process."""

denial_of_service_process = Rule(
    id="STRIDE.D.process",
    category=Stride.DENIAL_OF_SERVICE,
    target=Process,
    title="{{ target.name }} can be made unavailable",
    description=(
        "An attacker may keep {{ target.name }} from serving requests, for example"
        " by exhausting its resources."
    ),
)
"""The process is made unavailable. For every process."""

elevation_of_privilege_process = Rule(
    id="STRIDE.E.process",
    category=Stride.ELEVATION_OF_PRIVILEGE,
    target=Process,
    title="{{ target.name }} can be made to do more than intended",
    description=(
        "An attacker may make {{ target.name }} do something that its caller isn't"
        " allowed to do."
    ),
)
"""The process does more than its caller is allowed to do. For every process."""

tampering_data_store = Rule(
    id="STRIDE.T.data-store",
    category=Stride.TAMPERING,
    target=DataStore,
    when=DataStore.data.any(Asset.integrity >= Level.MEDIUM),
    title="Data in {{ target.name }} can be tampered with",
    description=f"An attacker may change {_DATA} in {{{{ target.name }}}}.",
)
"""Someone changes data in the store. For a data store that holds an asset with
an integrity of `Level.MEDIUM` or higher."""

repudiation_data_store = Rule(
    id="STRIDE.R.data-store",
    category=Stride.REPUDIATION,
    target=DataStore,
    title="Actions on {{ target.name }} can be denied",
    description=(
        "This threat applies only if the store holds logs. Entries of the log may"
        " be changed or deleted in {{ target.name }} without a trace."
    ),
)
"""Someone changes the log without a trace. For every data store, although it only
applies to one with logs."""

disclosure_data_store = Rule(
    id="STRIDE.I.data-store",
    category=Stride.INFORMATION_DISCLOSURE,
    target=DataStore,
    when=DataStore.data.any(Asset.confidentiality >= Level.HIGH),
    title="Data in {{ target.name }} can be disclosed",
    description=f"Someone who shouldn't may read {_DATA} in {{{{ target.name }}}}.",
)
"""Someone reads data in the store. For a data store that holds an asset with a
confidentiality of `Level.HIGH`."""

denial_of_service_data_store = Rule(
    id="STRIDE.D.data-store",
    category=Stride.DENIAL_OF_SERVICE,
    target=DataStore,
    when=DataStore.data.any(Asset.availability >= Level.MEDIUM),
    title="{{ target.name }} can be made unavailable",
    description=f"{{{{ target.name }}}} may become unavailable, and with it {_DATA}.",
)
"""The data store is made unavailable. For a data store that holds an asset with an
availability of `Level.MEDIUM` or higher."""

tampering_flow = Rule(
    id="STRIDE.T.flow",
    category=Stride.TAMPERING,
    target=Flow,
    when=~FlowProps.authenticated & Flow.crosses_boundary,
    title="Data on {{ target.name }} can be tampered with",
    description=(
        "{{ target.name }} crosses a trust boundary. An attacker may change or"
        " forge messages without the receiver detecting it."
    ),
)
"""Someone changes or forges data on the way. For a flow that crosses a trust
boundary and isn't `FlowProps.authenticated`."""

disclosure_flow = Rule(
    id="STRIDE.I.flow",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Flow,
    when=~FlowProps.encrypted & Flow.data.any(Asset.confidentiality >= Level.HIGH),
    title="Data on {{ target.name }} can be disclosed",
    description=(
        "An attacker may read sensitive data in transit."
        f" Data carried by {{{{ target.name }}}}: {_DATA}."
    ),
)
"""Someone reads data on the way. For a flow that isn't `FlowProps.encrypted` and
carries an asset with a confidentiality of `Level.HIGH`."""

denial_of_service_flow = Rule(
    id="STRIDE.D.flow",
    category=Stride.DENIAL_OF_SERVICE,
    target=Flow,
    when=Flow.data.any(Asset.availability >= Level.MEDIUM),
    title="{{ target.name }} can be disrupted",
    description=(
        "An attacker may block or delay {{ target.name }}."
        f" Data carried by the flow: {_DATA}."
    ),
)
"""Someone blocks or delays the flow. For a flow that carries an asset with an
availability of `Level.MEDIUM` or higher."""

profile = Profile(
    "generic",
    rules=[
        spoofing_external_entity,
        repudiation_external_entity,
        spoofing_process,
        tampering_process,
        repudiation_process,
        disclosure_process,
        denial_of_service_process,
        elevation_of_privilege_process,
        tampering_data_store,
        repudiation_data_store,
        disclosure_data_store,
        denial_of_service_data_store,
        tampering_flow,
        disclosure_flow,
        denial_of_service_flow,
    ],
    rating_scheme=scheme,
    lints=LintConfig(
        {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
        untreated_risk_above=RiskLevel.HIGH,
    ),
)
"""The profile. Its ratings are CVSS v4.0, see `threatweaver.rating.cvss40`. It sets
`Lint.UNTREATED_RISK_ABOVE` to `LintLevel.WARN`, for `RiskLevel.HIGH` and higher."""

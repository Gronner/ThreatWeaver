"""The `generic` profile: STRIDE rules and the simple rating scheme.

Only a subset so far.
"""

from __future__ import annotations

from threatweaver.model import DataAsset, ExternalEntity, Flow
from threatweaver.profiles import Profile
from threatweaver.props import FlowProps, Level
from threatweaver.rating import simple as simple_scheme
from threatweaver.rules import Rule, Stride

spoofing = Rule(
    id="STRIDE.S.external-entity",
    category=Stride.SPOOFING,
    target=ExternalEntity,
    title="{{ target.name }} can be spoofed",
    description="An attacker may pose as {{ target.name }}.",
)

flow_tampering = Rule(
    id="STRIDE.T.flow-tampering",
    category=Stride.TAMPERING,
    target=Flow,
    when=~FlowProps.encrypted & Flow.crosses_boundary,
    title="Data on {{ target.name }} can be tampered with",
    description="{{ target.name }} crosses a trust boundary without encryption.",
)

unencrypted_confidential_flow = Rule(
    id="STRIDE.I.unencrypted-confidential-flow",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Flow,
    when=~FlowProps.encrypted & Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
    title="Confidential data sent unencrypted over {{ target.name }}",
    description="{{ data | map(attribute='name') | join(', ') }} is sent unencrypted.",
)

profile = Profile(
    "generic",
    rules=[spoofing, flow_tampering, unencrypted_confidential_flow],
    rating_scheme=simple_scheme,
)

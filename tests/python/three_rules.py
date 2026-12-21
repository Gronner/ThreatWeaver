"""The three rules and profiles that most tests use.

They are copies of the first rules of the `generic` profile, with their IDs of
work package 1. The tests that need exactly these three rules use them, so
growing or renaming the rule set of the built-in profiles doesn't change the web
shop fixture, its goldens or the expectations of those tests. The built-in
profiles have their own tests.
"""

from __future__ import annotations

from threatweaver.model import Asset, ExternalEntity, Flow
from threatweaver.profiles import Profile
from threatweaver.props import FlowProps, Level
from threatweaver.rating import simple as simple_scheme
from threatweaver.rating.cvss40 import scheme as cvss40_scheme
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
    when=~FlowProps.encrypted & Flow.data.any(Asset.confidentiality >= Level.HIGH),
    title="Confidential data sent unencrypted over {{ target.name }}",
    description="{{ data | map(attribute='name') | join(', ') }} is sent unencrypted.",
)

RULES = [spoofing, flow_tampering, unencrypted_confidential_flow]

profile = Profile("three-rules", rules=RULES, rating_scheme=simple_scheme)
"""The three rules with the simple scheme and no lint defaults."""

cvss_profile = Profile("three-rules-cvss", rules=RULES, rating_scheme=cvss40_scheme)
"""The three rules with CVSS v4.0 and no lint defaults."""

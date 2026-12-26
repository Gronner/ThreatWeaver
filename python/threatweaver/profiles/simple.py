"""The `simple` profile: the STRIDE rules of `generic` with the simple rating scheme.

It has the same rules and lint levels as `generic`. So an entry of an assessment also
names a threat with a rule of `generic`, e.g. `generic.tampering_flow`.
"""

from __future__ import annotations

from threatweaver.profiles import Profile, generic
from threatweaver.rating import simple as simple_scheme

__all__ = ["profile"]

profile = Profile(
    "simple",
    rules=generic.profile.rules,
    rating_scheme=simple_scheme,
    lints=generic.profile.lints,
)
"""The profile. Its ratings are a `SimpleRating`, which is the risk level itself."""

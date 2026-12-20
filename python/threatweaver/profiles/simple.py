"""The `simple` profile: the STRIDE rules of `generic` and the simple scheme.

It holds the same rule objects as `generic`, so an entry names a threat with
`generic.flow_tampering` under either profile (chapter 8.7).
"""

from __future__ import annotations

from threatweaver.profiles import Profile, generic
from threatweaver.rating import simple as simple_scheme

profile = Profile("simple", rules=generic.profile.rules, rating_scheme=simple_scheme)

"""Two rating classes with the same factors, and residual classes that name them.

In a module of its own, since a name in quotes is looked up in the module of the
class that uses it. `test_rating_scheme_problems.py` has other classes with the
same names.
"""

from __future__ import annotations

from threatweaver.rating import Factor, Rating, Residual, Scale


class Amount(Scale):
    LITTLE = 1
    MUCH = 2


class FirstRating(Rating):
    amount: Factor[Amount]


class SecondRating(Rating):
    amount: Factor[Amount]


class NamedFirst(Residual["FirstRating"]):
    amount: Factor[Amount] | None = None


class NamedSecond(Residual["SecondRating"]):
    amount: Factor[Amount] | None = None

# CVSS

The schemes for the Base metrics of the Common Vulnerability Scoring System, which
belongs to [FIRST](https://www.first.org/cvss/). The score is the risk value, and the
severity rating is the risk level, a `RiskLevel`.

Each metric is a factor with a scale. The names of the scales are the same in both
modules, so import the module: `from threatweaver.rating import cvss40`. The numbers of
the members give their order and aren't a part of CVSS.

## CVSS v4.0

The scheme of the profile `generic`. The
[specification](https://www.first.org/cvss/v4-0/specification-document) explains the
metrics and their values.

```{eval-rst}
.. module:: threatweaver.rating.cvss40

.. data:: scheme
   :type: RatingScheme[Cvss40Rating, Cvss40Residual]

   The rating scheme, e.g. for the argument `rating_scheme` of a model or a profile.

.. autoclass:: Cvss40Rating
   :show-inheritance:

.. autoclass:: Cvss40Residual
   :show-inheritance:

.. autoclass:: AttackVector

.. autoclass:: AttackComplexity

.. autoclass:: AttackRequirements

.. autoclass:: PrivilegesRequired

.. autoclass:: UserInteraction

.. autoclass:: Impact
```

## CVSS v3.1

The [specification](https://www.first.org/cvss/v3-1/specification-document) explains the
metrics and their values.

```{eval-rst}
.. module:: threatweaver.rating.cvss31

.. data:: scheme
   :type: RatingScheme[Cvss31Rating, Cvss31Residual]

   The rating scheme, e.g. for the argument `rating_scheme` of a model or a profile.

.. autoclass:: Cvss31Rating
   :show-inheritance:

.. autoclass:: Cvss31Residual
   :show-inheritance:

.. autoclass:: AttackVector

.. autoclass:: AttackComplexity

.. autoclass:: PrivilegesRequired

.. autoclass:: UserInteraction

.. autoclass:: Scope

.. autoclass:: Impact
```

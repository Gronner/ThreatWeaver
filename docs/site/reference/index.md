# Python reference

The reference has all public names of ThreatWeaver. What isn't here can change in
every version.

- [Model](model.md): elements, components, trust boundaries, assets, controls and
  assumptions
- [Properties](properties.md): property schemas for elements and assets
- [Rules](rules.md): rules, their conditions, and manual threats
- [Profiles](profiles.md): sets of rules, and the built-in ones
- [Rating](rating.md): rating schemes, and how to create one
- [CVSS](cvss.md): the rating schemes for CVSS v4.0 and v3.1
- [Assessment](assessment.md): ratings, treatments and verifications
- [Analysis](analysis.md): running an analysis, and its result
- [Lints](lints.md): checks over the model and the assessment
- [Exceptions](errors.md)

## Importing names

The names that most models need are in `threatweaver`, e.g.
`from threatweaver import Flow`. The reference shows them there. These modules have
the same names, too:

| Module | Pages |
|--------|-------|
| `threatweaver.model` | [Model](model.md) |
| `threatweaver.props` | [Properties](properties.md), without `Prop` and `prop` |
| `threatweaver.rules` | [Rules](rules.md) |
| `threatweaver.assessment` | [Assessment](assessment.md) |
| `threatweaver.analysis` | [Analysis](analysis.md) |
| `threatweaver.lints` | [Lints](lints.md) |
| `threatweaver.errors` | [Exceptions](errors.md) |
| `threatweaver.rating` | [Rating](rating.md) |
| `threatweaver.profiles` | [Profiles](profiles.md), without the rules |

The other names of `threatweaver.rating` and `threatweaver.profiles`, the built-in
profiles and CVSS are only in the module that the reference shows.

## Mistakes in a model

Creating an object of a model, a rule or an assessment mostly raises no exception
for a wrong argument. `analyze` checks the objects and raises one `ModelError` with
all problems that it found. The next call can find others, since some checks only
run if the ones before find nothing. The reference says so where a call raises an
exception itself.

A type checker such as pyright finds many mistakes before that, for example an
argument of a wrong type.

## Version

```{eval-rst}
.. currentmodule:: threatweaver

.. autodata:: __version__
   :no-value:
```

```{toctree}
:hidden:

model
properties
rules
profiles
rating
cvss
assessment
analysis
lints
errors
```

# Analysis

`analyze` finds the threats of a model and returns the result. The other classes are
the parts of the result. They can't be changed.

## Running an analysis

```{eval-rst}
.. currentmodule:: threatweaver

.. autofunction:: analyze

.. autoclass:: Analysis
```

## Threats

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Threat

.. autoclass:: Status

.. autoclass:: EliminatedThreat

.. autoclass:: Orphan

.. autoclass:: OrphanReason
```

## Decisions about a threat

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: TriageView

.. autoclass:: RatingView

.. autoclass:: FactorView

.. autoclass:: TreatmentView

.. autoclass:: VerificationView
```

## Controls and assumptions

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: ControlView

.. autoclass:: ControlState

.. autoclass:: AssumptionView
```

## Lint findings

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: LintFinding
```

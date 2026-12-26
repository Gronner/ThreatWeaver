# Rating

A rating scheme computes the risk level of a threat from factors. A model uses the
scheme of its profile or one of its own.

## Values and scales

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Scale

.. autoclass:: RiskLevel
   :show-inheritance:

.. autoclass:: Rated
```

## The simple scheme

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: SimpleRating
   :show-inheritance:
.. currentmodule:: threatweaver.rating

.. autodata:: simple
   :no-value:

.. autoclass:: SimpleResidual
   :show-inheritance:
```

## A matrix

```{eval-rst}
.. currentmodule:: threatweaver.rating

.. autofunction:: matrix

.. autoclass:: MatrixRating
   :show-inheritance:

.. autoclass:: MatrixResidual
   :show-inheritance:
```

## Schemes of your own

```{eval-rst}
.. currentmodule:: threatweaver.rating

.. autofunction:: composed_scheme

.. autoclass:: RatingScheme
   :exclude-members: kind, problems

.. autoclass:: Rating

.. autoclass:: Residual

.. autotype:: Factor
```

## Steps

A step computes a value from factors or from other steps. `Step` is what an argument
can be.

```{eval-rst}
.. currentmodule:: threatweaver.rating

.. autotype:: Step

.. autoclass:: Sum

.. autoclass:: Max

.. autoclass:: Min

.. autoclass:: Lookup

.. autoclass:: Matrix

.. autoclass:: Thresholds
```

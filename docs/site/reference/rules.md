# Rules

Rules find threats. A threat that no rule can find is a `ManualThreat`.

## Rules and manual threats

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Rule

.. autoclass:: ManualThreat

.. autoclass:: Stride
```

## Conditions

A property on its class is an expression, e.g. `FlowProps.encrypted`. So is
everything that is computed from it. You only need these classes by name to
annotate a function that builds a condition.

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Expr
   :exclude-members: node
   :special-members: __eq__, __ne__, __lt__, __le__, __gt__, __ge__, __and__, __or__, __invert__

.. autoclass:: ListExpr

.. autoclass:: PairExpr
```

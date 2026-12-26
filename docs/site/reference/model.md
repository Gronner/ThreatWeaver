# Model

The parts of a threat model. Import them from `threatweaver`.

## Model

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Model
```

## Elements

The nodes and the edges of the data flow diagram.

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Element
   :exclude-members: assets, affected_assets

   .. autoattribute:: assets
      :annotation: : list[Asset]

   .. autoattribute:: affected_assets
      :annotation: : list[Asset]

.. autoclass:: ExternalEntity
   :show-inheritance:

.. autoclass:: Process
   :show-inheritance:

.. autoclass:: DataStore
   :show-inheritance:
   :exclude-members: data

   .. autoattribute:: data
      :annotation: : list[Asset]

.. autoclass:: Flow
   :show-inheritance:
   :exclude-members: data, crosses_boundary, pair

   .. autoattribute:: data
      :annotation: : list[Asset]

   .. autoattribute:: crosses_boundary
      :annotation: : Expr[bool]

   .. autoattribute:: pair
      :annotation: : Flow | None

.. autofunction:: request_response

.. autoclass:: RequestResponse
```

## Components and trust boundaries

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Component
   :exclude-members: all_elements

.. autoclass:: Boundary
```

## Assets and controls

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Asset
   :inherited-members: Schema

.. autoclass:: Control

.. autoclass:: ControlKind
```

## Assumptions

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Assumption

.. autoclass:: AssumptionStatus
```

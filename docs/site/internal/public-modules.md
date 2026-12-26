# Internal names of public modules

These names are in public modules, but not in their `__all__`. Other modules of
ThreatWeaver use them, mainly the [lowering](lowering.md). They aren't public,
even without an underscore.

```{eval-rst}
.. currentmodule:: threatweaver.model

.. autoclass:: AssetBase

.. autofunction:: element_schema

.. autodata:: ASSET_ATTRIBUTES

.. currentmodule:: threatweaver.assessment

.. autoclass:: ThreatReference

.. autoclass:: Triage

.. currentmodule:: threatweaver.lints

.. autofunction:: lints_problem

.. currentmodule:: threatweaver.rating

.. autofunction:: member_name

.. autofunction:: named_members
```

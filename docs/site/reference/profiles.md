# Profiles

A profile has the rules for a model. Two profiles are built in, `generic` and
`simple`.

## Creating a profile

```{eval-rst}
.. currentmodule:: threatweaver

.. autoclass:: Profile
```

## Keeping a value

```{eval-rst}
.. currentmodule:: threatweaver.profiles

.. autodata:: KEEP

.. autoclass:: Keep
```

## The profile `generic`

```{eval-rst}
.. automodule:: threatweaver.profiles.generic
   :no-members:
```

```{eval-rst}
.. currentmodule:: threatweaver.profiles.generic

.. autodata:: profile
   :no-value:

.. autodata:: spoofing_external_entity

.. autodata:: repudiation_external_entity

.. autodata:: spoofing_process

.. autodata:: tampering_process

.. autodata:: repudiation_process

.. autodata:: disclosure_process

.. autodata:: denial_of_service_process

.. autodata:: elevation_of_privilege_process

.. autodata:: tampering_data_store

.. autodata:: repudiation_data_store

.. autodata:: disclosure_data_store

.. autodata:: denial_of_service_data_store

.. autodata:: tampering_flow

.. autodata:: disclosure_flow

.. autodata:: denial_of_service_flow
```

## The profile `simple`

```{eval-rst}
.. automodule:: threatweaver.profiles.simple
   :no-members:
```

```{eval-rst}
.. currentmodule:: threatweaver.profiles.simple

.. autodata:: profile
   :no-value:
```

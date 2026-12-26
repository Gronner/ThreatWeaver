# Native module

The Rust core as Python sees it: a small module that only takes and returns
JSON, bytes and the handle of a result. This page shows its type stubs in
`_core.pyi`. The Rust side is the module [`bindings`](rust:bindings/index.html),
and a change there needs one in the stubs.

```{eval-rst}
.. automodule:: threatweaver._core
   :members:
```

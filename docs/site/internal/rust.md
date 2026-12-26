# Rust core

The crate `threatweaver-core`, which is the native module `threatweaver._core`.
Its documentation is a site of its own that rustdoc creates, with its own
search:

**[Open the documentation of the Rust core](rust:index.html)**

It also has the private items. The name of the crate leads from each of its
pages to the first one, which links back to this section. To build it alone, run
`cargo doc --no-deps --document-private-items`.

An analysis goes through these modules in this order:

| Module | Content |
|--------|---------|
| [`bindings`](rust:bindings/index.html) | What Python calls |
| [`analysis`](rust:analysis/index.html) | Runs the steps below and holds the result |
| [`ir`](rust:ir/index.html) | The types of the IR, and parsing it |
| [`validate`](rust:validate/index.html) | The checks of the IR |
| [`engine`](rust:engine/index.html) | The rules on the elements, which give the threats |
| [`assessment`](rust:assessment/index.html) | The merge of the assessment with the threats |
| [`lint`](rust:lint/index.html) | The lints |

They use these:

| Module | Content |
|--------|---------|
| [`model`](rust:model/index.html) | The IR with lookup tables |
| [`schema`](rust:schema/index.html) | Property schemas and enums |
| [`ids`](rust:ids/index.html) | The syntax of IDs |
| [`render`](rust:render/index.html) | The titles and descriptions of rules |
| [`rating`](rust:rating/index.html) | The rating schemes, with the steps and CVSS |
| [`threat`](rust:threat/index.html) | The type of a threat |
| [`pool`](rust:pool/index.html) | The threads |

[`report`](rust:report/index.html) creates the PDF from a finished analysis.

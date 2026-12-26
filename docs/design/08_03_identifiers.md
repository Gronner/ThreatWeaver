# 8.3 Identifiers

| Kind | Format | Source |
|------|--------|--------|
| Model ID | Any text that isn't empty. It isn't part of any other ID | User-provided |
| Profile ID | Any text. It isn't part of any other ID | Profile author |
| Element ID (local) | `[a-z0-9][a-z0-9-]*` | User-provided |
| Element ID (full) | Local IDs of the enclosing component instances and the element, joined by `/`, e.g. `ota-eu/api` | Derived |
| Component ID | Like an element ID, with the path of the enclosing components in front. Components and DFD elements share a namespace | User-provided local ID, derived full ID |
| Control ID (local) | Like a local element ID | User-provided |
| Control ID (full) | The local ID, with the component path of the component that owns the control in front, like an element: `ota-eu/signing`. Without an owner, the local ID, unique in the whole model | Derived |
| Asset ID (local) | Like a local element ID. Elements and assets have separate ID namespaces | User-provided |
| Asset ID (full) | As for controls: `ota-eu/image` for an asset of the component `ota-eu`, else the local ID | Derived |
| Boundary ID | Like a local element ID. Not namespaced by component, unique in the whole model, so a component function that creates its own boundary puts its ID in front with a `-`: `ota-eu-dmz` | User-provided |
| Assumption ID | Like a local element ID. Not namespaced by component, unique in the whole model | User-provided |
| Rule ID | `[A-Za-z0-9][A-Za-z0-9._-]*`, e.g. `STRIDE.T.flow` | Rule author |
| Manual threat ID (local) | Same character set as rule IDs | User-provided |
| Manual threat ID (full) | The local ID, with the component path of its element in front, like an element: `ota-eu/supply-chain` for a threat on `ota-eu/api`, `supply-chain` for a top-level element. Unique in the whole model. Not the ID of a rule of the profile, because rules and manual threats share the namespace of threat IDs. That only concerns threats on top-level elements, since the path tells the others apart | Derived |
| Threat ID | `<rule-or-threat-id>@<full-element-id>`, e.g. `STRIDE.T.flow@ota-eu/f-sign` | Derived |

- IDs are unique within their namespace. Duplicates are a validation error.
  Reusing the *same* Python object in several places is allowed. Two *different*
  objects in the same namespace with the same full ID are not.
- The component path of a control or an asset comes from the component that
  owns it (`Component(controls=..., assets=...)`), never from the elements that
  use it. Otherwise the ID would change when a second element starts to use the
  control, and assessment entries that reference it would break. The front end
  puts the path in front, so a `/` in a local ID is a problem, reported with the
  ID the user wrote (`control 'a/b'`). Any other invalid character is found by
  the core, which reports the full ID (`control 'web/Sig'`). The core also
  checks that the prefix of an owned control or asset is the path of its
  component.
- Threat IDs are deterministic. They depend only on the rule (or manual threat)
  ID and the element ID, so they stay valid when a rule's wording or condition
  is revised
  ([ADR-0007](../adr/0007-canonical-human-readable-threat-ids.md)). A manual
  threat has one target, so its full ID alone is unique in the model. The element
  part keeps the format of generated threats.
- Short IDs (e.g. `TM-0042`) backed by a lock file are postponed (see the
  [roadmap](../roadmap.md)).
- Changing an element or rule ID changes its threat IDs. Object references
  resolve to the current IDs. Entries that still name the old IDs are orphaned
  unless they document an elimination (8.5).

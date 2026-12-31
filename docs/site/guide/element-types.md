# Create your own element types

The locker opens a door when it gets a signed command. Whoever has the signing
key opens every door, so where the key is kept matters. A plain
[data store](#threatweaver.DataStore) can't say that. A key store can.

A type of your own pays off if you want to record facts that the built-in type
has no property for, or if a rule should look at these elements only. If you
just want another name or description, use a built-in type.

## Declare the types

Derive from [ExternalEntity](#threatweaver.ExternalEntity),
[Process](#threatweaver.Process), [DataStore](#threatweaver.DataStore) or
[Flow](#threatweaver.Flow). The properties go into a schema that extends the one
of that type, here `DataStoreProps`. An [asset](#threatweaver.Asset) needs no
schema. Its properties are declared in the class.

Put the types and their rules into a module of their own, so that several models
can import them. Save this as `locker_types.py`.

```python
from enum import Enum

import threatweaver as tw
from threatweaver.profiles import simple


class Protection(Enum):
    SOFTWARE = "software"
    HARDWARE = "hardware"


class KeyStoreProps(tw.DataStoreProps):
    protection: tw.Prop[Protection] = tw.prop(required=True)
    exportable: tw.Prop[bool] = tw.prop()
    shared: tw.Prop[bool] = tw.prop(default=False)


class KeyStore(tw.DataStore[KeyStoreProps]):
    """A data store for cryptographic keys."""


class SigningKey(tw.Asset):
    lifetime_days: tw.Prop[int] = tw.prop()


key_export = tw.Rule(
    id="locker.key-export",
    target=KeyStore,
    title="Someone can copy the keys in {{ target.name }}",
    when=KeyStoreProps.exportable & (KeyStoreProps.protection == Protection.SOFTWARE),
)
old_key = tw.Rule(
    id="locker.old-key",
    target=KeyStore,
    title="A key in {{ target.name }} is used for too long",
    when=KeyStore.data.of_type(SigningKey).any(SigningKey.lifetime_days > 365),
)
profile = simple.profile.derive("locker-types", add=[key_export, old_key])
```

The three properties differ in what happens if you leave them out:

| Declared with | Without a value |
|---|---|
| `prop(required=True)` | `analyze` raises a [LintError](#threatweaver.LintError) |
| `prop()` | The value is unknown. A rule that needs it gives an undecided threat |
| `prop(default=False)` | The default counts |

A property can be a `bool`, `int`, `float`, `str` or enum, an optional or a list
of these, or a reference to an element or an asset. Declare all classes at
module level.

## Use them in a model

Save this as `vault.py` in the same directory and run `python vault.py`.

```python
import threatweaver as tw
from locker_types import KeyStore, KeyStoreProps, Protection, SigningKey, profile

door_key = SigningKey(
    "door-key", "Door key", confidentiality=tw.Level.HIGH, lifetime_days=90
)
settings = KeyStoreProps(protection=Protection.SOFTWARE, exportable=True)
keys = KeyStore("keys", "Key store", props=settings, data=[door_key])
logs = tw.DataStore("logs", "Door log")


def check(*elements):
    model = tw.Model("vault", "Vault", profile=profile, elements=elements)
    return tw.analyze(model).threats


for threat in check(keys, logs):
    print(threat.id)
```

```text
STRIDE.D.data-store@keys
STRIDE.I.data-store@keys
STRIDE.R.data-store@keys
STRIDE.T.data-store@keys
locker.key-export@keys
STRIDE.R.data-store@logs
```

A key store is still a data store, so the built-in rules find it, too. The new
rule looks at key stores only and leaves the log alone. The key is replaced
after 90 days, so `locker.old-key` finds nothing. With 366 days it gives a
threat, and without `lifetime_days` an undecided one.

The ID of a threat has the ID of the element and not its type. If you turn a
data store into a key store later and keep its ID, your assessment of the
built-in threats stays attached.

The report lists `KeyStore` as the type of the element, together with its
properties. The diagram draws it like any other data store.

## Find mistakes

A type checker such as pyright reports a misspelled property or a value of the
wrong type while you write. Without one, `analyze` does. Append this to
`vault.py`.

```python
for mistake in (
    KeyStoreProps(exportable=False),
    KeyStoreProps(protection=Protection.HARDWARE, exportible=False),
    KeyStoreProps(protection="hardware"),
):
    try:
        check(KeyStore("keys", "Key store", props=mistake))
    except (tw.LintError, tw.ModelError) as error:
        print(error)
```

The new lines are:

```text
1 lint finding at level deny:
  - missing-required-property: element 'keys': the required property 'protection' has no value
1 problem found:
  - 'keys': KeyStoreProps has no property 'exportible' (did you mean 'exportable'?)
1 problem found:
  - 'keys' property 'protection': expected Protection, got 'hardware'
```

While you draft a model, you can lower the level of `missing-required-property`.
See [the checks in CI](lints.md) for how to set levels.

## Extend your own type

`class BackupKeyStore(KeyStore)` is all you need for a narrower type with the
same properties. Rules for `KeyStore` match it, too.

To add properties, the parent must leave its schema open. Replace the class
`KeyStore` in `locker_types.py` with these three:

```python
class KeyStore[P: KeyStoreProps](tw.DataStore[P]):
    """A data store for cryptographic keys."""


class CloudKeyStoreProps(KeyStoreProps):
    region: tw.Prop[str] = tw.prop()


class CloudKeyStore(KeyStore[CloudKeyStoreProps]):
    """A key store that a cloud provider runs."""
```

`KeyStore(...)` works as before. Append this to `vault.py` to use the new type:

```python
from locker_types import CloudKeyStore, CloudKeyStoreProps

cloud_settings = CloudKeyStoreProps(
    protection=Protection.SOFTWARE, exportable=True, region="eu-central"
)
cloud = CloudKeyStore("cloud", "Cloud keys", props=cloud_settings)
print([threat.id for threat in check(cloud) if threat.rule_id == "locker.key-export"])
```

```text
['locker.key-export@cloud']
```

Always give the schema to a named class, as `CloudKeyStore` does. The last
section of [Results that are easy to misunderstand](results.md) shows what
happens otherwise.

## What you can't extend

- Components, boundaries and controls have no properties of their own. Record
  such facts on the elements inside, or on an asset.
- A built-in type can't take your schema. `DataStore(props=KeyStoreProps(...))`
  is a problem, since a rule for data stores couldn't read the new properties.
- A property that a rule reads directly must belong to the schema of its target.
  A rule about `exportable` targets `KeyStore` and not `DataStore`. The
  properties of other objects are read through a relation such as `data`, as
  `locker.old-key` does.
- A subclass can't change the type of an inherited property. It can declare the
  property again with another default.

The [reference](../reference/properties.md) has the details of properties. A
larger model with its own process and asset types is in
[locker_shop.py](repo:examples/locker_shop.py).

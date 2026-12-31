# Give the API a property

A code that works only once can still be guessed. Does the API limit attempts?
This question applies to the locker API, not to every process. Give that type
its own [property schema](#threatweaver.ProcessProps).

Start a separate `extend.py` beside `quickstart.py`. Import the parts of the
locker you'll reuse. Run `python extend.py`. The assertion passes silently.

```python
import threatweaver as tw
from quickstart import code, database, lookup, phone, unlock
from threatweaver import rating
from threatweaver.profiles import simple


class LockerProps(tw.ProcessProps):
    limited: tw.Prop[bool] = tw.prop()


class LockerAPI(tw.Process[LockerProps]):
    """An API that checks pickup codes."""


api = LockerAPI("api", "Locker API", props=LockerProps(limited=False))
assert not api.props.limited
```

Declare both classes at module level. [Prop](#threatweaver.Prop) gives the
field its type. [prop](#threatweaver.prop) lets you specify a default or mark
a field as required. Here the field has no default. Leave it out if nobody
knows whether the API limits attempts.

On the instance, `api.props.limited` is the value we supplied. On the class,
`LockerProps.limited` is an expression a rule can evaluate for each API.

This is the short version. [Create your own element types](element-types.md)
covers data stores and assets, required properties and types that build on each
other.

Next: [Add a rule to the profile](rules.md).

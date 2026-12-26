# Model a parcel locker

A phone sends a pickup code to the locker API. The API checks it against a
private database. Start with the trust boundary: the operator runs the API and
its database but has no control over the phone.

Create `quickstart.py` in your [working directory](index.md). Run it with
`python quickstart.py`. This first step builds the model and prints nothing. The
next pages use the imports that it doesn't need yet.

```python
import threatweaver as tw
from threatweaver import rating
from threatweaver.profiles import generic, simple

code = tw.Asset("code", "Pickup code", confidentiality=tw.Level.HIGH)
phone = tw.ExternalEntity("phone", "Phone")
api = tw.Process("api", "Locker API")
database = tw.DataStore("db", "Code database", data=[code])
service = tw.Boundary("service", "Locker service", [api, database])

unlock = tw.Flow(
    "unlock",
    "Request pickup",
    phone,
    api,
    data=[code],
    props=tw.FlowProps(encrypted=True, authenticated=True),
)
lookup = tw.Flow(
    "lookup",
    "Check code",
    api,
    database,
    data=[code],
    props=tw.FlowProps(encrypted=False),
)
model = tw.Model(
    "locker",
    "Parcel locker",
    profile=simple.profile,
    flows=[unlock, lookup],
    boundaries=[service],
)
```

## Data and direction

An [asset](#threatweaver.Asset) is something worth protecting. A leaked code
could let someone else collect the parcel. Set confidentiality to high. Leave
requirements you don't know yet unset.

A [flow](#threatweaver.Flow) goes one way. These two flows trace the code, not
all traffic. Add separate flows for replies if they matter. The
[model](#threatweaver.Model) includes the endpoints through the flows. A
[data store](#threatweaver.DataStore) lists what it keeps in `data`. A lookup
is not a write. Incoming flows never fill that list for you.

## Protection in transit

Here the phone verifies the server and TLS protects the entire first hop.
Set both flags: encryption keeps the code private and message authentication
lets the receiver detect tampering. That does not identify the customer. A
client certificate is not needed for this example. Set both flags separately
on a protected reply, too.

A verified signature can protect a message sent in clear text. Conversely,
encryption alone doesn't tell the rules whether a receiver checks integrity.
The protocol name sets neither flag. If a proxy terminates TLS, model each hop
with its own properties. Here the database connection sends the code in clear
text. We'll assess that risk before adding a safeguard.

Next: [Analyze the flows](analyze.md).

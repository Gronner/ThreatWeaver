# Results that are easy to misunderstand

Each Python example stands on its own. For the diagram, save the Typst file
first.

## A flow has no tampering threat

Draw the trust boundaries first. The built-in
[tampering rule](#threatweaver.profiles.generic.tampering_flow) only considers
flows that cross one. Even an unauthenticated pickup request gets no such
threat without a boundary. No warning tells you that the boundary is missing.

```python
from threatweaver import (
    Boundary,
    ExternalEntity,
    Flow,
    FlowProps,
    Model,
    Process,
    analyze,
)
from threatweaver.profiles import generic

phone = ExternalEntity("phone", "Phone")
api = Process("api", "Locker API")
pickup = Flow("pickup", "Pickup code", phone, api, props=FlowProps(authenticated=False))
model = Model("locker", "Parcel locker", profile=generic.profile, flows=[pickup])
threat_id = "STRIDE.T.flow@pickup"
assert threat_id not in {threat.id for threat in analyze(model).threats}

model.boundaries = [Boundary("service", "Locker service", children=[api])]
assert analyze(model).threat(threat_id).id == threat_id
```

## Moving a flow into a component removes a crossing

A [component](#threatweaver.Component) takes in the free endpoints of its flows.
Putting the pickup flow inside the locker brings the phone inside, too. If the
boundary surrounds the locker, the flow no longer crosses it. Create the flow
outside and connect it to a port instead.

```python
from threatweaver import (
    Boundary,
    Component,
    ExternalEntity,
    Flow,
    Model,
    Process,
    analyze,
)
from threatweaver.profiles import generic


def check(locker, flows):
    boundary = Boundary("service", "Locker service", children=[locker])
    model = Model(
        "system",
        "Pickup",
        profile=generic.profile,
        components=[locker],
        boundaries=[boundary],
        flows=flows,
    )
    return [t.id for t in analyze(model).threats if t.rule_id == "STRIDE.T.flow"]


phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
pickup = Flow("pickup", "Pickup code", phone, api)
assert check(Component("locker", "Locker", flows=[pickup]), []) == []

api = Process("api", "API")
locker = Component("locker", "Locker", elements=[api], ports={"api": api})
phone = ExternalEntity("phone", "Phone")
pickup = Flow("pickup", "Pickup code", phone, locker.port("api"))
assert check(locker, [pickup]) == ["STRIDE.T.flow@pickup"]
```

## A risk stays accepted after the data changes

An [assessment](#threatweaver.Assessment) follows the threat ID. The decision
below covers a public locker number. It still applies when the same flow carries
an unlock code. Review the entries for an element whenever you change its data,
endpoints or controls.

```python
from threatweaver import (
    Accept,
    Assessment,
    Asset,
    Boundary,
    ExternalEntity,
    Flow,
    FlowProps,
    Model,
    Process,
    RiskLevel,
    SimpleRating,
    analyze,
)
from threatweaver.profiles import simple

phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
lookup = Flow(
    "lookup",
    "Locker lookup",
    phone,
    api,
    data=[Asset("number", "Locker number")],
    props=FlowProps(authenticated=False),
)
model = Model(
    "locker",
    "Parcel locker",
    profile=simple.profile,
    flows=[lookup],
    boundaries=[Boundary("service", "Locker service", children=[api])],
)
assessment = Assessment(model)
threat_id = "STRIDE.T.flow@lookup"
entry = assessment.threat(threat_id)
entry.rate(SimpleRating(level=RiskLevel.LOW.because("Only the map pin can change.")))
entry.treat(Accept("The customer can check the number on the locker."))

assert analyze(model, assessment).threat(threat_id).treatment.kind == "accept"
lookup.data = [Asset("code", "Pickup code")]
assert analyze(model, assessment).threat(threat_id).treatment.kind == "accept"
```

## A typo counts as an elimination

[Eliminate](#threatweaver.Eliminate) records a change that should make a threat
disappear. A misspelled ID is absent, too. Check the eliminated list after a
rename. Here `pickpu` looks resolved while `pickup` still needs attention.

```python
from threatweaver import (
    Assessment,
    Boundary,
    Eliminate,
    ExternalEntity,
    Flow,
    Model,
    Process,
    analyze,
)
from threatweaver.profiles import generic

phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
model = Model(
    "locker",
    "Parcel locker",
    profile=generic.profile,
    flows=[Flow("pickup", "Pickup code", phone, api)],
    boundaries=[Boundary("service", "Locker service", children=[api])],
)
assessment = Assessment(model)
typo = "STRIDE.T.flow@pickpu"
assessment.threat(typo).treat(
    Eliminate("Removed remote pickup.", change_reference="LOCK-42")
)
result = analyze(model, assessment)
assert [item.id for item in result.eliminated] == [typo]
assert result.threat("STRIDE.T.flow@pickup").treatment is None
```

## A rule ranks text labels by declaration order

A [rule](#threatweaver.Rule) compares integer enum values numerically. For other
values it uses declaration order. Declare the lowest level first, even if the
labels would sort differently as strings. Here `RESTRICTED` outranks `PUBLIC`
despite the alphabetical order of the labels.

```python
from enum import Enum

from threatweaver import (
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    analyze,
    prop,
)


class Access(Enum):
    PUBLIC = "visitor"
    RESTRICTED = "staff"


class LockerProps(ProcessProps):
    access: Prop[Access] = prop()


class Locker(Process[LockerProps]):
    pass


rule = Rule(
    id="access",
    title="Check staff access",
    target=Locker,
    when=LockerProps.access > Access.PUBLIC,
)
api = Locker("api", "API", LockerProps(access=Access.RESTRICTED))
model = Model(
    "locker",
    "Parcel locker",
    profile=Profile("pickup", rules=[rule]),
    elements=[api],
)
assert not analyze(model).threat("access@api").undecided
```

## Python rejects a comparison of risk levels

Outside a rule, compare the numeric values of
[RiskLevel](#threatweaver.RiskLevel) members. Python raises `TypeError` for
`RiskLevel.LOW < RiskLevel.HIGH`.

```python
from threatweaver import RiskLevel

try:
    RiskLevel.LOW < RiskLevel.HIGH
except TypeError:
    pass
else:
    raise AssertionError("Expected a comparison error")
assert RiskLevel.LOW.value < RiskLevel.HIGH.value
```

## The response has no request properties

[request_response](#threatweaver.request_response) creates two flows. `props`
describes only the request. If the reply also uses encryption, set
`response_props` explicitly.

```python
from threatweaver import ExternalEntity, FlowProps, Process, request_response

phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
request_only = request_response(
    "pickup", "Pickup", phone, api, props=FlowProps(encrypted=True)
)
assert not hasattr(request_only.response.props, "encrypted")

pair = request_response(
    "pickup",
    "Pickup",
    phone,
    api,
    props=FlowProps(encrypted=True),
    response_props=FlowProps(encrypted=True),
)
assert pair.request.props.encrypted and pair.response.props.encrypted
```

## Editing one flow changes another

Two flows keep the same [FlowProps](#threatweaver.FlowProps) object if you pass
it to both. Create separate objects if the properties can change independently.

```python
from threatweaver import ExternalEntity, Flow, FlowProps, Process

phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
shared = FlowProps(encrypted=False)
pickup = Flow("pickup", "Pickup code", phone, api, props=shared)
reply = Flow("reply", "Confirmation", api, phone, props=shared)
pickup.props.encrypted = True
assert reply.props.encrypted is True
```

## None doesn't mean unknown

Leave out a property whose value you don't know. Most types don't allow `None`.
The `confidentiality`, `integrity` and `availability` of an
[asset](#threatweaver.Asset) can all be omitted, but none accepts `None`.

If the type of a property allows it, `None` is a value like any other. Below, the
rule asks whether `limited` equals `False`. `None` doesn't, so there is no
threat. Without a value the threat stays, and it is undecided.

```python
from threatweaver import (
    Asset,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    analyze,
    prop,
)

code = Asset("code", "Pickup code")
model = Model("locker", "Parcel locker", assets=[code])
assert not analyze(model).threats

code.confidentiality = None
try:
    analyze(model)
except ModelError as error:
    assert "confidentiality" in str(error)
else:
    raise AssertionError("Expected a problem with confidentiality")


class LockerProps(ProcessProps):
    limited: Prop[bool | None] = prop()


class Locker(Process[LockerProps]):
    pass


rule = Rule(
    id="guess",
    title="Codes can be guessed",
    target=Locker,
    when=LockerProps.limited == False,
)


def check(props):
    api = Locker("api", "API", props)
    profile = Profile("pickup", rules=[rule])
    model = Model("locker", "Parcel locker", profile=profile, elements=[api])
    return [threat.undecided for threat in analyze(model).threats]


assert check(LockerProps(limited=None)) == []
assert check(LockerProps()) == [True]
```

## Names in a long diagram look small

The report scales the diagram to fit. Give a long chain more width with a
landscape page. Save this template as `landscape/main.typ`. Only use templates
you trust: they run as code when you create the report.

```typst
#import "@threatweaver/default-report:1.0.0": *
#let data = json("data.json")
#show: report-style.with(data)
#set page(flipped: true)
= Parcel locker
#overview-diagram(data)
```

Run this script from the directory containing `landscape`.
[Analysis.report](#threatweaver.Analysis.report) writes `landscape.pdf`.

```python
from pathlib import Path

from threatweaver import ExternalEntity, Flow, Model, Process, analyze

phone = ExternalEntity("phone", "Phone")
api = Process("api", "API")
reader = Process("reader", "Code verifier")
lock = Process("lock", "Door lock")
flows = [
    Flow("pickup", "Pickup code", phone, api),
    Flow("check", "Verify code", api, reader),
    Flow("open", "Unlock", reader, lock),
]
result = analyze(Model("locker", "Parcel locker", flows=flows))
pdf = result.report("landscape.pdf", template="landscape")
assert pdf.startswith(b"%PDF-") and Path("landscape.pdf").read_bytes() == pdf
```

## A generic element misses its schema

Bind the properties of a generic [process](#threatweaver.Process) in a named
subclass. `Worker[PickupProps, str](...)` creates a plain `Worker`, and Python
drops the types in the brackets. The element then takes `ProcessProps`. If you
pass `PickupProps`, `analyze` reports it. If you leave the properties out,
nothing tells you that `one_time_code` is missing.

```python
from threatweaver import Model, ModelError, Process, ProcessProps, Prop, analyze, prop


class Worker[P: ProcessProps, Job](Process[P]):
    pass


class PickupProps(ProcessProps):
    one_time_code: Prop[bool] = prop()


class PickupWorker(Worker[PickupProps, str]):
    pass


worker = PickupWorker("pickup", "Pickup API", PickupProps(one_time_code=True))
assert worker.props.one_time_code is True
analyze(Model("locker", "Parcel locker", elements=[worker]))

unnamed = Worker[PickupProps, str]("pickup", "Pickup API")
assert type(unnamed.props) is ProcessProps

wrong = Worker[PickupProps, str]("pickup", "Pickup API", PickupProps())
try:
    analyze(Model("locker", "Parcel locker", elements=[wrong]))
except ModelError as error:
    assert "Worker takes ProcessProps" in str(error)
else:
    raise AssertionError("Expected a problem with the properties")
```

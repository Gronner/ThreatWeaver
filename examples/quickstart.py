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

initial = tw.analyze(model)
if __name__ == "__main__":
    for threat in initial.threats:
        if threat.element_id == "lookup":
            print(threat.id, threat.undecided)

reuse = tw.ManualThreat("reuse", "A code works twice", element=api)
model.threats.append(reuse)
if __name__ == "__main__":
    for threat in tw.analyze(model).threats:
        if threat.manual:
            print(threat.id)

assessment = tw.Assessment(model)
high = tw.RiskLevel.HIGH
replay = assessment.threat(reuse)
replay.rate(tw.SimpleRating(level=tw.Rated(high, "A second pickup opens the locker.")))

leak = assessment.threat(generic.disclosure_flow, lookup)
leak.rate(tw.SimpleRating(level=tw.Rated(high, "A stolen code opens the locker.")))
tls = tw.Control("tls", "Verified TLS to the database")
lookup.controls.append(tls)
leak.treat(
    tw.Mitigate(
        "Require TLS and check the database certificate.",
        controls=[tls],
        residual=rating.SimpleResidual(
            level=tw.Rated(tw.RiskLevel.LOW, "The endpoints still see the code.")
        ),
    )
)
leak.verify(tw.Verification(evidence=["Test DB-7 rejects a wrong certificate."]))

logs = assessment.threat(generic.repudiation_data_store, database)
logs.not_applicable("The database holds pickup codes and no logs.")

result = tw.analyze(model, assessment)
if __name__ == "__main__":
    for threat in result.threats:
        if threat.status is not tw.Status.IDENTIFIED:
            print(threat.id, threat.status.value)

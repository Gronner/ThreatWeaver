#import "../style.typ": *

/// A rating or residual: the risk level with the rationale of its factors.
#let rating-text(rating) = {
  let factors = rating.factors.map(factor => (factor.name, factor))
  if factors.len() == 1 {
    let factor = factors.first().at(1)
    [*#rating.level.variant*#if factor.rationale != none [: #factor.rationale]]
  } else {
    [*#rating.level.variant*]
    list(..factors.map(((name, factor)) => [#nice(name): #factor.variant#if factor.rationale != none [ (#factor.rationale)]]))
  }
}

/// A control with its state.
#let control-text(control) = [#control.name (#control.state)]

/// An assumption with its status. An invalid one stands out.
#let assumption-text(assumption) = [#assumption.name (#if assumption.status == "invalid" [*invalid*] else [#assumption.status])]

/// Every threat with its rating, treatment (with the assumptions it relies
/// on), controls, residual risk and verification.
#let details-section(data) = {
  chapter[Threat details]
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else {
    let assets = by-id(data.assets)
    for threat in data.threats {
      heading(level: 2)[#if threat.title == "" [#threat.id] else [#threat.title]]
      let items = (
        terms.item[ID][#id-text(threat.id)],
        terms.item[Element][#threat.element_name #id-text(threat.element_id)],
      )
      if threat.manual {
        items.push(terms.item[Source][Added manually])
      }
      if threat.category != none {
        items.push(terms.item[Category][#nice(threat.category.variant)])
      }
      items.push(terms.item[Status][#nice(threat.status)#if threat.undecided [ (undecided: a value is missing)]#if threat.relies_on_invalid_assumption [ (relies on an invalid assumption)]])
      if threat.description != "" {
        items.push(terms.item[Description][#threat.description])
      }
      if threat.affected_assets.len() > 0 {
        items.push(terms.item[Affected assets][#threat.affected_assets.map(id => name-of(assets, id)).join[, ]])
      }
      if threat.references.len() > 0 {
        items.push(terms.item[References][#threat.references.join[, ]])
      }
      if threat.triage != none {
        let triage = threat.triage
        items.push(terms.item[Triage][
          #if triage.kind == "duplicate" [Duplicate of #id-text(triage.of). ] else [Not applicable. ]#triage.justification
        ])
      }
      if threat.rating != none {
        items.push(terms.item[Rating][#rating-text(threat.rating)])
      }
      if threat.treatment != none {
        let treatment = threat.treatment
        items.push(terms.item[Treatment][
          #nice(treatment.kind): #treatment.rationale
          #if treatment.controls.len() > 0 [ \ Controls: #treatment.controls.map(control-text).join[, ]]
          #if treatment.assumptions.len() > 0 [ \ Relies on: #treatment.assumptions.map(assumption-text).join[, ]]
          #if treatment.change_reference != none [ \ Change: #treatment.change_reference]
          #if treatment.references.len() > 0 [ \ References: #treatment.references.join[, ]]
        ])
      }
      if threat.residual != none {
        items.push(terms.item[Residual risk][#rating-text(threat.residual)])
      }
      if threat.verification != none {
        let verification = threat.verification
        items.push(terms.item[Verification][
          Evidence: #verification.evidence.join[, ]
          #if verification.date != none [ \ Date: #verification.date]
          #if verification.by != none [ \ By: #verification.by]
        ])
      }
      if threat.controls.len() > 0 {
        items.push(terms.item[Controls on the element][#threat.controls.map(control-text).join[, ]])
      }
      block(breakable: true, terms(..items))
    }
  }
}

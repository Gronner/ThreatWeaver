// The details of the threats.
#import "../style.typ": *

/// A rating or residual: the `head`, which shows the risk level and value, with
/// the rationale of its factors. A factor a treatment changed is marked. A
/// residual without factors (an elimination) is the head alone.
/// `level-is-factor` is the entry of the rating scheme: if the only factor is
/// the level, it isn't repeated.
#let rating-text(rating, head, level-is-factor) = {
  let factors = rating.factors
  if factors.len() == 0 {
    head
  } else if factors.len() == 1 and level-is-factor {
    let factor = factors.first()
    [#head#if factor.rationale != none [: #factor.rationale]]
  } else {
    head
    list(..factors.map(factor => [#nice(factor.name): #factor.variant#if factor.changed [ *(changed)*]#if factor.rationale != none [ – #factor.rationale]]))
  }
  // A paragraph of its own. A line break after the list would be an empty line.
  if rating.vector != none [#parbreak()Vector: #id-text(rating.vector)]
}

/// The evidence, date and author of a verification.
#let verification-text(verification) = [
  Evidence: #verification.evidence.join[, ]
  #if verification.date != none [ \ Date: #verification.date]
  #if verification.by != none [ \ By: #verification.by]
]

/// A function that gives a control with its state. Create it once, as `namer`.
#let control-texts(controls) = {
  let control-name = namer(controls)
  control => [#control-name(control.id) (#control.state)]
}

/// The threats with their rating, treatment (with the assumptions it relies on),
/// controls, residual risk and verification, each below a heading of this
/// `level`. `filter` is a function that gets a threat of the report data and
/// returns whether to show it, e.g. `threat => threat.open`. Without one, all
/// threats are shown.
#let threat-details(data, palette: color-palette, filter: none, level: 2) = {
  let threats = if filter == none { data.threats } else { data.threats.filter(filter) }
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else if threats.len() == 0 {
    [No threat matches the filter.]
  } else {
    let asset-name = namer(data.assets)
    let assumption-text = assumption-texts(data.assumptions)
    let control-text = control-texts(data.controls)
    let color = level-colors(data, palette)
    let level-is-factor = data.rating_scheme.level_is_factor
    let shown-rating(rating) = rating-text(rating, strong(level-text(rating, color)), level-is-factor)
    for threat in threats {
      heading(level: level)[#if threat.title == "" [#threat.id] else [#threat.title]]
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
      items.push(terms.item[Status][#nice(threat.status)#if threat.undecided [ (undecided: information is missing)]#if threat.relies_on_invalid_assumption [ (relies on an invalid assumption)]])
      if threat.description != "" {
        items.push(terms.item[Description][#threat.description])
      }
      if threat.affected_assets.len() > 0 {
        items.push(terms.item[Affected assets][#threat.affected_assets.map(asset-name).join[, ]])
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
        items.push(terms.item[Rating][#shown-rating(threat.rating)])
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
        items.push(terms.item[Residual risk][#shown-rating(threat.residual)])
      }
      if threat.verification != none {
        items.push(terms.item[Verification][#verification-text(threat.verification)])
      }
      // The controls that address the threat first, then the other ones.
      let relevant = threat.relevant_controls
      if relevant.len() > 0 {
        items.push(terms.item[Relevant controls][#relevant.map(control-text).join[, ]])
        let relevant-ids = relevant.map(control => control.id)
        let others = threat.controls.filter(control => control.id not in relevant-ids)
        if others.len() > 0 {
          items.push(terms.item[Other controls on the element][#others.map(control-text).join[, ]])
        }
      } else if threat.controls.len() > 0 {
        items.push(terms.item[Controls on the element][#threat.controls.map(control-text).join[, ]])
      }
      block(breakable: true, terms(..items))
    }
  }
}

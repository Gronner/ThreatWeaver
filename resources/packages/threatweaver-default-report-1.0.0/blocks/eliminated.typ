// Eliminated threats and assessment entries that name no threat.
#import "../style.typ": *
#import "details.typ": rating-text, verification-text

/// What an entry says besides the columns of the table. The levels have no color,
/// since the table takes no `palette`.
#let elimination-details(threat, level-is-factor) = {
  let shown-rating(rating) = {
    let head = strong[#rating.level.variant#if rating.value != none [ (#rating.value)]]
    rating-text(rating, head, level-is-factor)
  }
  let items = ()
  if threat.treatment.references.len() > 0 {
    items.push(terms.item[References][#threat.treatment.references.join[, ]])
  }
  if threat.rating != none {
    items.push(terms.item[Rating][#shown-rating(threat.rating)])
  }
  if threat.residual != none {
    items.push(terms.item[Residual risk][#shown-rating(threat.residual)])
  }
  if threat.verification != none {
    items.push(terms.item[Verification][#verification-text(threat.verification)])
  }
  items
}

/// The eliminated threats: the `Eliminate` entries whose threat is no longer
/// generated. The details have a row of their own below each, since the factors
/// of a rating need the full width.
#let eliminated-table(data) = {
  if data.eliminated.len() == 0 {
    [No threat was eliminated.]
  } else {
    let assumption-text = assumption-texts(data.assumptions)
    let assumption-name = namer(data.assumptions)
    let level-is-factor = data.rating_scheme.level_is_factor
    let rows = ()
    let details = ()
    for threat in data.eliminated {
      let treatment = threat.treatment
      // An assumption with its status is content, and its name can wrap.
      let words = (treatment.rationale, ..treatment.assumptions.map(assumption-name)).join("\n")
      rows.push((
        fit-id(threat.id),
        fit(words, body: [
          #treatment.rationale
          #if treatment.assumptions.len() > 0 [ \ Relies on: #treatment.assumptions.map(assumption-text).join[, ]]
        ]),
        if treatment.change_reference == none [–] else { fit(treatment.change_reference) },
        if threat.verification == none [no] else [yes],
      ))
      let items = elimination-details(threat, level-is-factor)
      details.push(if items.len() > 0 { terms(..items) })
    }
    fitted-table((1.6fr, 2fr, 1fr, auto), ([Threat], [Rationale], [Change], [Verified]), rows, details: details)
  }
}

/// The assessment entries that name no threat (orphans). A reviewer needs them:
/// after a rename, they are the entries that no longer apply to anything.
#let orphan-table(data) = {
  if data.orphans.len() == 0 {
    [Every assessment entry names a threat.]
  } else {
    fitted-table(
      (1.6fr, 2fr, 1.4fr),
      ([Entry], [Reason], [Did you mean]),
      data.orphans.map(orphan => (
        fit-id(orphan.threat_id),
        fit(orphan.message),
        fit-ids(orphan.suggestions),
      )),
    )
  }
}

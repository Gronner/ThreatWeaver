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
    let level-is-factor = data.rating_scheme.level_is_factor
    table(
      columns: (1.6fr, 2fr, 1fr, auto),
      table.header[Threat][Rationale][Change][Verified],
      ..data.eliminated.map(threat => {
        let details = elimination-details(threat, level-is-factor)
        let summary = (
          fitted(id-text(threat.id)),
          fitted[
            #threat.treatment.rationale
            #if threat.treatment.assumptions.len() > 0 [ \ Relies on: #threat.treatment.assumptions.map(assumption-text).join[, ]]
          ],
          if threat.treatment.change_reference == none [–] else { fitted(threat.treatment.change_reference) },
          if threat.verification == none [no] else [yes],
        )
        if details.len() == 0 {
          summary
        } else {
          // No line between the two rows, since they belong together.
          summary.map(cell => table.cell(stroke: (bottom: none), cell))
          (table.cell(colspan: 4, stroke: (top: none), terms(..details)),)
        }
      }).flatten(),
    )
  }
}

/// The assessment entries that name no threat (orphans). A reviewer needs them:
/// after a rename, they are the entries that no longer apply to anything.
#let orphan-table(data) = {
  if data.orphans.len() == 0 {
    [Every assessment entry names a threat.]
  } else {
    table(
      columns: (1.6fr, 2fr, 1.4fr),
      table.header[Entry][Reason][Did you mean],
      ..data.orphans.map(orphan => (
        fitted(id-text(orphan.threat_id)),
        fitted(orphan.message),
        if orphan.suggestions.len() == 0 [–] else { fitted(orphan.suggestions.map(id-text).join[, ]) },
      )).flatten(),
    )
  }
}

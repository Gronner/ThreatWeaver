// Eliminated threats and assessment entries that name no threat.
#import "../style.typ": *

/// A rating or residual as plain text: the level and value, the factors with
/// their rationale, and the vector. The levels have no color, since the table
/// takes no `palette`. `level-is-factor` is the entry of the rating scheme: if
/// the only factor is the level, it isn't repeated.
#let plain-rating(rating, level-is-factor) = {
  let factors = rating.factors
  [#rating.level.variant#if rating.value != none [ (#rating.value)]]
  if factors.len() == 1 and level-is-factor {
    if factors.first().rationale != none [: #factors.first().rationale]
  } else {
    factors.map(factor => [; #nice(factor.name): #factor.variant#if factor.changed [ (changed)]#if factor.rationale != none [ – #factor.rationale]]).join()
  }
  if rating.vector != none [ \ Vector: #id-text(rating.vector)]
}

/// The eliminated threats: the `Eliminate` entries whose threat is no longer
/// generated, with everything the entry says.
#let eliminated-table(data) = {
  if data.eliminated.len() == 0 {
    [No threat was eliminated.]
  } else {
    let assumption-text = assumption-texts(data.assumptions)
    let scheme = data.rating_scheme
    let rating-text(rating) = plain-rating(rating, scheme.level_is_factor)
    table(
      columns: (1.6fr, 2fr, 1fr, auto),
      table.header[Threat][Rationale][Change][Verified],
      ..data.eliminated.map(threat => (
        id-text(threat.id),
        [
          #threat.treatment.rationale
          #if threat.treatment.assumptions.len() > 0 [ \ Relies on: #threat.treatment.assumptions.map(assumption-text).join[, ]]
          #if threat.treatment.references.len() > 0 [ \ References: #threat.treatment.references.join[, ]]
          #if threat.rating != none [ \ Rating: #rating-text(threat.rating)]
          #if threat.residual != none [ \ Residual risk: #rating-text(threat.residual)]
          #if threat.verification != none [
            \ Verification: #threat.verification.evidence.join[, ]
            #if threat.verification.date != none [ \ Date: #threat.verification.date]
            #if threat.verification.by != none [ \ By: #threat.verification.by]
          ]
        ],
        if threat.treatment.change_reference == none [–] else [#threat.treatment.change_reference],
        if threat.verification == none [no] else [yes],
      )).flatten(),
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
        id-text(orphan.threat_id),
        orphan.message,
        if orphan.suggestions.len() == 0 [–] else [#orphan.suggestions.map(id-text).join[, ]],
      )).flatten(),
    )
  }
}

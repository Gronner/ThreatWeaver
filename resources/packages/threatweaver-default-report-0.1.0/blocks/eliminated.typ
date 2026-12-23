// Eliminated threats and assessment entries that name no threat.
#import "../style.typ": *

/// The eliminated threats: the `Eliminate` entries whose threat is no longer
/// generated.
#let eliminated-table(data) = {
  if data.eliminated.len() == 0 {
    [No threat was eliminated.]
  } else {
    let assumption-text = assumption-texts(data.assumptions)
    table(
      columns: (1.6fr, 2fr, 1fr, auto),
      table.header[Threat][Rationale][Change][Verified],
      ..data.eliminated.map(threat => (
        id-text(threat.id),
        [
          #threat.treatment.rationale
          #if threat.treatment.assumptions.len() > 0 [ \ Relies on: #threat.treatment.assumptions.map(assumption-text).join[, ]]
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

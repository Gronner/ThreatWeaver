#import "../style.typ": *
#import "details.typ": assumption-text

/// Eliminated threats and assessment entries that name no threat.
///
/// The eliminated threats are the `Eliminate` entries whose threat is no
/// longer generated. The orphans are not part of the list of 8.9, but a
/// reviewer needs them: after a rename, they are the entries that no longer
/// apply to anything.
#let eliminated-section(data) = {
  chapter[Eliminated threats]
  heading(level: 2)[Eliminated]
  if data.eliminated.len() == 0 {
    [No threat was eliminated.]
  } else {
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

  heading(level: 2)[Assessment entries without a threat]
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

// The rules of the profile.
#import "../style.typ": *

/// The rules of the profile and how many threats each produced.
#let rule-table(data) = {
  if data.rules.len() == 0 {
    [The model has no rules.]
  } else {
    table(
      columns: (2fr, 1.2fr, 1fr, auto, 1fr),
      table.header[Rule][Category][Target][Threats][References],
      ..data.rules.map(rule => (
        fitted(id-text(rule.id)),
        if rule.category == none [–] else { fitted(nice(rule.category.variant)) },
        fitted(short-type(rule.target)),
        [#rule.threats],
        if rule.references.len() == 0 [–] else { fitted(rule.references.join[, ]) },
      )).flatten(),
    )
  }
}

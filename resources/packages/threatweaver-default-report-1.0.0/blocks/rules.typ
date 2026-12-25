// The rules of the profile.
#import "../style.typ": *

/// The rules of the profile and how many threats each produced.
#let rule-table(data) = {
  if data.rules.len() == 0 {
    [The model has no rules.]
  } else {
    fitted-table(
      (2fr, 1.2fr, 1fr, auto, 1fr),
      ([Rule], [Category], [Target], [Threats], [References]),
      data.rules.map(rule => (
        fit-id(rule.id),
        if rule.category == none [–] else { fit(nice(rule.category.variant)) },
        fit(short-type(rule.target)),
        [#rule.threats],
        fit-names(rule.references),
      )),
    )
  }
}

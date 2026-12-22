#import "../style.typ": *

/// The IDs a finding concerns: threats, elements, data assets and
/// assumptions.
#let concerns(finding) = {
  let ids = (..finding.threats, ..finding.elements, ..finding.assets, ..finding.assumptions)
  if ids.len() == 0 [–] else [#ids.map(id-text).join[, ]]
}

/// The lint summary: how many findings there are per level and lint, and the
/// findings with the IDs they concern.
///
/// A lint at level `allow` isn't evaluated, so the table says that instead of
/// showing no findings. Findings at level `deny` come first.
#let lints-section(data, palette: color-palette) = {
  chapter[Lint summary]
  let lints = data.lints
  let total = lints.counts.total
  if total == 0 {
    [No lint finding.]
  } else {
    [
      #count(total, "finding", "findings"):
      #lints.counts.deny at level deny, #lints.counts.warn at level warn.
    ]
  }

  heading(level: 2)[Lints]
  table(
    columns: (1.6fr, auto, auto),
    table.header[Lint][Level][Findings],
    ..lints.by_lint.map(lint => (
      id-text(lint.id),
      lint.level,
      if lint.level == "allow" [not evaluated] else [#lint.findings],
    )).flatten(),
  )

  heading(level: 2)[Findings]
  if total == 0 {
    [Every lint that was evaluated found nothing.]
  } else {
    let ordered = lints.findings.sorted(key: finding => if finding.level == "deny" { 0 } else { 1 })
    table(
      columns: (auto, 1.2fr, 2fr, 1.6fr),
      table.header[Level][Lint][Finding][Concerns],
      ..ordered.map(finding => (
        if finding.level == "deny" { chip(palette.deny, strong(finding.level)) } else { chip(palette.warn, finding.level) },
        id-text(finding.lint),
        finding.message,
        concerns(finding),
      )).flatten(),
    )
  }
}

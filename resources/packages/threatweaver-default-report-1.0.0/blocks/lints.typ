// The lints and their findings.
#import "../style.typ": *

/// The IDs a finding concerns: threats, elements, assets and
/// assumptions.
#let concerns(finding) = {
  let ids = (..finding.threats, ..finding.elements, ..finding.assets, ..finding.assumptions)
  if ids.len() == 0 [–] else [#ids.map(id-text).join[, ]]
}

/// The number of findings per level, as a sentence.
#let lint-summary(data) = {
  let counts = data.lints.counts
  if counts.total == 0 {
    [No lint finding.]
  } else {
    [
      #count(counts.total, "finding", "findings"):
      #counts.deny at level deny, #counts.warn at level warn.
    ]
  }
}

/// Every lint with its level and number of findings. For a lint that wasn't
/// evaluated (at level `allow`, or without a threshold that fits the rating
/// scheme), the table says that instead of showing no findings.
#let lint-table(data) = {
  table(
    columns: (1.6fr, auto, auto),
    table.header[Lint][Level][Findings],
    ..data.lints.by_lint.map(lint => (
      id-text(lint.id),
      lint.level,
      if lint.evaluated [#lint.findings] else [not evaluated],
    )).flatten(),
  )
}

/// The findings with the IDs they concern, those at level `deny` first.
#let lint-findings(data, palette: color-palette) = {
  let findings = data.lints.findings
  if findings.len() == 0 {
    [Every lint that was evaluated found nothing.]
  } else {
    let ordered = findings.sorted(key: finding => if finding.level == "deny" { 0 } else { 1 })
    table(
      columns: (auto, 1.2fr, 2fr, 1.6fr),
      table.header[Level][Lint][Finding][Concerns],
      ..ordered.map(finding => (
        if finding.level == "deny" { chip(palette.deny, strong(finding.level)) } else { chip(palette.warn, finding.level) },
        fitted(id-text(finding.lint)),
        fitted(finding.message),
        fitted(concerns(finding)),
      )).flatten(),
    )
  }
}

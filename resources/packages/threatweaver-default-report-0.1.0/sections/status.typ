#import "../style.typ": *
#import "../charts.typ": bar, heat-maps, progress-bar

/// How far the threats have come: how many are complete, closed by triage or
/// open, counts by status and treatment, and the risk before and after
/// treatment, also as heat maps if the rating scheme has a matrix.
///
/// Accepted threats count as complete, since an acceptance can't be verified.
/// Threats triaged as not applicable or duplicate are closed by triage. Both
/// are settled, and the percentage counts them. A template that handles
/// triaged threats elsewhere can leave `closed_by_triage` out of it.
#let status-section(data, palette: color-palette) = {
  chapter[Mitigation status]
  let counts = data.statistics
  let total = counts.threats
  if total == 0 {
    [No threats were identified.]
  } else {
    let settled = counts.complete + counts.closed_by_triage
    let percent = int(calc.round(100 * settled / total))
    let be(number) = if number == 1 [is] else [are]
    [
      #settled of #count(total, "threat", "threats") (#percent %)
      #be(settled) settled. #counts.complete #be(counts.complete) complete:
      verified, or accepted (an acceptance can't be verified).
      #counts.closed_by_triage #be(counts.closed_by_triage) closed by triage:
      not applicable or duplicate. #counts.open #be(counts.open) open.
    ]
    progress-bar(
      (
        ([Complete], counts.complete, palette.bar),
        ([Closed by triage], counts.closed_by_triage, palette.bar.lighten(55%)),
        ([Open], counts.open, white),
      ),
      "Progress: of " + str(total) + " threats, " + str(counts.complete) + " complete, " + str(counts.closed_by_triage) + " closed by triage, " + str(counts.open) + " open.",
    )
    // In every table of this section, a full bar stands for all threats.
    let plain-bar(number) = bar(number, total, palette.bar)

    heading(level: 2)[Threats by status]
    table(
      columns: (1fr, 1.2fr),
      table.header[Status][Threats],
      [Identified, no decision yet], plain-bar(counts.by_status.identified),
      [Triaged, not applicable or duplicate], plain-bar(counts.by_status.triaged),
      [Rated], plain-bar(counts.by_status.rated),
      [Treated, not verified], plain-bar(counts.by_status.treated),
      [Verified], plain-bar(counts.by_status.verified),
    )

    heading(level: 2)[Threats by treatment]
    table(
      columns: (1fr, 1.2fr),
      table.header[Treatment][Threats],
      [Accept], plain-bar(counts.by_treatment.accept),
      [Mitigate], plain-bar(counts.by_treatment.mitigate),
      [Transfer], plain-bar(counts.by_treatment.transfer),
      [Eliminate], plain-bar(counts.by_treatment.eliminate),
    )

    if counts.risk.len() > 0 {
      heading(level: 2)[Risk before and after treatment]
      let color = level-colors(data, palette)
      table(
        columns: (1fr, 1.5fr, 1.5fr),
        table.header[Risk level][Rated][After treatment],
        ..counts.risk.map(level => {
          let fill = color(level.variant)
          (chip(fill, level.variant), bar(level.initial, total, fill), bar(level.residual, total, fill))
        }).flatten(),
      )
      [
        A threat without a treatment keeps its rating. Threats that are not rated are not counted.
        In every table of this section, a full bar stands for the number of all threats (#total).
      ]

      let scheme = data.rating_scheme
      if scheme.matrix != none {
        heading(level: 2)[Threats in the risk matrix]
        let rated = data.threats.filter(threat => threat.rating != none)
        if rated.len() == 0 [No threat is rated yet.] else {
          let before = rated.map(threat => threat.rating)
          let after = rated.map(threat => if threat.residual == none { threat.rating } else { threat.residual })
          [The number of threats per cell. Rows: #nice(scheme.matrix.row), columns: #nice(scheme.matrix.column).]
          heat-maps(scheme, (([Before treatment], before), ([After treatment], after)), color)
          let eliminated = after.filter(residual => residual.factors.len() == 0).len()
          if eliminated > 0 [
            #count(eliminated, "threat has", "threats have") no cell after treatment, since an elimination has no factors.
            The risk table counts #if eliminated == 1 [it] else [them].
          ]
        }
      }
    }
  }
  if counts.eliminated > 0 or counts.orphans > 0 [
    Eliminated threats (#counts.eliminated) and assessment entries that name no threat (#counts.orphans) are listed in the section “Eliminated threats”.
  ]
}

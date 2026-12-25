// How far the threats have come. The blocks always cover all threats. Except for
// the cells of the heat maps, their numbers come from the statistics of the core.
#import "../style.typ": *
#import "../charts.typ": bar, heat-maps, progress-bar, risk-table

/// How many threats are settled, complete, closed by triage and open, as a
/// sentence and a bar.
///
/// Accepted threats count as complete, since an acceptance can't be verified.
/// Threats triaged as not applicable or duplicate are closed by triage. Both
/// are settled, and the percentage counts them. A template that handles
/// triaged threats elsewhere can leave `closed_by_triage` out of it.
#let progress(data, palette: color-palette) = {
  let counts = data.statistics
  let total = counts.threats
  if total == 0 {
    [No threats were identified.]
  } else {
    let settled = counts.complete + counts.closed_by_triage
    let rounded = int(calc.round(100 * settled / total))
    let percent = if rounded == 0 and settled > 0 {
      "<1"
    } else if rounded == 100 and settled < total {
      ">99"
    } else { rounded }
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
      "Progress: of " + count(total, "threat", "threats") + ", " + str(counts.complete) + " complete, " + str(counts.closed_by_triage) + " closed by triage, " + str(counts.open) + " open.",
    )
  }
}

/// What a full bar of the charts below stands for.
#let bar-legend(total) = [A full bar stands for the number of all threats (#total).]

/// The threats by status, with bars. `legend: false` leaves out what a full bar
/// stands for, to say it once for several charts.
#let status-chart(data, palette: color-palette, legend: true) = {
  let counts = data.statistics
  let total = counts.threats
  if total == 0 {
    [No threats were identified.]
  } else {
    let plain-bar(number) = bar(number, total, palette.bar)
    table(
      columns: (1fr, 1.2fr),
      table.header[Status][Threats],
      [Identified, no decision yet], plain-bar(counts.by_status.identified),
      [Triaged, not applicable or duplicate], plain-bar(counts.by_status.triaged),
      [Rated], plain-bar(counts.by_status.rated),
      [Treated, not verified], plain-bar(counts.by_status.treated),
      [Verified], plain-bar(counts.by_status.verified),
    )
    if legend { bar-legend(total) }
  }
}

/// The threats by treatment, with bars. `legend` is the one of `status-chart`.
#let treatment-chart(data, palette: color-palette, legend: true) = {
  let counts = data.statistics
  let total = counts.threats
  if total == 0 {
    [No threats were identified.]
  } else {
    let plain-bar(number) = bar(number, total, palette.bar)
    table(
      columns: (1fr, 1.2fr),
      table.header[Treatment][Threats],
      [Accept], plain-bar(counts.by_treatment.accept),
      [Mitigate], plain-bar(counts.by_treatment.mitigate),
      [Transfer], plain-bar(counts.by_treatment.transfer),
      [Eliminate], plain-bar(counts.by_treatment.eliminate),
    )
    if legend { bar-legend(total) }
  }
}

/// The threats per risk level before and after treatment, with bars. `legend`
/// is the one of `status-chart`.
#let risk-chart(data, palette: color-palette, legend: true) = {
  let total = data.statistics.threats
  if total == 0 {
    [No threats were identified.]
  } else {
    risk-table(data.statistics.risk, total, level-colors(data, palette))
    [
      A threat without a treatment keeps its rating. Threats that are not rated are not counted.
      #if legend { bar-legend(total) }
    ]
  }
}

/// The risk matrix before and after treatment. `risk-table-above` says that the
/// report has the risk table, too, as the default report does. A block can't
/// know that.
#let draw-heat-maps(data, palette, risk-table-above) = {
  let scheme = data.rating_scheme
  let rated = data.threats.filter(threat => threat.rating != none)
  if scheme.matrix == none {
    [The rating scheme has no risk matrix.]
  } else if rated.len() == 0 {
    [No threat is rated yet.]
  } else {
    let before = rated.map(threat => threat.rating)
    let after = rated.map(threat => if threat.residual == none { threat.rating } else { threat.residual })
    [The number of threats per cell. Rows: #nice(scheme.matrix.row), columns: #nice(scheme.matrix.column).]
    heat-maps(scheme, (([Before treatment], before), ([After treatment], after)), level-colors(data, palette))
    let eliminated = after.filter(residual => residual.factors.len() == 0).len()
    if eliminated > 0 [
      #count(eliminated, "threat has", "threats have") no cell after treatment, since an elimination has no factors.
      #if risk-table-above [The risk table counts #if eliminated == 1 [it] else [them].]
    ]
  }
}

/// The risk matrix before and after treatment, with the number of threats per
/// cell.
#let risk-heat-maps(data, palette: color-palette) = draw-heat-maps(data, palette, false)

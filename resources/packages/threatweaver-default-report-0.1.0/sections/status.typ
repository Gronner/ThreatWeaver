#import "../style.typ": *

/// How far the threats have come: counts by status and treatment, how many are
/// complete, closed by triage or open, and the risk before and after treatment.
///
/// Accepted threats count as complete, since an acceptance can't be verified.
/// Threats triaged as not applicable or duplicate are closed by triage. Both
/// are settled, and the percentage counts them. A template that handles
/// triaged threats elsewhere can leave `closed_by_triage` out of it.
#let status-section(data) = {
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

    heading(level: 2)[Threats by status]
    table(
      columns: (1fr, auto),
      table.header[Status][Threats],
      [Identified, no decision yet], [#counts.by_status.identified],
      [Triaged, not applicable or duplicate], [#counts.by_status.triaged],
      [Rated], [#counts.by_status.rated],
      [Treated, not verified], [#counts.by_status.treated],
      [Verified], [#counts.by_status.verified],
    )

    heading(level: 2)[Threats by treatment]
    table(
      columns: (1fr, auto),
      table.header[Treatment][Threats],
      [Accept], [#counts.by_treatment.accept],
      [Mitigate], [#counts.by_treatment.mitigate],
      [Transfer], [#counts.by_treatment.transfer],
      [Eliminate], [#counts.by_treatment.eliminate],
    )

    if counts.risk.len() > 0 {
      heading(level: 2)[Risk before and after treatment]
      table(
        columns: (1fr, auto, auto),
        table.header[Risk level][Rated][After treatment],
        ..counts.risk.map(level => (level.variant, [#level.initial], [#level.residual])).flatten(),
      )
      [A threat without a treatment keeps its rating. Threats that are not rated are not counted.]
    }
  }
  if counts.eliminated > 0 or counts.orphans > 0 [
    Eliminated threats (#counts.eliminated) and assessment entries that name no threat (#counts.orphans) are listed in the next section.
  ]
}

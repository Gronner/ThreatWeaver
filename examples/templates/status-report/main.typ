// A short status report: the facts, the progress, the risk before and after
// treatment, and the open threats with a high risk.
//
// It is built from the blocks of the default report. Each block is a function
// that shows one part of the report and draws no heading and no page break, so
// it can go anywhere. Leave a blank line between two of them, or their texts
// run into one paragraph. The file `lib.typ` of the package lists all blocks.
// Pass the directory of this file as `template=` to `Analysis.report`.

#import "@threatweaver/default-report:0.1.0": *

#let data = json("data.json")
#show: report-style.with(data)

/// Whether a threat is open and has a high risk after treatment. The names of
/// the levels are the ones of the rating scheme.
#let urgent(threat) = {
  let rating = if threat.residual == none { threat.rating } else { threat.residual }
  threat.open and rating != none and rating.level.variant in ("HIGH", "CRITICAL")
}

= Status of #data.model.name
#scope-facts(data)

#progress(data)

== Risk before and after treatment
#risk-chart(data)

#risk-heat-maps(data)

= Open threats with a high risk
#threat-details(data, filter: urgent)

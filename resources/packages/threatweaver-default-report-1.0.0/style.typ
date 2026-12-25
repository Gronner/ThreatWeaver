// Page, fonts and helpers shared by the sections.
//
// All text that comes from the model (names, descriptions, rendered titles)
// reaches Typst as data. It is inserted as text with `#value` or `text(value)`
// and never evaluated, so it can't run code or break the layout.

#import "color.typ": *

#let sans = ("Source Sans 3", "Libertinus Serif")
#let mono = ("DejaVu Sans Mono", "Source Sans 3")

/// The language of the report, set by the caller (`sys.inputs.language`).
#let language() = sys.inputs.at("language", default: "en")

/// Whether the caller wants the overview diagram colored by risk
/// (`sys.inputs.diagram-risk-colors`).
#let diagram-risk-colors() = sys.inputs.at("diagram-risk-colors", default: false)

/// Sets the document title and language and the look of the report. Use it as
/// `#show: report-style.with(data)`.
#let report-style(data, body) = {
  set document(title: data.model.name + " – threat model report")
  set text(font: sans, size: 10pt, lang: language())
  set par(justify: false, leading: 0.6em)
  set page(
    paper: "a4",
    margin: (x: 2cm, top: 2.2cm, bottom: 2.4cm),
    numbering: "1",
    footer: context {
      set text(size: 8pt, fill: luma(90))
      grid(
        columns: (1fr, auto),
        [#data.model.name],
        counter(page).display("1 / 1", both: true),
      )
    },
  )
  set heading(numbering: "1.1")
  show heading: set text(font: sans, weight: "bold")
  show heading.where(level: 1): set text(size: 16pt)
  show heading.where(level: 1): set block(above: 1em, below: 1em)
  show heading.where(level: 2): set text(size: 12pt)
  show heading.where(level: 2): set block(above: 1.4em, below: 0.7em)
  show heading.where(level: 3): set text(size: 10.5pt)
  show raw: set text(font: mono, size: 0.9em)
  set table(
    stroke: (x: none, y: 0.4pt + luma(200)),
    inset: (x: 5pt, y: 4pt),
    fill: (_, row) => if row == 0 { luma(230) },
  )
  show table.cell.where(y: 0): set text(weight: "bold")
  set terms(separator: [: ], tight: true)
  body
}

/// `3 flows`, `1 flow`, as a string, so that it also fits text alternatives.
#let count(number, one, many) = str(number) + " " + if number == 1 { one } else { many }

/// A level 1 heading on a new page.
#let chapter(body) = {
  pagebreak(weak: true)
  heading(level: 1, body)
}

/// An ID, in a monospaced font. IDs wrap after `/` and `-`.
#let id-text(id) = text(font: mono, size: 0.88em, id)

/// `INFORMATION_DISCLOSURE` as `Information disclosure`.
#let nice(name) = {
  let words = lower(name).replace("_", " ")
  if words.len() == 0 { words } else { upper(words.first()) + words.slice(words.first().len()) }
}

/// The last part of a type ID: `threatweaver.model.Flow` as `Flow`.
#let short-type(type-id) = type-id.split(".").last()

/// A lookup table of the items of a list by their `id`.
#let by-id(items) = items.map(item => (item.id, item)).to-dict()

/// Count only the names that could occur in this reference or diagram.
#let name-counts(names) = {
  let counts = (:)
  for name in names {
    counts.insert(name, counts.at(name, default: 0) + 1)
  }
  counts
}

/// Add the ID to an ambiguous name. An unknown ID still stands for itself.
/// Typst hashes the arguments of every call of a template function. So the
/// lookup table is captured, which hashes it once, and must not be an argument.
#let namer(items) = {
  let lookup = by-id(items)
  let counts = name-counts(items.map(item => item.name))
  id => if id in lookup {
    let name = lookup.at(id).name
    if counts.at(name) > 1 { name + " (" + id + ")" } else { name }
  } else { id }
}

/// `name`, with invisible places where a word that is wider than `width` can
/// wrap: after a character that joins words, e.g. `_`, `-`, `/`, `@` or `=`, or
/// anywhere in a part that is still too wide. Needs a `context`.
#let wrappable(name, width) = {
  let fits(part) = measure(strong(part)).width <= width
  let break-up(word) = {
    let parts = word.matches(regex("[^_/.,:;=&?@-]+[_/.,:;=&?@-]*|[_/.,:;=&?@-]+")).map(match => match.text)
    parts.map(part => if fits(part) { part } else { part.clusters().join("\u{200b}") }).join("\u{200b}")
  }
  name.split(" ").map(word => if fits(word) { word } else { break-up(word) }).join(" ")
}

/// A property value as text.
#let show-value(value) = {
  if value == none {
    [–]
  } else if type(value) == array {
    value.map(item => show-value(item)).join[, ]
  } else if type(value) == bool {
    if value [yes] else [no]
  } else {
    [#value]
  }
}

/// A level with its risk value in brackets, if the rating has one, on the color
/// of the level. `color` is the function `level-colors` returns. A name that is
/// wider than `width` wraps, if one is given.
#let level-text(rating, color, width: none) = chip(color(rating.level.variant))[#if width == none [#rating.level.variant] else [#context wrappable(rating.level.variant, width)]#if rating.value != none [ (#rating.value)]]

// Measure only long runs between natural breaks. A line breaks after a hyphen or
// a slash, but not before a digit. Of the symbols, only those of ASCII belong to
// a run: a missing glyph can report the break next to it as missing, too.
#let long-token = regex("(?:[\\p{Latin}\\p{Greek}\\p{Cyrillic}\\d[!-~&&[^/-]]]|[/-]+\\d){4,}\\p{P}*")

/// Only for cells with an assigned width, never an auto column. Leave natural
/// breaks after slashes and hyphens alone. Extra breaks can survive PDF copy.
#let fitted(body) = layout(space => {
  show long-token: token => context wrappable(token.text, space.width)
  body
})

/// A cell of `fitted-table` or `detail-table` whose words must stay inside its
/// column. `words` is the text of the cell, `body` what it shows, if that isn't
/// just the text. A word that is missing in `words` can leave the column.
#let fit(words, body: auto) = (words: words, body: if body == auto [#words] else { body })

/// Cells for an ID, a list of IDs or names, and the name of an item with its
/// description below.
#let fit-id(id) = fit(id, body: id-text(id))
#let fit-ids(ids) = if ids.len() == 0 [–] else { fit(ids.join(", "), body: ids.map(id-text).join[, ]) }
#let fit-names(names) = if names.len() == 0 [–] else { fit(names.join(", ")) }
#let fit-item(item) = fit(
  item.name + "\n" + item.description,
  body: [#item.name#if item.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#item.description]]],
)

// Most words are much shorter than their column, but `fitted` costs a layout, a
// show rule and a measurement per cell, and Typst keeps all of it until the
// report is done. So the words of a whole column are searched first, for one
// that could be too wide. That is a single call of a function that Typst has
// built in, and those aren't cached.
//
// A word is counted in units of 5.75pt. At 10pt, no common character is wider in
// the bundled fonts (IDs are set at 0.88em). Wider ones count twice, like all
// beyond ASCII. A line doesn't break between a hyphen or a slash and a digit.
#let unit = 5.75
#let in-units(words) = (
  words
    .replace(regex("[/-]{2,}\\d"), "0" * 200)
    .replace(regex("[/-]\\d"), "00")
    .replace(regex("[@%MWmwOQHNUGDKRBPC&]|[^\\x00-\\x7e]"), "00")
)

/// Finds a word that may be wider than `width`, a number of points.
#let too-long(width) = regex("[^\\s/-]{" + str(calc.max(int(width / unit), 0) + 1) + ",}")

/// The widths of the columns without their inset, as numbers of points for a
/// text of 10pt. Zero, so that every word is measured, if the style isn't the
/// one of `report-style`: another font or inset, or a page without a width.
/// Needs a `context`.
#let column-widths(columns, header, rows, width) = {
  let known = (
    text.font == sans.map(lower) and text.tracking == 0pt and table.column-gutter == () and table.inset == (left: 5pt, right: 5pt, top: 4pt, bottom: 4pt)
  )
  if not known or width.pt().is-infinite() { return columns.map(_ => 0) }
  let free = width
  let shares = 0
  for (index, column) in columns.enumerate() {
    if type(column) == fraction {
      shares += column / 1fr
    } else if column == auto {
      // As wide as its widest cell, or narrower. Most have a few different ones.
      let bodies = rows.map(row => row.at(index)).dedup()
      free -= measure(stack(strong(header.at(index)), ..bodies)).width + 10pt
    } else {
      free -= column
    }
  }
  // The descriptions keep their 8.5pt in a smaller text.
  let scale = 10pt / calc.max(text.size, 8.5pt)
  columns.map(column => {
    let outer = if type(column) == fraction { free * (column / 1fr / shares) } else if column == auto { 0pt } else { column }
    calc.max((outer - 10pt).pt() * scale, 0)
  })
}

/// The rows with the bodies of their cells. Only a cell with a word that may be
/// too wide is `fitted`. The loops are on purpose: Typst caches every call of a
/// function of the template, also the one `map` gets.
#let fitted-cells(rows, widths) = {
  let columns = widths.map(_ => ())
  for row in rows {
    for (index, cell) in row.enumerate() {
      if type(cell) == dictionary { columns.at(index).push(cell.words) }
    }
  }
  let limits = ()
  for (index, width) in widths.enumerate() {
    let limit = too-long(width)
    limits.push(if in-units(columns.at(index).join("\n", default: "")).contains(limit) { limit })
  }
  let result = ()
  for row in rows {
    let cells = ()
    for (index, cell) in row.enumerate() {
      let limit = limits.at(index)
      cells.push(if type(cell) != dictionary {
        cell
      } else if limit != none and in-units(cell.words).contains(limit) {
        fitted(cell.body)
      } else {
        cell.body
      })
    }
    result.push(cells)
  }
  result
}

/// The table that `draw` returns for the space there is. A figure looks for a
/// table in its body to count it as one, and doesn't see into a `layout`. It
/// does see the one in the metadata, which isn't shown.
#let sized-table(draw) = metadata(table()) + layout(draw)

/// A table with cells of `fit`. An `auto` column can't have such cells.
/// `details` has the content of a row below each row, or `none`.
#let fitted-table(columns, header, rows, details: ()) = sized-table(space => {
  let cells = fitted-cells(rows, column-widths(columns, header, rows, space.width))
  for (index, detail) in details.enumerate() {
    if detail != none {
      // No line between the two rows, since they belong together.
      cells.at(index) = cells.at(index).map(cell => table.cell(stroke: (bottom: none), cell))
      cells.at(index).push(table.cell(colspan: columns.len(), stroke: (top: none), detail))
    }
  }
  table(columns: columns, table.header(..header), ..cells.flatten())
})

/// A table whose entries have a row of details below all cells but the last.
/// `entries` has pairs of the cells and the details, a cell of `fit` or `none`.
/// The last cell spans both rows to keep them on one page. Not the first one:
/// the text of a cell that spans rows comes after the rest of its row in the
/// PDF.
///
/// Long rows can still break, since Typst cuts off what doesn't fit on a page.
/// Only the last column can be `auto`. The details would widen another one.
#let detail-table(columns, header, entries) = sized-table(space => {
  let summaries = entries.map(entry => entry.first())
  let widths = column-widths(columns, header, summaries, space.width)
  let details-width = widths.slice(0, -1).sum()
  let bodies = fitted-cells(summaries, widths)
  let details = fitted-cells(entries.map(entry => (entry.last(),)), (details-width,))
  let limit = calc.min(200pt, space.height / 3)
  let rows(summary, detail, breakable) = (
    ..summary.slice(0, -1).map(cell => table.cell(stroke: (bottom: none), inset: (bottom: 3pt), cell)),
    table.cell(rowspan: 2, breakable: breakable, summary.last()),
    table.cell(colspan: columns.len() - 1, stroke: (top: none), inset: (top: 3pt), detail),
  )
  // Measuring lays out a second table per entry. So the length of the text rules
  // out the short ones first. A line is 14pt, a character 6.5pt, which is more
  // than usual. If a rare text is higher than that, it still fits on a page.
  let height(words, width) = {
    let lines = words.len() * 6.5 / calc.max(width, 20) + words.matches("\n").len() + 1
    lines * 14pt
  }
  let cells = ()
  for (index, (summary, detail)) in entries.enumerate() {
    let body = bodies.at(index)
    if detail == none {
      cells += body
      continue
    }
    let detail-body = details.at(index).first()
    let estimate = 0pt
    for (column, cell) in summary.enumerate() {
      if type(cell) == dictionary { estimate = calc.max(estimate, height(cell.words, widths.at(column))) }
    }
    let breakable = estimate + height(detail.words, details-width) > limit
    // In a large table that costs too much, so a longer entry can break.
    if breakable and entries.len() <= 200 {
      breakable = measure(width: space.width, table(columns: columns, ..rows(body, detail-body, true))).height > limit
    }
    cells += rows(body, detail-body, breakable)
  }
  table(columns: columns, table.header(..header), ..cells)
})

/// The risk of a threat: its level and risk value, or the risk before and
/// after treatment. `width` is the one of `level-text`.
#let risk-text(threat, color, width: none) = {
  let level-text = level-text.with(width: width)
  if threat.rating == none {
    [–]
  } else {
    let initial = threat.rating
    let residual = if threat.residual == none { initial } else { threat.residual }
    if initial.level.variant == residual.level.variant and initial.value == residual.value [#level-text(initial, color)] else [#level-text(initial, color) → #level-text(residual, color)]
  }
}

/// A function that gives the name of an assumption with its status, by its ID.
/// An invalid one stands out. Create it once and not per threat, for the same
/// reason as `namer`.
#let assumption-texts(assumptions) = {
  let lookup = by-id(assumptions)
  let assumption-name = namer(assumptions)
  id => {
    let assumption = lookup.at(id)
    [#assumption-name(id) (#if assumption.status == "invalid" [*invalid*] else [#assumption.status])]
  }
}

/// A short note in a framed box.
#let notice(body) = block(
  width: 100%,
  inset: 8pt,
  stroke: 0.6pt + luma(150),
  radius: 2pt,
  body,
)

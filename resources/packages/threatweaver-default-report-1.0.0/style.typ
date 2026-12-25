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
#let id-scale = 0.88
#let id-text(id) = text(font: mono, size: id-scale * 1em, id)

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

/// A function that adds invisible places to wrap to the words of a text that are
/// wider than `width`: after a character that joins words, e.g. `_`, `-`, `/`,
/// `@` or `=`, or anywhere in a part that is still too wide. The core has it,
/// since measuring in Typst takes most of the time and memory of a large report
/// (ADR-0032). The places can survive copying from the PDF. Needs a `context`.
#let wrapper(width) = sys.inputs.wrap-words.with(
  width: width,
  font: if type(text.font) == array { text.font } else { (text.font,) },
  size: text.size,
  tracking: text.tracking.to-absolute(),
)

/// `name` for a place of this width, which can be exactly the one of the name.
/// `wrapper` adds up the letters without kerning, so it can find such a name too
/// wide. Only for a few names, since it measures them. Needs a `context`.
#let wrappable(name, width) = if measure(strong(name)).width <= width { name } else { (wrapper(width))(name) }

/// A property value as text. `wrap` is the function of a `fit`.
#let show-value(value, wrap) = {
  if value == none {
    [–]
  } else if type(value) == array {
    value.map(item => show-value(item, wrap)).join[, ]
  } else if type(value) == bool {
    if value [yes] else [no]
  } else {
    [#wrap(str(value))]
  }
}

/// A level with its risk value in brackets, if the rating has one, on the color
/// of the level. `color` is the function `level-colors` returns. A name that is
/// wider than `width` wraps, if one is given.
#let level-text(rating, color, width: none) = chip(color(rating.level.variant))[#if width == none [#rating.level.variant] else [#context wrappable(rating.level.variant, width)]#if rating.value != none [ (#rating.value)]]

/// A cell of `fitted-table` or `detail-table` whose words must stay inside its
/// column. `words` is its text. If it shows more than just that, `body` is a
/// function that returns what it shows. It gets the function of `wrapper` for
/// the column and has to call it for every text of the user.
#let fit(words, body: auto) = (words: words, body: body)

/// What cells show: an ID, and the name of an item with its description below.
#let wrapped-id(id, wrap) = id-text(wrap(id, font: mono, scale: id-scale))
#let small-text(body, wrap) = if body != "" [ \ #text(size: 8.5pt, fill: luma(80))[#wrap(body, size: 8.5pt)]]
#let name-and-description(item, wrap) = [#wrap(item.name)#small-text(item.description, wrap)]

/// Cells for an ID, a list of IDs or names, and an item with its description.
#let fit-id(id) = fit(id, body: wrapped-id.with(id))
#let fit-ids(ids) = if ids.len() == 0 [–] else { fit(ids.join(", "), body: wrap => ids.map(id => wrapped-id(id, wrap)).join[, ]) }
#let fit-names(names) = if names.len() == 0 [–] else { fit(names.join(", ")) }
#let fit-item(item) = fit(item.name + "\n" + item.description, body: name-and-description.with(item))

/// Whether cells look as `report-style` makes them, so that `column-widths` and
/// `short-height` are right. A template can also style cells with rules that a
/// `context` outside of them doesn't see. So a small table is measured: it shows
/// rules for all cells, for columns and for the first rows, but not one for a
/// certain later row or text. Needs a `context`.
#let has-usual-style(columns) = {
  let known = (
    text.font == sans.map(lower) and text.tracking == 0pt and text.spacing == 100% + 0pt and par.leading == 0.6em and table.column-gutter == () and table.inset == (left: 5pt, right: 5pt, top: 4pt, bottom: 4pt)
  )
  if not known { return false }
  let sample = strong[Wi0 \ Wi0]
  let cell = measure(sample)
  let row = range(columns).map(_ => sample)
  let sizes = measure(table(columns: columns, table.header(..row), ..row, ..row, ..row))
  let same(left, right) = calc.abs((left - right).pt()) < 0.01
  same(sizes.width, columns * (cell.width + 10pt)) and same(sizes.height, 4 * (cell.height + 8pt))
}

/// The widths of the columns without their inset, in the usual style. Needs a
/// `context`.
#let column-widths(columns, header, rows, width) = {
  let shares = 0
  for (index, column) in columns.enumerate() {
    if type(column) == fraction {
      shares += column / 1fr
    } else if column == auto {
      // As wide as its widest cell, or narrower. Most have a few different ones.
      let bodies = rows.map(row => row.at(index)).dedup()
      width -= measure(stack(strong(header.at(index)), ..bodies)).width + 10pt
    } else {
      width -= column
    }
  }
  columns.map(column => {
    let outer = if type(column) == fraction { width * (column / 1fr / shares) } else if column == auto { 0pt } else { column }
    calc.max(outer - 10pt, 0pt)
  })
}

/// What a cell of `fit` shows. Without a `wrap` for its column, it asks for its
/// own width and style.
#let shown(cell, wrap) = {
  if type(cell) != dictionary { return cell }
  let show-with(wrap) = if cell.body == auto [#wrap(cell.words)] else { (cell.body)(wrap) }
  if wrap == none { layout(space => show-with(wrapper(space.width))) } else { show-with(wrap) }
}

/// The widths of the columns if they are known, otherwise `none`. A layout per
/// cell takes about a third more time and half more memory for a large report,
/// but in a small table, less than looking at the style. Needs a
/// `context`.
#let known-widths(columns, header, rows, width) = {
  if rows.len() > 10 and not width.pt().is-infinite() and has-usual-style(columns.len()) {
    column-widths(columns, header, rows, width)
  }
}

/// The rows with what their cells show. The loops are on purpose: Typst caches
/// every call of a function of the template, also the one `map` gets.
#let fitted-cells(rows, widths) = {
  let wrappers = if widths != none { widths.map(wrapper) }
  let result = ()
  for row in rows {
    let cells = ()
    for (index, cell) in row.enumerate() {
      cells.push(shown(cell, if wrappers != none { wrappers.at(index) }))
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
  let cells = fitted-cells(rows, known-widths(columns, header, rows, space.width))
  for (index, detail) in details.enumerate() {
    if detail != none {
      // No line between the two rows, since they belong together.
      cells.at(index) = cells.at(index).map(cell => table.cell(stroke: (bottom: none), cell))
      cells.at(index).push(table.cell(colspan: columns.len(), stroke: (top: none), detail))
    }
  }
  table(columns: columns, table.header(..header), ..cells.flatten())
})

// What Typst breaks a line at, also as `repr` writes it in a string.
#let line-end = regex("\r\n|[\n\r\u{b}\u{c}\u{85}\u{2028}\u{2029}]|\\\\(n|r|u\\{(b|c|85|2028|2029)\\})")

/// About how high a text is in the usual style: a line is 14pt, a letter 6.5pt,
/// which is more than usual. A rare text is up to 2.5 times as high. Needs a
/// `context`.
#let short-height(words, width) = {
  let scale = calc.max(text.size / 10pt, 1)
  let lines = words.len() * 6.5pt * scale / calc.max(width, 20pt) + words.matches(line-end).len() + 1
  lines * 14pt * scale
}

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
  let widths = known-widths(columns, header, summaries, space.width)
  let details-width = if widths != none { widths.slice(0, -1).sum() }
  let bodies = fitted-cells(summaries, widths)
  let details = fitted-cells(entries.map(entry => (entry.last(),)), if widths != none { (details-width,) })
  let limit = calc.min(200pt, space.height / 3)
  let rows(summary, detail, breakable) = (
    ..summary.slice(0, -1).map(cell => table.cell(stroke: (bottom: none), inset: (bottom: 3pt), cell)),
    table.cell(rowspan: 2, breakable: breakable, summary.last()),
    table.cell(colspan: columns.len() - 1, stroke: (top: none), inset: (top: 3pt), detail),
  )
  let cells = ()
  for (index, (summary, detail)) in entries.enumerate() {
    let body = bodies.at(index)
    if detail == none {
      cells += body
      continue
    }
    let detail-body = details.at(index).first()
    // Measuring lays out a second table per entry. So the length of the text
    // rules out the short ones first, if the style is known. If one is higher
    // than it seems, it still fits on a page: the limit is a third of it.
    let breakable = widths == none or {
      let height = 0pt
      for (column, cell) in summary.enumerate() {
        if type(cell) == dictionary { height = calc.max(height, short-height(cell.words, widths.at(column))) }
      }
      height + short-height(detail.words, details-width) > limit
    }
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
  (id, wrap: name => name) => {
    let assumption = lookup.at(id)
    [#wrap(assumption-name(id)) (#if assumption.status == "invalid" [*invalid*] else [#assumption.status])]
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

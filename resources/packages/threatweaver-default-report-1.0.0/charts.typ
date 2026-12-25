// Charts drawn with plain Typst. The bars and the heat maps are tables with the
// numbers in them, so a screen reader reads them like any other table and they
// need no text alternative. Only the progress bar is a figure with one.
#import "style.typ": *

/// A number with its bar, for a table cell. The bar fills the cell if the number
/// is the `total`.
#let bar(number, total, fill) = grid(
  columns: (0.55em * calc.max(3, str(total).len()), 1fr),
  column-gutter: 6pt,
  align: (right + horizon, left + horizon),
  [#number],
  // An empty bar keeps the rows equally high.
  rect(width: 100% * number / total, height: 0.75em, ..if number > 0 { (fill: fill, stroke: outline) } else { (stroke: none) }),
)

/// The parts of a whole as one bar with a legend. Each part is a name, a number
/// and a fill. `alt` is read instead of the figure, so it has to name the
/// numbers, too.
#let progress-bar(parts, alt) = figure(alt: alt, {
  let shown = parts.filter(((_, number, _)) => number > 0)
  grid(
    columns: shown.map(((_, number, _)) => number * 1fr),
    rows: 14pt,
    stroke: outline,
    ..shown.map(((_, _, fill)) => grid.cell(fill: fill)[]),
  )
  v(-0.4em)
  set text(size: 8.5pt)
  parts.map(((name, number, fill)) => {
    box(width: 7pt, height: 7pt, fill: fill, stroke: outline)
    [#h(3pt)#name: #number]
  }).join(h(1.6em))
})

/// The variants of a factor of the rating scheme, lowest first.
#let factor-variants(scheme, name) = {
  scheme.factors.find(factor => factor.name == name).variants.map(variant => variant.variant)
}

/// The space around the text in a cell of a heat map.
#let heat-map-inset = 3pt

/// The risk matrix with the number of threats in each cell. `ratings` are
/// ratings or residuals; the ones without factors have no cell. `label-width`
/// and `cell-width` are the widths of the columns.
#let heat-map(scheme, ratings, color, label-width, cell-width) = {
  let matrix = scheme.matrix
  let rows = factor-variants(scheme, matrix.row)
  let columns = factor-variants(scheme, matrix.column)
  let numbers = rows.map(row => (row, columns.map(column => (column, 0)).to-dict())).to-dict()
  for rating in ratings.filter(rating => rating.factors.len() > 0) {
    let chosen = rating.factors.map(factor => (factor.name, factor.variant)).to-dict()
    numbers.at(chosen.at(matrix.row)).at(chosen.at(matrix.column)) += 1
  }
  let text-width = cell-width - 2 * heat-map-inset
  table(
    columns: (label-width, ..columns.map(_ => cell-width)),
    inset: heat-map-inset,
    stroke: 0.4pt + luma(200),
    table.header([], ..columns.map(column => table.cell(align: center + bottom, wrappable(column, text-width)))),
    ..rows.zip(matrix.cells).map(((row, levels)) => (
      table.cell(align: horizon, strong(wrappable(row, label-width - 2 * heat-map-inset))),
      ..columns.zip(levels).map(((column, level)) => {
        let fill = color(level)
        let number = numbers.at(row).at(column)
        table.cell(fill: fill, align: center + horizon, {
          set text(fill: ink(fill))
          text(size: 12pt, weight: "bold")[#if number > 0 [#number] else [–]]
          linebreak()
          wrappable(level, text-width)
        })
      }),
    )).flatten(),
  )
}

/// Two heat maps with their titles: next to each other if every name fits its
/// cell, otherwise one below the other. `maps` are pairs of a title and ratings.
#let heat-maps(scheme, maps, color) = {
  set text(size: 7.5pt)
  layout(size => {
    let widest(names) = calc.max(..names.map(name => measure(strong(name)).width)) + 2 * heat-map-inset
    let rows = factor-variants(scheme, scheme.matrix.row)
    let columns = factor-variants(scheme, scheme.matrix.column)
    let names = (..columns, ..scheme.matrix.cells.flatten())
    let gutter = 12pt
    // The width of the row names and of the cells if a map is `width` wide.
    let widths(width) = {
      let label = calc.min(widest(rows) + 4pt, width / 4)
      (label, (width - label) / columns.len())
    }
    let half = (size.width - gutter) / 2
    let (label, cell) = widths(half)
    let titled((title, ratings), label, cell) = {
      block(sticky: true, strong(title))
      heat-map(scheme, ratings, color, label, cell)
    }
    if widest(rows) < label and widest(names) <= cell {
      grid(columns: (half, half), column-gutter: gutter, ..maps.map(map => titled(map, label, cell)))
    } else {
      let (label, cell) = widths(size.width)
      for map in maps { titled(map, label, cell) }
    }
  })
}

/// The risk matrix as a table, with the level of each cell on its color.
#let level-matrix(scheme, color) = layout(size => {
  let matrix = scheme.matrix
  let rows = factor-variants(scheme, matrix.row)
  let columns = factor-variants(scheme, matrix.column)
  let inset = 5pt
  let factors = (nice(matrix.row), nice(matrix.column))
  let widest = calc.max(..factors.map(name => measure(strong(name)).width), ..rows.map(row => measure(row).width))
  let label-width = calc.min(widest + 2 * inset, size.width / 4)
  let cell-width = (size.width - label-width) / columns.len()
  let text-width = cell-width - 2 * inset
  table(
    columns: (label-width, ..columns.map(_ => cell-width)),
    inset: (x: inset, y: 4pt),
    table.header(
      factors.map(name => wrappable(name, label-width - 2 * inset)).join(linebreak()),
      ..columns.map(column => wrappable(column, text-width)),
    ),
    ..rows.zip(matrix.cells).map(((row, levels)) => (
      wrappable(row, label-width - 2 * inset),
      ..levels.map(level => table.cell(fill: color(level), text(fill: ink(color(level)), wrappable(level, text-width)))),
    )).flatten(),
  )
})

/// The number of threats per risk level before and after treatment, with bars.
/// `risk` are the counts per level, and `total` is the number a full bar stands
/// for. The column of the levels grows with their names, within limits.
#let risk-table(risk, total, color) = layout(size => {
  let inset = 5pt
  let chips = risk.map(level => measure(chip(white, level.variant)).width)
  let widest = calc.max(..chips) + 2 * inset + 0.1pt
  let label-width = calc.min(calc.max(widest, size.width / 4), size.width * 2 / 5)
  let text-width = label-width - 2 * inset - 2 * chip-inset
  table(
    columns: (label-width, 1fr, 1fr),
    inset: (x: inset, y: 4pt),
    table.header[Risk level][Rated][After treatment],
    ..risk.map(level => {
      let fill = color(level.variant)
      (
        chip(fill, wrappable(level.variant, text-width)),
        bar(level.initial, total, fill),
        bar(level.residual, total, fill),
      )
    }).flatten(),
  )
})

// The colors of the report.
//
// Nothing depends on a color alone: every colored thing also has its name or
// number as text. Typst's PDF/UA check doesn't look at contrast, so `ink` takes
// care of it.

/// The default colors. A palette has these entries:
/// - `levels`: the stops of the ramp from the lowest to the highest risk level,
///   two or more. It has to get darker, so that the order of the levels
///   survives a grayscale print and color blindness. The ramp is for risk only.
/// - `bar`: bars that don't show a risk level.
/// - `deny` and `warn`: the levels of lint findings.
#let color-palette = (
  levels: (rgb("#fff1bf"), rgb("#f7a144"), rgb("#c43c2e"), rgb("#5e1030")),
  bar: rgb("#2f6594"),
  deny: rgb("#2f6594"),
  warn: rgb("#dce8f3"),
)

/// The same without hues.
#let gray-palette = (
  levels: (luma(245), luma(190), luma(110), luma(40)),
  bar: luma(90),
  deny: luma(60),
  warn: luma(225),
)

/// The thin frame around everything that is filled, since pale colors are hard
/// to tell from the paper.
#let outline = 0.4pt + luma(120)

/// How bright a color is, from 0 to 1 (the relative luminance of WCAG 2).
#let luminance(color) = {
  let (red, green, blue) = rgb(color).components(alpha: false).map(part => {
    let value = part / 100%
    if value <= 0.04045 { value / 12.92 } else { calc.pow((value + 0.055) / 1.055, 2.4) }
  })
  0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// Black or white, whichever is easier to read on `fill`. At a luminance of
/// 0.179 both have a contrast of about 4.6 to 1, everywhere else one has more.
#let ink(fill) = if luminance(fill) > 0.179 { black } else { white }

/// The color of a level for a line on white paper. A pale one is darkened until
/// its contrast is at least 3 to 1, or the line would be lost. The DOT has the
/// color as a hex code, which rounds it, so that is the one to check.
#let line-color(color) = {
  while 1.05 / (luminance(rgb(color.to-hex())) + 0.05) < 3 { color = color.darken(4%) }
  color
}

/// The space left and right of the text of a chip.
#let chip-inset = 3.5pt

/// Text on a colored background.
#let chip(fill, body) = box(
  fill: fill,
  stroke: outline,
  radius: 2pt,
  inset: (x: chip-inset),
  outset: (y: 2.2pt),
  text(fill: ink(fill), body),
)

/// A function that gives the color of a risk level by its name. The color comes
/// from the rank of the level in the scale, since a scheme can have any levels.
#let level-colors(data, palette) = {
  let colors = (:)
  if data.rating_scheme != none {
    let levels = data.rating_scheme.levels
    let ramp = gradient.linear(..palette.levels, space: oklab)
    for (rank, level) in levels.enumerate() {
      colors.insert(level.variant, ramp.sample(100% * rank / calc.max(levels.len() - 1, 1)))
    }
  }
  level => colors.at(level)
}

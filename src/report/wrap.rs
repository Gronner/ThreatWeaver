//! `wrap-words`, a function for the default template: it adds places where a
//! word can wrap that is wider than its column (ADR-0032).
//!
//! In Typst, this needs a layout, a show rule and a measurement per cell, and
//! Typst keeps all of their results until the report is done. That took most of
//! the time and memory of a large report.

use std::sync::LazyLock;

use typst::World;
use typst::comemo::Tracked;
use typst::diag::SourceResult;
use typst::engine::Engine;
use typst::foundations::{
    Args, Array, CastInfo, Context, Func, IntoValue, NativeFuncData, NativeFuncPtr, Regex, Scope,
    Str, Value,
};
use typst::layout::{Abs, Length};
use typst::text::{FontInstance, FontStretch, FontStyle, FontVariant, FontVariations, FontWeight};

/// The name of the function in `sys.inputs`.
pub const NAME: &str = "wrap-words";

/// A zero-width space.
const BREAK: char = '\u{200b}';
/// Characters that join words. A word that is too wide wraps after them first.
const JOINERS: &str = "_/.,:;=&?@-";
/// No letter is wider, in em. A text that is short enough by this needs no font.
const WIDEST_LETTER: f64 = 1.3;

// Typst's `#[func]` macro writes the same, but needs `typst-library` as a direct
// dependency.
static WRAP_WORDS: NativeFuncData = NativeFuncData {
    function: NativeFuncPtr(&wrap_words),
    name: NAME,
    title: "Wrap words",
    docs: "Adds places to wrap to words that are wider than `width`.",
    def_site: None,
    keywords: &[],
    contextual: false,
    scope: LazyLock::new(&Scope::new),
    params: LazyLock::new(&Vec::new),
    returns: LazyLock::new(&|| CastInfo::Any),
};

/// The function as a value for `sys.inputs`.
pub fn function() -> Func {
    Func::from(&WRAP_WORDS)
}

/// `wrap-words(text, width: 80pt, font: ("source sans 3",), size: 10pt,
/// scale: 1.0, tracking: 0pt)`: the text for a column of this width. The size of
/// the letters is `size * scale`. A letter counts as wide as it is in regular or
/// bold, since a style of the template can make any cell bold, and not every
/// letter is wider then.
///
/// If an argument is given twice, the last one counts. So a template can set
/// them for a column and change one for a cell.
fn wrap_words(engine: &mut Engine, _: Tracked<Context>, args: &mut Args) -> SourceResult<Value> {
    let width = args.named::<Length>("width")?.unwrap_or_default().abs;
    let families = args.named::<Array>("font")?.unwrap_or_default();
    let size = args.named::<Length>("size")?.unwrap_or_default().abs;
    let scale = args.named::<f64>("scale")?.unwrap_or(1.0);
    let tracking = args.named::<Length>("tracking")?.unwrap_or_default().abs;
    let text = args.expect::<Str>("text")?;
    args.take().finish()?;

    let (width, size, tracking) = (width.to_pt(), size.to_pt() * scale, tracking.to_pt());
    if text.len() as f64 * (size * WIDEST_LETTER + tracking) <= width {
        return Ok(text.into_value());
    }
    let fonts = fonts_of(engine, &families, size);
    let advance = |character: char| {
        let em = fonts.iter().find_map(|variants| {
            let advances = variants.iter().filter_map(|font| {
                let glyph = font.ttf().glyph_index(character)?;
                Some(font.x_advance(glyph.0)?.get())
            });
            advances.reduce(f64::max)
        });
        // Typst takes another font then. Few letters are wider than 1 em.
        let em = em.unwrap_or(if is_mark(character) { 0.0 } else { 1.0 });
        em * size + tracking
    };
    Ok(match wrapped(&text, width, advance) {
        Some(wrapped) => wrapped.into_value(),
        None => text.into_value(),
    })
}

/// The regular and the bold font of each family that the report has, in the
/// order in which Typst tries them.
fn fonts_of(engine: &Engine, families: &Array, size: f64) -> Vec<[FontInstance; 2]> {
    let font = |family: &str, weight| {
        let variant = FontVariant::new(FontStyle::Normal, weight, FontStretch::NORMAL);
        let index = engine.world.book().select(family, variant)?;
        let font = engine.world.font(index)?;
        Some(font.instantiate(variant, Abs::pt(size), &FontVariations::default()))
    };
    families
        .iter()
        .filter_map(|family| match family {
            Value::Str(name) => Some(name.to_lowercase()),
            // A family that is only for some characters.
            Value::Dict(family) => match family.get("name") {
                Ok(Value::Str(name)) => Some(name.to_lowercase()),
                _ => None,
            },
            _ => None,
        })
        .filter_map(|name| {
            Some([
                font(&name, FontWeight::REGULAR)?,
                font(&name, FontWeight::BOLD)?,
            ])
        })
        .collect()
}

/// Whether a character belongs to a word that only wraps where a break is added:
/// ASCII, and Latin, Greek and Cyrillic letters with their marks. There is no
/// break next to any other one: if no font has it, Typst would report the break
/// as missing, too.
fn in_word(character: char) -> bool {
    static OTHER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[\p{Latin}\p{Greek}\p{Cyrillic}\p{M}\d]").expect("the pattern is valid")
    });
    if character.is_ascii() {
        character.is_ascii_graphic()
    } else {
        OTHER.is_match(character.encode_utf8(&mut [0; 4]))
    }
}

/// Whether a character is a mark on the one before it, as in a decomposed `é`.
fn is_mark(character: char) -> bool {
    static MARK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\p{M}").expect("the pattern is valid"));
    !character.is_ascii() && MARK.is_match(character.encode_utf8(&mut [0; 4]))
}

/// `text` with breaks in the words that are wider than `width`, or `None` if
/// there are none. `advance` gives the width of a character.
fn wrapped(text: &str, width: f64, advance: impl Fn(char) -> f64) -> Option<String> {
    let mut result: Option<String> = None;
    let mut copied = 0;
    let mut start = 0;
    let mut word_width = 0.0;
    let mut characters = text.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        let end = index + character.len_utf8();
        let next = characters.peek().map(|(_, next)| *next);
        let inside = in_word(character);
        if inside {
            word_width += advance(character);
            // A line breaks after a hyphen or a slash, but not before a digit.
            let natural = matches!(character, '-' | '/')
                && next.is_some_and(|next| !matches!(next, '-' | '/') && !next.is_ascii_digit());
            if !natural && next.is_some() {
                continue;
            }
        }
        let word_end = if inside { end } else { index };
        if word_width > width {
            let output = result.get_or_insert_default();
            output.push_str(&text[copied..start]);
            break_up(&text[start..word_end], width, &advance, output);
            copied = word_end;
        }
        start = end;
        word_width = 0.0;
    }
    result.map(|mut output| {
        output.push_str(&text[copied..]);
        output
    })
}

/// Add breaks after the characters that join words, and everywhere in a part
/// that is still too wide.
fn break_up(word: &str, width: f64, advance: &impl Fn(char) -> f64, output: &mut String) {
    let joins = |character: char| JOINERS.contains(character);
    let mut rest = word;
    while !rest.is_empty() {
        let name = rest.find(joins).unwrap_or(rest.len());
        let joiners = rest[name..]
            .find(|character| !joins(character))
            .unwrap_or(rest.len() - name);
        let (part, after) = rest.split_at(name + joiners);
        if part.chars().map(advance).sum::<f64>() <= width {
            output.push_str(part);
        } else {
            for (index, character) in part.chars().enumerate() {
                if index > 0 && !is_mark(character) {
                    output.push(BREAK);
                }
                output.push(character);
            }
        }
        rest = after;
        if !rest.is_empty() {
            output.push(BREAK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wrapped text with `|` for a break. Every character is 1 wide, `W` 2.
    fn wrap(text: &str, width: f64) -> String {
        let advance = |character| if character == 'W' { 2.0 } else { 1.0 };
        match wrapped(text, width, advance) {
            Some(wrapped) => wrapped.replace(BREAK, "|"),
            None => text.to_owned(),
        }
    }

    #[test]
    fn words_that_fit_stay_as_they_are() {
        for text in ["", " ", "short", "several short words", "a-b/c"] {
            assert_eq!(wrapped(text, 7.0, |_| 1.0), None, "{text}");
        }
        assert_eq!(wrapped("exact", 5.0, |_| 1.0), None);
    }

    #[test]
    fn a_word_that_is_too_wide_wraps_anywhere() {
        assert_eq!(wrap("abcdef", 5.0), "a|b|c|d|e|f");
        assert_eq!(wrap("WWW", 5.0), "W|W|W");
    }

    #[test]
    fn a_word_wraps_after_joining_characters_if_that_is_enough() {
        assert_eq!(wrap("first_second", 7.0), "first_|second");
        assert_eq!(wrap("a.b@c", 3.0), "a.|b@|c");
        assert_eq!(wrap("ab__cdefg", 4.0), "ab__|c|d|e|f|g");
        assert_eq!(wrap("_abc", 3.0), "_|abc");
    }

    #[test]
    fn only_the_words_that_are_too_wide_change() {
        assert_eq!(wrap("one abcdef, two", 6.0), "one a|b|c|d|e|f|, two");
        assert_eq!(wrap("abcd\nabcdef\nab", 5.0), "abcd\na|b|c|d|e|f\nab");
    }

    #[test]
    fn a_line_breaks_after_a_hyphen_or_a_slash_without_help() {
        assert_eq!(wrap("first-second/third", 7.0), "first-second/third");
        assert_eq!(wrap("first-abcdefgh", 6.0), "first-a|b|c|d|e|f|g|h");
        // The hyphen stays on the line of its word.
        assert_eq!(wrap("abcde-f", 5.0), "a|b|c|d|e|-f");
    }

    #[test]
    fn a_line_doesnt_break_between_a_hyphen_and_a_digit() {
        assert_eq!(wrap("2026-12-24", 5.0), "2026-|12-|24");
        assert_eq!(wrap("--1--1", 5.0), "--|1--|1");
        assert_eq!(wrap("a-1", 3.0), "a-1");
    }

    #[test]
    fn a_mark_stays_with_its_letter() {
        assert_eq!(
            wrap("e\u{301}e\u{301}e\u{301}", 5.0),
            "e\u{301}|e\u{301}|e\u{301}"
        );
    }

    #[test]
    fn letters_beyond_ascii_count_and_other_scripts_get_no_break() {
        assert_eq!(wrap("Straßenöl", 5.0), "S|t|r|a|ß|e|n|ö|l");
        assert_eq!(wrap("Ключница", 5.0), "К|л|ю|ч|н|и|ц|а");
        // Letters from several blocks of Unicode.
        assert_eq!(wrap("Məlumat", 5.0), "M|ə|l|u|m|a|t");
        assert_eq!(wrap("ɓɗƴꜧⱥ", 4.0), "ɓ|ɗ|ƴ|ꜧ|ⱥ");
        assert_eq!(wrap("漢字漢字漢字漢字", 5.0), "漢字漢字漢字漢字");
        assert_eq!(wrap("🔒abcdef🔒", 5.0), "🔒a|b|c|d|e|f🔒");
    }
}

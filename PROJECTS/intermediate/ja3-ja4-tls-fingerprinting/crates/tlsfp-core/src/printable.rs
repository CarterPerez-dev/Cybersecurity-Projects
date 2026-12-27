// ©AngelaMos | 2026
// printable.rs

use std::fmt::{self, Display, Write};

/// Shows text on one line of a terminal or a log, whoever wrote it.
///
/// Server names, User-Agents, and the labels of an imported feed are chosen by
/// other people and can hold any character. Printed as they are, a line feed
/// forges a line of output, an escape sequence erases the lines above it, and a
/// direction mark shows a name backwards. Every character that would not show
/// up as itself is printed as its code instead, such as `\n` or `\u{1b}`.
///
/// This belongs where text is printed and nowhere else. JSON has an escaping of
/// its own, and the database keeps what was sent.
pub struct Printable<T>(pub T);

impl<T: Display> Display for Printable<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(Escaping(f), "{}", self.0)
    }
}

/// Writes through to a formatter, escaping on the way.
pub(crate) struct Escaping<'a, 'f>(pub &'a mut fmt::Formatter<'f>);

impl Write for Escaping<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut written = 0;
        for (at, c) in text.char_indices().filter(|(_, c)| !is_visible(*c)) {
            self.0.write_str(&text[written..at])?;
            write!(self.0, "{}", c.escape_default())?;
            written = at + c.len_utf8();
        }
        self.0.write_str(&text[written..])
    }
}

/// True for a character that shows up as itself. Outside ASCII this is the
/// notion of Rust's own debug output, which knows the characters that are
/// invisible or change the direction of text.
fn is_visible(c: char) -> bool {
    matches!(c, ' '..='~') || c.escape_debug().len() == 1
}

#[cfg(test)]
mod tests {
    use super::Printable;

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in [
            "",
            "Mozilla/5.0 (X11; Linux x86_64) \"quoted\" it's C:\\path",
            "Приложение/1.0 微信 caf\u{e9} \u{fffd}",
        ] {
            assert_eq!(Printable(text).to_string(), text);
        }
    }

    #[test]
    fn characters_that_do_not_show_are_printed_as_their_code() {
        for (text, printed) in [
            ("a\nb\r\tc", r"a\nb\r\tc"),
            ("\u{1b}[2J", r"\u{1b}[2J"),
            ("\u{7}\u{7f}\0", r"\u{7}\u{7f}\u{0}"),
            ("\u{9b}1A", r"\u{9b}1A"),
            ("evil\u{202e}moc.elpmaxe", r"evil\u{202e}moc.elpmaxe"),
            ("a\u{200b}b\u{2028}c", r"a\u{200b}b\u{2028}c"),
        ] {
            assert_eq!(Printable(text).to_string(), printed);
        }
    }

    #[test]
    fn a_whole_line_is_escaped_across_its_parts() {
        let line = Printable(format_args!("sni={} ua={}", "a\n", "\u{1b}b")).to_string();
        assert_eq!(line, r"sni=a\n ua=\u{1b}b");
    }
}

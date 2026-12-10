//! C coloured without a document: a quote of a C line (evidence, a
//! thread's line) or a code block in a post is text alone, so its tokens
//! are found lexically and given the C view's kinds ([`CTokenKind`]),
//! which colour them as the C pane does.
//!
//! - Keywords (those of control flow apart), the builtin types (C's own,
//!   `bool`, the fixed-width `uint64_t` and the like), `true`, `false`
//!   and `NULL` as keywords.
//! - Numbers as C writes them: `8388608.0f`, `0x1.8p3`, `10UL`, `1e-5`.
//! - Strings and characters (their prefixes, escapes, an unfinished one
//!   to its line's end), comments (`/* */` across lines), a preprocessor
//!   directive (`#include`, and its `<header>` as a string).
//! - Names by what is around them: called (`f(`) a function, written in
//!   capitals (`INT64_MIN`) a macro, after `.` or `->` a field, after
//!   `struct`, `union` or `enum`, ending in `_t`, declaring a name after
//!   it or cast to (`(pair *)`) a type, after `goto` or starting a line
//!   and a statement before `:` a label; any other a local.
//! - Operators and punctuation as the C view's (`.` and `->` operators).

use std::ops::Range;

use crate::CTokenKind;

/// Keywords of control flow.
const CONTROL: &[&str] = &[
    "if", "else", "for", "while", "do", "switch", "case", "default", "return", "goto", "break",
    "continue",
];

/// Other keywords, and the literals C names (`true`, `NULL`).
const KEYWORDS: &[&str] = &[
    "auto",
    "const",
    "extern",
    "register",
    "restrict",
    "static",
    "struct",
    "union",
    "enum",
    "typedef",
    "volatile",
    "inline",
    "sizeof",
    "alignof",
    "alignas",
    "typeof",
    "_Alignof",
    "_Alignas",
    "_Atomic",
    "_Generic",
    "_Noreturn",
    "_Static_assert",
    "static_assert",
    "_Thread_local",
    "thread_local",
    "__restrict",
    "__inline",
    "__volatile__",
    "asm",
    "__asm__",
    "true",
    "false",
    "NULL",
    "nullptr",
];

/// Types C and its standard headers name, and the words that make them
/// (`unsigned`, `long`).
const BUILTIN_TYPES: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "unsigned",
    "bool",
    "_Bool",
    "_Complex",
    "__int128",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "intptr_t",
    "uintptr_t",
    "intmax_t",
    "uintmax_t",
    "size_t",
    "ssize_t",
    "ptrdiff_t",
    "wchar_t",
    "char8_t",
    "char16_t",
    "char32_t",
];

/// Operators of more than one character, the longest first.
const OPERATORS: &[&str] = &[
    "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=",
    "*=", "/=", "%=", "&=", "|=", "^=", "::",
];

/// The tokens of `code` that have a colour of their own, in order and
/// apart: each with its bytes and its kind.
pub fn tokens(code: &str) -> Vec<(Range<usize>, CTokenKind)> {
    let mut lexer = Lexer {
        code,
        at: 0,
        tokens: Vec::new(),
        include: false,
    };
    lexer.run();
    lexer.tokens
}

struct Lexer<'a> {
    code: &'a str,
    at: usize,
    tokens: Vec<(Range<usize>, CTokenKind)>,
    /// After `#include`: a `<header>` is its string.
    include: bool,
}

/// Whether `c` may go on a name.
fn name_char(c: char) -> bool {
    c == '_' || c == '$' || c.is_ascii_alphanumeric()
}

impl Lexer<'_> {
    fn rest(&self) -> &str {
        self.code.get(self.at..).unwrap_or_default()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn push(&mut self, start: usize, kind: CTokenKind) {
        self.tokens.push((start..self.at, kind));
    }

    /// The text of the token before, if any.
    fn before(&self) -> Option<&str> {
        let (range, _) = self.tokens.last()?;
        self.code.get(range.clone())
    }

    fn run(&mut self) {
        while let Some(c) = self.peek() {
            let start = self.at;
            let rest = self.rest();
            if c == '\n' {
                self.include = false;
                self.at += 1;
            } else if c.is_whitespace() {
                self.at += c.len_utf8();
            } else if rest.starts_with("//") {
                self.at += rest.find('\n').unwrap_or(rest.len());
                self.push(start, CTokenKind::Comment);
            } else if let Some(body) = rest.strip_prefix("/*") {
                self.at += body.find("*/").map_or(rest.len(), |end| end + 4);
                self.push(start, CTokenKind::Comment);
            } else if c == '#' && self.at_line_start(start) {
                self.directive(start);
            } else if c == '<' && self.include {
                let end = rest.find(['>', '\n']).unwrap_or(rest.len());
                self.at += end + usize::from(rest.get(end..).is_some_and(|r| r.starts_with('>')));
                self.push(start, CTokenKind::String);
            } else if c == '"' || c == '\'' {
                self.at += 1;
                self.literal(start, c);
            } else if c.is_ascii_digit()
                || (c == '.' && rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
            {
                self.number(start);
            } else if c == '_' || c == '$' || c.is_ascii_alphabetic() {
                self.name(start);
            } else if rest.starts_with("...") {
                self.at += 3;
                self.push(start, CTokenKind::Punctuation);
            } else if "(){}[];,".contains(c) {
                self.at += 1;
                self.push(start, CTokenKind::Punctuation);
            } else if let Some(op) = OPERATORS.iter().find(|op| rest.starts_with(**op)) {
                self.at += op.len();
                self.push(start, CTokenKind::Operator);
            } else if "+-*/%=<>!&|^~?:.".contains(c) {
                self.at += 1;
                self.push(start, CTokenKind::Operator);
            } else {
                self.at += c.len_utf8();
            }
        }
    }

    /// Whether only spaces come before `at` on its line.
    fn at_line_start(&self, at: usize) -> bool {
        let before = self.code.get(..at).unwrap_or_default();
        let line = before.rfind('\n').map_or(0, |n| n + 1);
        before.get(line..).unwrap_or_default().trim().is_empty()
    }

    /// `#`, spaces and the directive's name, a keyword.
    fn directive(&mut self, start: usize) {
        self.at += 1;
        let rest = self.rest();
        let spaces = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        let name = rest
            .get(spaces..)
            .unwrap_or_default()
            .chars()
            .take_while(|&c| name_char(c))
            .map(char::len_utf8)
            .sum::<usize>();
        if name > 0 {
            self.include = rest.get(spaces..spaces + name) == Some("include");
            self.at += spaces + name;
        }
        self.push(start, CTokenKind::Keyword);
    }

    /// A string or character literal from after its opening `quote` (and
    /// any prefix) to its closing one, escapes kept in it; unfinished, to
    /// its line's end.
    fn literal(&mut self, start: usize, quote: char) {
        while let Some(c) = self.peek() {
            match c {
                '\\' => {
                    self.at += 1;
                    if let Some(escaped) = self.peek().filter(|&e| e != '\n') {
                        self.at += escaped.len_utf8();
                    }
                }
                '\n' => break,
                _ => {
                    self.at += c.len_utf8();
                    if c == quote {
                        break;
                    }
                }
            }
        }
        self.push(start, CTokenKind::String);
    }

    /// A preprocessing number: digits, letters (suffixes, hex digits),
    /// `.`, and a sign after an exponent's `e` or `p` (`0x1.8p-3`).
    fn number(&mut self, start: usize) {
        let hex = self.rest().starts_with("0x") || self.rest().starts_with("0X");
        while let Some(c) = self.peek() {
            let before = self.code.get(..self.at).unwrap_or_default();
            let exponent = if hex {
                before.ends_with(['p', 'P'])
            } else {
                before.ends_with(['e', 'E'])
            };
            let separator = c == '\''
                && self
                    .rest()
                    .as_bytes()
                    .get(1)
                    .is_some_and(u8::is_ascii_alphanumeric);
            let sign = (c == '+' || c == '-') && exponent;
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || separator || sign {
                self.at += 1;
            } else {
                break;
            }
        }
        self.push(start, CTokenKind::Number);
    }

    fn name(&mut self, start: usize) {
        self.at += self
            .rest()
            .chars()
            .take_while(|&c| name_char(c))
            .map(char::len_utf8)
            .sum::<usize>();
        let word = self.code.get(start..self.at).unwrap_or_default();
        // A string's or character's prefix: `L"`, `u8'`.
        if matches!(word, "L" | "u" | "U" | "u8")
            && let Some(quote) = self.peek().filter(|&q| q == '"' || q == '\'')
        {
            self.at += 1;
            self.literal(start, quote);
            return;
        }
        let kind = self.kind_of(start, word);
        self.push(start, kind);
    }

    /// What the name `word` at `start` is, by what is around it.
    fn kind_of(&self, start: usize, word: &str) -> CTokenKind {
        if CONTROL.contains(&word) {
            return CTokenKind::ControlKeyword;
        }
        if KEYWORDS.contains(&word) {
            return CTokenKind::Keyword;
        }
        if BUILTIN_TYPES.contains(&word) {
            return CTokenKind::BuiltinType;
        }
        let after = self.rest().trim_start_matches([' ', '\t']);
        match self.before() {
            Some("." | "->") => {
                return if after.starts_with('(') {
                    CTokenKind::Function
                } else {
                    CTokenKind::Field
                };
            }
            Some("struct" | "union" | "enum") => return CTokenKind::Type,
            Some("goto") => return CTokenKind::Label,
            _ => {}
        }
        let caps = word.len() > 1
            && word.bytes().any(|b| b.is_ascii_uppercase())
            && !word.bytes().any(|b| b.is_ascii_lowercase());
        if after.starts_with('(') {
            return if caps {
                CTokenKind::Macro
            } else {
                CTokenKind::Function
            };
        }
        if caps {
            return CTokenKind::Macro;
        }
        if self.at_line_start(start)
            && after.starts_with(':')
            && !after.starts_with("::")
            && matches!(self.before(), None | Some(";" | "{" | "}" | ":"))
        {
            return CTokenKind::Label;
        }
        if word.ends_with("_t") || self.declares(after) || self.cast_to(after) {
            return CTokenKind::Type;
        }
        CTokenKind::Local
    }

    /// Whether what follows a name (`after`, spaces skipped) makes it a
    /// type declaring a name: another name (not a keyword), or pointers
    /// to one at a statement's start (`pair *p`, `node **next;`).
    fn declares(&self, after: &str) -> bool {
        let stars = after.trim_start_matches(['*', ' ', '\t']);
        let starred = stars.len() < after.len();
        let next: String = stars.chars().take_while(|&c| name_char(c)).collect();
        if next.is_empty()
            || next.starts_with(|c: char| c.is_ascii_digit())
            || CONTROL.contains(&next.as_str())
            || (KEYWORDS.contains(&next.as_str()) && next != "const")
        {
            return false;
        }
        // `a * b` is a product unless the statement starts with `a`.
        !starred || matches!(self.before(), None | Some(";" | "{" | "}" | "(" | ","))
    }

    /// Whether the name is a cast's type: after `(`, pointers and `)`
    /// after it (`(pair *)`).
    fn cast_to(&self, after: &str) -> bool {
        let stars = after.trim_start_matches(['*', ' ', '\t']);
        self.before() == Some("(") && stars.len() < after.len() && stars.starts_with(')')
    }
}

#[cfg(test)]
mod tests {
    use super::tokens;
    use crate::CTokenKind;

    /// `code`'s tokens as their text and kind.
    fn kinds(code: &str) -> Vec<(&str, CTokenKind)> {
        tokens(code)
            .into_iter()
            .map(|(range, kind)| (code.get(range).unwrap_or("?"), kind))
            .collect()
    }

    #[test]
    fn a_quoted_line_reads_as_the_c_pane_colours_it() {
        use CTokenKind::{
            BuiltinType, ControlKeyword, Function, Keyword, Local, Number, Operator, Punctuation,
        };
        assert_eq!(
            kinds("if (8388608.0f > abs_size_over_16) {"),
            [
                ("if", ControlKeyword),
                ("(", Punctuation),
                ("8388608.0f", Number),
                (">", Operator),
                ("abs_size_over_16", Local),
                (")", Punctuation),
                ("{", Punctuation),
            ]
        );
        assert_eq!(
            kinds("uint64_t n = sizeof(x) + glblasMalloc(16) - true;"),
            [
                ("uint64_t", BuiltinType),
                ("n", Local),
                ("=", Operator),
                ("sizeof", Keyword),
                ("(", Punctuation),
                ("x", Local),
                (")", Punctuation),
                ("+", Operator),
                ("glblasMalloc", Function),
                ("(", Punctuation),
                ("16", Number),
                (")", Punctuation),
                ("-", Operator),
                ("true", Keyword),
                (";", Punctuation),
            ]
        );
    }

    #[test]
    fn numbers_keep_their_suffixes_and_exponents() {
        for number in [
            "8388608.0f",
            "0x1Fu",
            "10UL",
            "0xFFull",
            "1e-5",
            "1.5E+10L",
            "0x1.8p-3",
            ".5f",
            "0b1010",
            "1'000'000",
        ] {
            let code = format!("x = {number};");
            assert!(
                kinds(&code).contains(&(number, CTokenKind::Number)),
                "{number}: {:?}",
                kinds(&code)
            );
        }
        // A hex `e` is a digit, not an exponent: `0xe-1` is a subtraction.
        assert_eq!(
            kinds("0xe-1"),
            [
                ("0xe", CTokenKind::Number),
                ("-", CTokenKind::Operator),
                ("1", CTokenKind::Number),
            ]
        );
    }

    #[test]
    fn members_arrows_and_strings_with_escapes_lex_whole() {
        use CTokenKind::{Field, Function, Local, Operator, Punctuation, String};
        assert_eq!(
            kinds(r#"s->next = p.f("a \"q\" \\", '\'');"#),
            [
                ("s", Local),
                ("->", Operator),
                ("next", Field),
                ("=", Operator),
                ("p", Local),
                (".", Operator),
                ("f", Function),
                ("(", Punctuation),
                (r#""a \"q\" \\""#, String),
                (",", Punctuation),
                (r"'\''", String),
                (")", Punctuation),
                (";", Punctuation),
            ]
        );
        // Prefixes are the literal's; an unfinished one ends with its line.
        assert!(kinds(r#"w = L"wide";"#).contains(&(r#"L"wide""#, String)));
        assert_eq!(kinds("\"open\nx"), [("\"open", String), ("x", Local)]);
    }

    #[test]
    fn comments_and_directives_cover_their_text() {
        use CTokenKind::{Comment, Keyword, Local, Operator, Punctuation, String};
        assert_eq!(
            kinds("a /* x * y\n */ / b // c / d\n#include <stdio.h>\n# define N_MAX"),
            [
                ("a", Local),
                ("/* x * y\n */", Comment),
                ("/", Operator),
                ("b", Local),
                ("// c / d", Comment),
                ("#include", Keyword),
                ("<stdio.h>", String),
                ("# define", Keyword),
                ("N_MAX", CTokenKind::Macro),
            ]
        );
        // An unclosed comment runs to the end.
        assert_eq!(
            kinds("x; /* open"),
            [("x", Local), (";", Punctuation), ("/* open", Comment)]
        );
    }

    #[test]
    fn names_take_their_kinds_from_around_them() {
        use CTokenKind::{Label, Local, Macro, Type};
        let found = kinds(
            "struct pair *p = (pair_t *)q;\nnode **n;\nfail:\n  goto fail;\nx = BINBUN_TRAP(INT64_MIN) ? a : b * c;",
        );
        for expected in [
            ("pair", Type),
            ("pair_t", Type),
            ("node", Type),
            ("fail", Label),
            ("BINBUN_TRAP", Macro),
            ("INT64_MIN", Macro),
            ("a", Local),
            ("b", Local),
            ("c", Local),
        ] {
            assert!(found.contains(&expected), "{expected:?}: {found:?}");
        }
        assert_eq!(found.iter().filter(|t| t.1 == Label).count(), 2);
    }

    #[test]
    fn odd_text_never_panics() {
        for code in [
            "'",
            "\"\\",
            "/*",
            "#",
            "é = 'ü';",
            "0x",
            "1.",
            "u8",
            "a->",
            "<",
        ] {
            for (range, _) in tokens(code) {
                assert!(code.get(range).is_some());
            }
        }
    }
}

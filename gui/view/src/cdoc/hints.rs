//! Inlay hints: the name of the parameter each argument of a call is
//! passed as, drawn before the argument (`memcpy(dest: p, src: q, 16)`)
//! and no part of the C's text: never selected, copied, found or edited.
//!
//! - **Found** once, when the document comes ([`CDocument::hint`]), on its
//!   tokens ([`calls`]): a function's name followed by `(` is a call, its
//!   arguments parted by the `,`s outside any bracket (a string is one
//!   token, a cast's parentheses are balanced). The callee is the L2
//!   call the name was printed from; its parameters are named as the
//!   prototypes binbun knows declare them, each callee asked once: the
//!   user's prototype, debug information, an import's or an export's
//!   library declaration, leading underscores dropped as the decompiler
//!   drops them (glibc's `__fd` is `fd`).
//! - **Left out**: a callee not known (a call through a pointer, a
//!   prototype naming nothing), a parameter unnamed, named in one letter
//!   (libc's `puts(s)`, `strlen(s)`: it says nothing) or named as binbun
//!   names one (`a1`, `arg1`), the variadic arguments past the
//!   parameters, an argument already saying the name (`size`, `&size`,
//!   `p->size`, `s.size`, `(T)size`; a name made unique, `size_2`, and
//!   case aside), and the one argument of a call whose function's name
//!   ends in the parameter's as a word (`set_size(n)`, `setSize(n)`).
//! - **Drawn** ([`Inlay`]): `name: ` before the argument's first
//!   character, its name and [`GAP`] columns wide; [`drawn`],
//!   [`drawn_end`], [`drawn_ranges`] and [`text_column`] map a line's
//!   character columns to the columns drawn and back, so clicks, the
//!   cursor and washes land on the text (a selection's wash leaves the
//!   hints out).

use std::collections::HashMap;
use std::ops::Range;

use binbun_ast::ir::{Callee, Expr, Function as Ast, Node, Stmt};
use binbun_ast::types::Type;
use binbun_decompile::prototype::Prototypes;
use binbun_print::document::TokenKind;

use super::{CDocument, ShownLine};

/// The columns a hint takes besides its name: its `:` and the space after.
pub const GAP: usize = 2;

/// The name of the parameter an argument is passed as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    /// Where the argument starts: its first token's first byte in
    /// [`CDocument::text`].
    pub at: usize,
    /// The argument's first token, as an index of [`CDocument::spans`].
    pub span: usize,
    /// The parameter's name.
    pub label: String,
}

/// A hint as its line draws it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inlay<'a> {
    /// The byte of the line's text (as shown) it is drawn before.
    pub byte: usize,
    /// The character column of that byte.
    pub column: usize,
    /// The parameter's name.
    pub label: &'a str,
}

impl Inlay<'_> {
    /// The columns it takes: `name: `.
    pub fn width(&self) -> usize {
        self.label.chars().count() + GAP
    }
}

/// The column the character at column `column` of a line is drawn at,
/// `inlays` (the line's, in order) drawn before it: those at it too (a
/// hint labels what follows it).
pub fn drawn(inlays: &[Inlay<'_>], column: usize) -> usize {
    column
        + inlays
            .iter()
            .filter(|i| i.column <= column)
            .map(Inlay::width)
            .sum::<usize>()
}

/// The column, as drawn, where characters of a line ending at column
/// `column` (excluded) end: the hints at `column` are past them.
pub fn drawn_end(inlays: &[Inlay<'_>], column: usize) -> usize {
    column
        + inlays
            .iter()
            .filter(|i| i.column < column)
            .map(Inlay::width)
            .sum::<usize>()
}

/// The character column drawn at column `drawn` of a line showing
/// `inlays` (in order), and whether a hint is drawn there: the column of
/// the argument it names, then.
pub fn text_column(inlays: &[Inlay<'_>], drawn: usize) -> (usize, bool) {
    let mut shift = 0;
    for inlay in inlays {
        let start = inlay.column + shift;
        if drawn < start {
            break;
        }
        if drawn < start + inlay.width() {
            return (inlay.column, true);
        }
        shift += inlay.width();
    }
    (drawn.saturating_sub(shift), false)
}

/// The columns drawn for the characters `from..to` (excluded) of a line
/// showing `inlays` (in order): from where the first is drawn to where
/// the last ends, cut around each hint between them. None if `to` is not
/// past `from`.
pub fn drawn_ranges(inlays: &[Inlay<'_>], from: usize, to: usize) -> Vec<Range<usize>> {
    if from >= to {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = from;
    for inlay in inlays.iter().filter(|i| from < i.column && i.column < to) {
        out.push(drawn(inlays, start)..drawn_end(inlays, inlay.column));
        start = inlay.column;
    }
    out.push(drawn(inlays, start)..drawn_end(inlays, to));
    out
}

impl CDocument {
    /// Finds the hints of its calls ([`Self::hints`]), their callees' in
    /// `l2` (the L2 it was printed from) named by `prototypes`.
    pub fn hint(&mut self, l2: &Ast, prototypes: &dyn Prototypes) {
        let mut parameters = Parameters::new(l2, prototypes);
        self.hints = calls(self, &mut |node| parameters.of(node));
    }

    /// The hints line `n` shows, in order: in `shown` (the line as shown
    /// while a field is edited), else in its text.
    pub fn inlays(&self, n: usize, shown: Option<&ShownLine>) -> Vec<Inlay<'_>> {
        let Some(line) = self.lines.get(n) else {
            return Vec::new();
        };
        let from = self.hints.partition_point(|h| h.at < line.range.start);
        let to = self.hints.partition_point(|h| h.at < line.range.end);
        let text = self.text.get(line.range.clone()).unwrap_or("");
        self.hints
            .get(from..to)
            .into_iter()
            .flatten()
            .filter_map(|hint| {
                let (text, byte) = match shown {
                    Some(shown) => {
                        let piece = shown.pieces.iter().find(|p| p.span == Some(hint.span))?;
                        (shown.text.as_str(), piece.range.start)
                    }
                    None => (text, hint.at - line.range.start),
                };
                Some(Inlay {
                    byte,
                    column: text.get(..byte)?.chars().count(),
                    label: &hint.label,
                })
            })
            .collect()
    }
}

/// The names callees give their parameters, by the L2 call printed: each
/// callee asked of the prototypes once.
struct Parameters<'a> {
    /// The L2 the C was printed from.
    l2: &'a Ast,
    /// What names the callees' parameters.
    prototypes: &'a dyn Prototypes,
    /// The names each callee asked gives (`None`: unnamed).
    asked: HashMap<Callee, Vec<Option<String>>>,
}

impl<'a> Parameters<'a> {
    /// The names `prototypes` gives the callees of `l2`'s calls.
    fn new(l2: &'a Ast, prototypes: &'a dyn Prototypes) -> Self {
        Self {
            l2,
            prototypes,
            asked: HashMap::new(),
        }
    }

    /// The names of the parameters of the callee of the call `node` stands
    /// for (a call statement or a call expression), as many as its
    /// signature has at most: the variadic arguments past them are named
    /// by none. `None` for any other node, a call through a pointer and a
    /// callee whose prototype names nothing.
    fn of(&mut self, node: Node) -> Option<Vec<Option<String>>> {
        let l2 = self.l2;
        let call = match node {
            Node::Stmt(id) => {
                let Stmt::Call { call, .. } = l2.stmt(id)? else {
                    return None;
                };
                call
            }
            Node::Expr(id) => {
                let &Expr::Call(id) = l2.expr(id)? else {
                    return None;
                };
                l2.call(id)?
            }
            Node::Var(_) | Node::Type(_) => return None,
        };
        let Some(Type::Code(signature)) = l2.types.get(call.signature) else {
            return None;
        };
        let prototypes = self.prototypes;
        let names = self
            .asked
            .entry(call.callee)
            .or_insert_with(|| match call.callee {
                Callee::Address(address) => prototypes.parameter_names(address),
                Callee::Import(slot) => prototypes.parameter_names_through(slot),
                Callee::Expr(_) => Vec::new(),
            });
        let names: Vec<Option<String>> = names
            .iter()
            .take(signature.parameters.len())
            .cloned()
            .collect();
        names.iter().any(Option::is_some).then_some(names)
    }
}

/// The hints of `document`'s calls, in order: each argument named as
/// `parameters` names the parameters of the callee of the call (the L2
/// node its function's name was printed from; `None`: not known), but
/// those the module's rules leave out.
pub fn calls(
    document: &CDocument,
    parameters: &mut dyn FnMut(Node) -> Option<Vec<Option<String>>>,
) -> Vec<Hint> {
    let mut out = Vec::new();
    for (f, span) in document.spans.iter().enumerate() {
        if span.kind != TokenKind::Function {
            continue;
        }
        let Some(node) = span.node else {
            continue;
        };
        let open = f + 1;
        if !bracket(document, open, "(") {
            continue;
        }
        let arguments = arguments(document, open);
        if arguments.is_empty() {
            continue;
        }
        let Some(names) = parameters(node) else {
            continue;
        };
        let single = arguments.len() == 1;
        let function = document.span_text(f);
        for (argument, name) in arguments.into_iter().zip(names) {
            let Some(label) = name
                .as_deref()
                .map(|name| name.trim_start_matches('_'))
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            if label.chars().nth(1).is_none()
                || automatic(label)
                || says(document, argument.clone(), label)
                || (single && ends_in_word(function, label))
            {
                continue;
            }
            let Some(first) = document.spans.get(argument.start) else {
                continue;
            };
            out.push(Hint {
                at: first.range.start,
                span: argument.start,
                label: label.to_owned(),
            });
        }
    }
    out.sort_by_key(|hint| hint.at);
    out
}

/// Whether span `s` of `document` is the bracket `text` (punctuation, or
/// a cast's parenthesis).
fn bracket(document: &CDocument, s: usize, text: &str) -> bool {
    document
        .spans
        .get(s)
        .is_some_and(|span| matches!(span.kind, TokenKind::Punctuation | TokenKind::Operator))
        && document.span_text(s) == text
}

/// The arguments of the call whose `(` is span `open` of `document`, as
/// ranges of spans, each from its first token that is no comment; none if
/// the call is not closed.
fn arguments(document: &CDocument, open: usize) -> Vec<Range<usize>> {
    let comment = |s: usize| {
        document
            .spans
            .get(s)
            .is_some_and(|span| span.kind == TokenKind::Comment)
    };
    let argument = |from: usize, to: usize| {
        let from = (from..to).find(|&s| !comment(s)).unwrap_or(to);
        from..to
    };
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;
    for (s, span) in document.spans.iter().enumerate().skip(start) {
        if !matches!(span.kind, TokenKind::Punctuation | TokenKind::Operator) {
            continue;
        }
        match document.span_text(s) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" if depth == 0 => {
                let last = argument(start, s);
                if !last.is_empty() {
                    out.push(last);
                }
                return out;
            }
            ")" | "]" | "}" => depth -= 1,
            "," if depth == 0 => {
                out.push(argument(start, s));
                start = s + 1;
            }
            _ => {}
        }
    }
    Vec::new()
}

/// `name` without the suffix that makes a name unique (`size_2`'s `_2`).
fn unsuffixed(name: &str) -> &str {
    match name.rsplit_once('_') {
        Some((base, digits))
            if !base.is_empty()
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => name,
    }
}

/// Whether `name` is one binbun gives a parameter it knows no name of
/// (`a1`, or `arg1` by the registers' naming; made unique, `a1_2`).
fn automatic(name: &str) -> bool {
    let name = unsuffixed(name);
    ["arg", "a"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether names `a` and `b` are the same, leading underscores, a
/// suffix made unique and case aside.
fn same(a: &str, b: &str) -> bool {
    let bare = |name: &'_ str| unsuffixed(name.trim_start_matches('_')).to_owned();
    bare(a).eq_ignore_ascii_case(&bare(b))
}

/// Whether the argument whose tokens are the spans `argument` of
/// `document` says `label` already: a name, or a member reached through
/// names (`p->size`, `s.size`), its address taken, dereferenced or cast
/// (`&size`, `*size`, `(T)size`), that is the label.
fn says(document: &CDocument, argument: Range<usize>, label: &str) -> bool {
    let mut tokens = argument
        .filter_map(|s| Some((s, document.spans.get(s)?)))
        .filter(|(_, span)| span.kind != TokenKind::Comment)
        .skip_while(|&(s, span)| {
            span.cast
                || (span.kind == TokenKind::Operator && matches!(document.span_text(s), "&" | "*"))
        });
    loop {
        let Some((s, span)) = tokens.next() else {
            return false;
        };
        if !matches!(
            span.kind,
            TokenKind::Local
                | TokenKind::Parameter
                | TokenKind::Global
                | TokenKind::Field
                | TokenKind::Function
        ) {
            return false;
        }
        match tokens.next() {
            None => return same(document.span_text(s), label),
            Some((dot, _)) if matches!(document.span_text(dot), "." | "->") => {}
            Some(_) => return false,
        }
    }
}

/// Whether the name `function` ends in `label` as a word, longer than it
/// (`set_size` and `setSize` in `size`; `puts` not in `s`), case aside.
fn ends_in_word(function: &str, label: &str) -> bool {
    let Some(at) = function.len().checked_sub(label.len()).filter(|&at| at > 0) else {
        return false;
    };
    let (Some(head), Some(tail)) = (function.get(..at), function.get(at..)) else {
        return false;
    };
    if !tail.eq_ignore_ascii_case(label) {
        return false;
    }
    match head.chars().next_back() {
        Some('_') => true,
        Some(c) => {
            (c.is_ascii_lowercase() || c.is_ascii_digit())
                && tail.starts_with(|t: char| t.is_ascii_uppercase())
        }
        None => false,
    }
}

#[cfg(test)]
mod tests;

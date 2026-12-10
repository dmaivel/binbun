//! Markdown as posts, findings and chat messages show it: a text parsed
//! (by `markdown-rs`: the standard's, with GitHub's strikethrough,
//! tables, task lists and bare links) into blocks ([`Block`]) of text
//! with its styles ([`Inline`]), and the ranges a caller marks in the
//! source (a mention, a chat's link: [`Mark`]) carried into the text
//! shown.
//!
//! - **Blocks**: paragraphs, headings (as paragraphs, strong), lists
//!   bulleted and numbered (nested, their task boxes), quotes, code (its
//!   language's name; C, a C header or C++, or none, coloured as C:
//!   [`c_like`]), rules.
//! - **Inlines**: strong, emphasis, code, strikethrough (`~~` only: a
//!   lone `~` is approximate), links (their URLs: the web's and mail's
//!   alone, others their text). A line break as written stays one, as a
//!   chat's and a comment's do.
//! - What is not drawn as Markdown (a table, HTML, an image, a footnote,
//!   a link's definition) shows as written, never dropped.
//! - **Marks** ([`parse`]): each kept where it stands whole in the source
//!   and apart from those before it; carried to the bytes its text shows
//!   as (escapes and entities resolved, markers dropped), in whichever
//!   block holds it, written as the caller asks (`@You`); left out of
//!   code unless it asks to be kept there.

use std::collections::HashMap;
use std::ops::Range;

use markdown::mdast::Node;
use markdown::{Constructs, ParseOptions};

use crate::{CTokenKind, c_lexer};

/// How far a character of a node's value is looked for in its source
/// (past an escape's backslash, an entity, a line's indentation).
const ALIGN: usize = 64;

/// A text as blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Doc {
    /// Its blocks, in order.
    pub blocks: Vec<Block>,
}

/// A block of a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    /// A paragraph (a heading's strong throughout), or what shows as
    /// written.
    Text(Inline),
    /// A list.
    List(List),
    /// A quote's blocks.
    Quote(Vec<Block>),
    /// Code.
    Code(Code),
    /// A rule across.
    Rule,
}

/// A list: bulleted, or numbered from its first number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The first item's number; none: bulleted.
    pub start: Option<u32>,
    /// Its items.
    pub items: Vec<Item>,
}

/// An item of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// A task's box: ticked or not; none: not a task.
    pub checked: Option<bool>,
    /// Its blocks (a nested list among them).
    pub blocks: Vec<Block>,
}

/// A code block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    /// The language its fence names.
    pub lang: Option<String>,
    /// Its text: its marks kept in code, and its C's tokens
    /// ([`Style::C`]) where its language is C-like.
    pub body: Inline,
}

/// Text with its styles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inline {
    /// The text shown.
    pub text: String,
    /// Its styles' bytes in [`Self::text`] (one may hold another).
    pub spans: Vec<Span>,
}

/// A style over bytes of an [`Inline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// Its bytes.
    pub range: Range<usize>,
    /// What it is.
    pub style: Style,
}

/// What a span of text is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Style {
    /// Strong (a heading's text too).
    Strong,
    /// Emphasis.
    Emphasis,
    /// Code.
    Code,
    /// Struck through.
    Strike,
    /// A link to this URL.
    Link(String),
    /// The caller's mark of this number among those [`parse`] was given.
    Mark(usize),
    /// A C token of a code block.
    C(CTokenKind),
}

/// A range of the source the caller draws apart (a mention, a chat's
/// link to a place).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark {
    /// Its bytes in the source.
    pub range: Range<usize>,
    /// What it shows as, if not as written (`@You`).
    pub shown: Option<String>,
    /// Kept in code (inline or a block); else left out there.
    pub in_code: bool,
}

/// A piece of an [`Inline`] drawn apart: its bytes, and every style over
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each style is over the piece or not, apart from the others"
)]
pub struct Piece<'a> {
    /// Its bytes.
    pub range: Range<usize>,
    /// Strong.
    pub strong: bool,
    /// Emphasis.
    pub emphasis: bool,
    /// Code.
    pub code: bool,
    /// Struck through.
    pub strike: bool,
    /// The URL it links to.
    pub link: Option<&'a str>,
    /// The caller's mark it is part of.
    pub mark: Option<usize>,
    /// Its C token's kind.
    pub c: Option<CTokenKind>,
}

impl Inline {
    /// The pieces of the text that have a style, in order and apart, cut
    /// where any span starts or ends.
    pub fn pieces(&self) -> Vec<Piece<'_>> {
        let mut cuts: Vec<usize> = self
            .spans
            .iter()
            .flat_map(|span| [span.range.start, span.range.end])
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        let mut out = Vec::new();
        for pair in cuts.windows(2) {
            let &[a, b] = pair else {
                continue;
            };
            let mut piece = Piece {
                range: a..b,
                ..Piece::default()
            };
            let mut styled = false;
            for span in &self.spans {
                if span.range.start > a || span.range.end < b {
                    continue;
                }
                styled = true;
                match &span.style {
                    Style::Strong => piece.strong = true,
                    Style::Emphasis => piece.emphasis = true,
                    Style::Code => piece.code = true,
                    Style::Strike => piece.strike = true,
                    Style::Link(url) => piece.link = Some(url),
                    Style::Mark(n) => piece.mark = Some(*n),
                    Style::C(kind) => piece.c = Some(*kind),
                }
            }
            if styled {
                out.push(piece);
            }
        }
        out
    }

    /// Bytes `range` of the text with the spans over them, counted from
    /// its start; none if `range` is not of the text.
    pub fn slice(&self, range: Range<usize>) -> Option<Inline> {
        let text = self.text.get(range.clone())?.to_owned();
        let spans = self
            .spans
            .iter()
            .filter_map(|span| {
                let start = span.range.start.max(range.start);
                let end = span.range.end.min(range.end);
                (start < end).then(|| Span {
                    range: start - range.start..end - range.start,
                    style: span.style.clone(),
                })
            })
            .collect();
        Some(Inline { text, spans })
    }
}

/// Whether code in language `lang` (a fence's info) is coloured as C: C,
/// a C header, C++, or no language named.
pub fn c_like(lang: Option<&str>) -> bool {
    lang.is_none_or(|lang| {
        ["c", "h", "cpp", "c++", "cc", "cxx", "hpp"]
            .iter()
            .any(|c| lang.eq_ignore_ascii_case(c))
    })
}

/// `source` as blocks, with `marks` carried into them by the module's
/// rules: a span [`Style::Mark`]`(i)` is mark `i` of `marks`.
pub fn parse(source: &str, marks: &[Mark]) -> Doc {
    let fits =
        |range: &Range<usize>| range.start < range.end && source.get(range.clone()).is_some();
    let mut kept: Vec<(usize, &Mark)> = Vec::new();
    for (i, mark) in marks.iter().enumerate() {
        let apart = kept
            .iter()
            .all(|(_, k)| k.range.end <= mark.range.start || mark.range.end <= k.range.start);
        if fits(&mark.range) && apart {
            kept.push((i, mark));
        }
    }
    let options = ParseOptions {
        constructs: Constructs {
            gfm_footnote_definition: false,
            gfm_label_start_footnote: false,
            ..Constructs::gfm()
        },
        gfm_strikethrough_single_tilde: false,
        ..ParseOptions::default()
    };
    let parser = Parser {
        source,
        marks: kept,
        links: HashMap::new(),
    };
    let Ok(root) = markdown::to_mdast(source, &options) else {
        // Only MDX fails to parse; the text as written all the same.
        let mut inline = Builder::default();
        inline.copy(source, 0..source.len());
        return Doc {
            blocks: vec![Block::Text(parser.finish(inline, false))],
        };
    };
    let mut parser = parser;
    parser.definitions(&root);
    Doc {
        blocks: parser.blocks(root.children().map_or(&[], Vec::as_slice)),
    }
}

/// The source's bytes `node` was parsed from.
fn range_of(node: &Node) -> Range<usize> {
    node.position()
        .map_or(0..0, |p| p.start.offset..p.end.offset)
}

/// Whether `url` may be opened: the web's or mail's.
fn openable(url: &str) -> bool {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    ["http://", "https://", "mailto:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
}

/// What turns a parsed text into blocks.
struct Parser<'a> {
    source: &'a str,
    /// The marks kept, by their number among the caller's.
    marks: Vec<(usize, &'a Mark)>,
    /// Links' definitions: their URLs by identifier.
    links: HashMap<String, String>,
}

/// An [`Inline`] being written, and where its text came from.
#[derive(Default)]
struct Builder {
    text: String,
    spans: Vec<Span>,
    /// Runs of the text written as bytes of the source: (in the text, in
    /// the source, length).
    from: Vec<(usize, usize, usize)>,
    /// The text's code (inline).
    code: Vec<Range<usize>>,
}

impl Builder {
    /// Records that the text's byte `at` and `len` after it are the
    /// source's from `source`.
    fn came(&mut self, at: usize, source: usize, len: usize) {
        match self.from.last_mut() {
            Some((t, s, n)) if *t + *n == at && *s + *n == source => *n += len,
            _ => self.from.push((at, source, len)),
        }
    }

    /// Bytes `range` of `source`, as written.
    fn copy(&mut self, source: &str, range: Range<usize>) {
        let Some(written) = source.get(range.clone()) else {
            return;
        };
        let at = self.text.len();
        self.text.push_str(written);
        self.came(at, range.start, written.len());
    }

    /// `value`, parsed from bytes `range` of `source`: each character
    /// found as it is written there (in order, at most [`ALIGN`] bytes
    /// on), else written from nowhere.
    fn aligned(&mut self, source: &str, value: &str, range: Range<usize>) {
        let written = source.get(range.clone()).unwrap_or_default();
        let mut at = 0;
        for c in value.chars() {
            let to = self.text.len();
            self.text.push(c);
            let window = written
                .get(at..)
                .map(|rest| {
                    let mut end = ALIGN.min(rest.len());
                    while !rest.is_char_boundary(end) {
                        end -= 1;
                    }
                    rest.get(..end).unwrap_or_default()
                })
                .unwrap_or_default();
            if let Some(found) = window.find(c) {
                self.came(to, range.start + at + found, c.len_utf8());
                at += found + c.len_utf8();
            }
        }
    }

    /// The text written since `start` as `style`, if any was.
    fn span(&mut self, start: usize, style: Style) {
        if start < self.text.len() {
            self.spans.push(Span {
                range: start..self.text.len(),
                style,
            });
        }
    }
}

impl Parser<'_> {
    /// The definitions of links under `node`.
    fn definitions(&mut self, node: &Node) {
        if let Node::Definition(definition) = node {
            self.links
                .entry(definition.identifier.clone())
                .or_insert_with(|| definition.url.clone());
        }
        for child in node.children().map_or(&[][..], Vec::as_slice) {
            self.definitions(child);
        }
    }

    fn blocks(&self, nodes: &[Node]) -> Vec<Block> {
        let mut out = Vec::new();
        for node in nodes {
            self.block(node, &mut out);
        }
        out
    }

    /// `node`'s blocks onto `out`.
    fn block(&self, node: &Node, out: &mut Vec<Block>) {
        let children = node.children().map_or(&[][..], Vec::as_slice);
        match node {
            Node::Paragraph(_) => out.push(Block::Text(self.inline(children, None))),
            Node::Heading(_) => out.push(Block::Text(self.inline(children, Some(Style::Strong)))),
            Node::Blockquote(_) => out.push(Block::Quote(self.blocks(children))),
            Node::List(list) => out.push(Block::List(List {
                start: list.ordered.then(|| list.start.unwrap_or(1)),
                items: children
                    .iter()
                    .map(|item| Item {
                        checked: if let Node::ListItem(item) = item {
                            item.checked
                        } else {
                            None
                        },
                        blocks: self.blocks(item.children().map_or(&[][..], Vec::as_slice)),
                    })
                    .collect(),
            })),
            Node::Code(code) => {
                let mut body = Builder::default();
                body.aligned(self.source, &code.value, self.code_range(range_of(node)));
                if c_like(code.lang.as_deref()) {
                    body.spans
                        .extend(
                            c_lexer::tokens(&body.text)
                                .into_iter()
                                .map(|(range, kind)| Span {
                                    range,
                                    style: Style::C(kind),
                                }),
                        );
                }
                out.push(Block::Code(Code {
                    lang: code.lang.clone(),
                    body: self.finish(body, true),
                }));
            }
            Node::ThematicBreak(_) => out.push(Block::Rule),
            Node::Root(_) | Node::ListItem(_) => out.extend(self.blocks(children)),
            // Shown as written.
            Node::Html(_)
            | Node::Definition(_)
            | Node::FootnoteDefinition(_)
            | Node::Table(_)
            | Node::TableRow(_)
            | Node::TableCell(_)
            | Node::Math(_)
            | Node::Toml(_)
            | Node::Yaml(_)
            | Node::MdxjsEsm(_)
            | Node::MdxFlowExpression(_)
            | Node::MdxJsxFlowElement(_) => {
                let range = range_of(node);
                let written = self.source.get(range.clone()).unwrap_or_default();
                let mut inline = Builder::default();
                inline.copy(
                    self.source,
                    range.start..range.start + written.trim_end().len(),
                );
                out.push(Block::Text(self.finish(inline, false)));
            }
            // Text out of a paragraph (none parses so): a paragraph.
            Node::Break(_)
            | Node::InlineCode(_)
            | Node::InlineMath(_)
            | Node::Delete(_)
            | Node::Emphasis(_)
            | Node::MdxTextExpression(_)
            | Node::FootnoteReference(_)
            | Node::Image(_)
            | Node::ImageReference(_)
            | Node::MdxJsxTextElement(_)
            | Node::Link(_)
            | Node::LinkReference(_)
            | Node::Strong(_)
            | Node::Text(_) => {
                out.push(Block::Text(self.inline(std::slice::from_ref(node), None)));
            }
        }
    }

    /// A fenced code block's `range` without its opening fence's line
    /// (whose language's name its first characters might be found in).
    fn code_range(&self, range: Range<usize>) -> Range<usize> {
        let written = self.source.get(range.clone()).unwrap_or_default();
        let fenced =
            written.trim_start().starts_with("```") || written.trim_start().starts_with("~~~");
        match written.find('\n') {
            Some(line) if fenced => range.start + line + 1..range.end,
            _ => range,
        }
    }

    /// Phrasing `nodes` as text, all of it `style` if any.
    fn inline(&self, nodes: &[Node], style: Option<Style>) -> Inline {
        let mut inline = Builder::default();
        for node in nodes {
            self.phrase(node, &mut inline);
        }
        if let Some(style) = style {
            inline.span(0, style);
        }
        self.finish(inline, false)
    }

    /// `node` written onto `inline`.
    fn phrase(&self, node: &Node, inline: &mut Builder) {
        let start = inline.text.len();
        let children = node.children().map_or(&[][..], Vec::as_slice);
        let within = |inline: &mut Builder| {
            for child in children {
                self.phrase(child, inline);
            }
        };
        match node {
            Node::Text(text) => inline.aligned(self.source, &text.value, range_of(node)),
            Node::InlineCode(code) => {
                inline.aligned(self.source, &code.value, range_of(node));
                inline.code.push(start..inline.text.len());
                inline.span(start, Style::Code);
            }
            Node::Break(_) => inline.text.push('\n'),
            Node::Strong(_) => {
                within(inline);
                inline.span(start, Style::Strong);
            }
            Node::Emphasis(_) => {
                within(inline);
                inline.span(start, Style::Emphasis);
            }
            Node::Delete(_) => {
                within(inline);
                inline.span(start, Style::Strike);
            }
            Node::Link(link) => self.link(&link.url, node, inline),
            Node::LinkReference(reference) => match self.links.get(&reference.identifier) {
                Some(url) => self.link(url, node, inline),
                None => inline.copy(self.source, range_of(node)),
            },
            // Shown as written.
            Node::Image(_)
            | Node::ImageReference(_)
            | Node::Html(_)
            | Node::InlineMath(_)
            | Node::FootnoteReference(_)
            | Node::MdxTextExpression(_)
            | Node::MdxJsxTextElement(_)
            | Node::Root(_)
            | Node::Blockquote(_)
            | Node::FootnoteDefinition(_)
            | Node::MdxJsxFlowElement(_)
            | Node::List(_)
            | Node::MdxjsEsm(_)
            | Node::Toml(_)
            | Node::Yaml(_)
            | Node::Code(_)
            | Node::Math(_)
            | Node::MdxFlowExpression(_)
            | Node::Heading(_)
            | Node::Table(_)
            | Node::ThematicBreak(_)
            | Node::TableRow(_)
            | Node::TableCell(_)
            | Node::ListItem(_)
            | Node::Definition(_)
            | Node::Paragraph(_) => inline.copy(self.source, range_of(node)),
        }
    }

    /// Link `node` to `url` written onto `inline`: its text, a link if
    /// `url` may be opened; its URL if it has no text.
    fn link(&self, url: &str, node: &Node, inline: &mut Builder) {
        let start = inline.text.len();
        for child in node.children().map_or(&[][..], Vec::as_slice) {
            self.phrase(child, inline);
        }
        if start == inline.text.len() {
            inline.text.push_str(url);
        }
        if openable(url) {
            inline.span(start, Style::Link(url.to_owned()));
        }
    }

    /// `inline` done: the marks carried into it (left out of its code
    /// unless kept there; all of it is code if `code`), each written as
    /// it asks, the spans in order.
    fn finish(&self, inline: Builder, code: bool) -> Inline {
        let Builder {
            mut text,
            mut spans,
            from,
            code: codes,
        } = inline;
        let mut marked: Vec<(Range<usize>, usize, &Mark)> = Vec::new();
        for &(n, mark) in &self.marks {
            let mut found: Option<Range<usize>> = None;
            for &(t, s, len) in &from {
                let start = mark.range.start.max(s);
                let end = mark.range.end.min(s + len);
                if start < end {
                    let here = t + start - s..t + end - s;
                    found = Some(match found {
                        Some(r) => r.start.min(here.start)..r.end.max(here.end),
                        None => here,
                    });
                }
            }
            let Some(range) = found else {
                continue;
            };
            let in_code = code
                || codes
                    .iter()
                    .any(|c| c.start < range.end && range.start < c.end);
            if !in_code || mark.in_code {
                marked.push((range, n, mark));
            }
        }
        // Written as asked, the last first so the ranges before hold.
        marked.sort_by_key(|(range, _, _)| std::cmp::Reverse(range.start));
        for (range, n, mark) in marked {
            let end = match &mark.shown {
                Some(shown) => {
                    replace(&mut text, &mut spans, &range, shown);
                    range.start + shown.len()
                }
                None => range.end,
            };
            spans.push(Span {
                range: range.start..end,
                style: Style::Mark(n),
            });
        }
        spans.sort_by_key(|span| (span.range.start, std::cmp::Reverse(span.range.end)));
        Inline { text, spans }
    }
}

/// Bytes `range` of `text` replaced by `with`, `spans` moved with them (a
/// span holding `range` holding `with`).
fn replace(text: &mut String, spans: &mut [Span], range: &Range<usize>, with: &str) {
    if text.get(range.clone()).is_none() {
        return;
    }
    text.replace_range(range.clone(), with);
    let moved = |at: usize, end: bool| {
        if at <= range.start {
            at
        } else if at >= range.end {
            at - range.len() + with.len()
        } else if end {
            range.start + with.len()
        } else {
            range.start
        }
    };
    for span in spans {
        span.range = moved(span.range.start, false)..moved(span.range.end, true);
    }
}

#[cfg(test)]
mod tests {
    use super::{Block, Code, Doc, Inline, Item, List, Mark, Style, c_like, parse};
    use crate::CTokenKind;

    /// `inline`'s spans as the text they hold and their style.
    fn spans(inline: &Inline) -> Vec<(&str, Style)> {
        inline
            .spans
            .iter()
            .map(|s| {
                (
                    inline.text.get(s.range.clone()).unwrap_or("?"),
                    s.style.clone(),
                )
            })
            .collect()
    }

    /// The one block of `doc`'s that is text.
    fn text(doc: &Doc) -> &Inline {
        match doc.blocks.as_slice() {
            [Block::Text(inline)] => inline,
            other => panic!("not one paragraph: {other:?}"),
        }
    }

    /// `blocks`, every one text.
    fn texts(blocks: &[Block]) -> Vec<&Inline> {
        blocks
            .iter()
            .map(|block| {
                let Block::Text(inline) = block else {
                    panic!("not text: {block:?}");
                };
                inline
            })
            .collect()
    }

    fn mention(range: std::ops::Range<usize>, me: bool) -> Mark {
        Mark {
            range,
            shown: me.then(|| "@You".to_owned()),
            in_code: false,
        }
    }

    #[test]
    fn a_findings_body_reads_without_its_markers() {
        let source = "glblasMalloc sets `is_padded = (size/16 is not an integer)`; see:\n\n- one\n- **two**\n\n```c\nif (x > 1.0f) { return; }\n```\n";
        let doc = parse(source, &[]);
        let [Block::Text(first), Block::List(list), Block::Code(code)] = doc.blocks.as_slice()
        else {
            panic!("not a paragraph, a list and code: {doc:?}");
        };
        assert_eq!(
            first.text,
            "glblasMalloc sets is_padded = (size/16 is not an integer); see:"
        );
        assert_eq!(
            spans(first),
            [("is_padded = (size/16 is not an integer)", Style::Code)]
        );
        assert_eq!(list.start, None);
        let items: Vec<&Inline> = list.items.iter().flat_map(|i| texts(&i.blocks)).collect();
        let [one, two] = items.as_slice() else {
            panic!("not two items: {items:?}");
        };
        assert_eq!((one.text.as_str(), spans(one)), ("one", vec![]));
        assert_eq!(
            (two.text.as_str(), spans(two)),
            ("two", vec![("two", Style::Strong)])
        );
        assert_eq!(code.lang.as_deref(), Some("c"));
        assert_eq!(code.body.text, "if (x > 1.0f) { return; }");
        let coloured = spans(&code.body);
        assert!(coloured.contains(&("if", Style::C(CTokenKind::ControlKeyword))));
        assert!(coloured.contains(&("1.0f", Style::C(CTokenKind::Number))));
    }

    #[test]
    fn inlines_nest_and_lines_stay_broken() {
        let doc = parse(
            "a *b **c** d* ~~e~~ ~f~ [site](https://x.org) [run](file:///bin/sh)\n  next \\*line\\*",
            &[],
        );
        let inline = text(&doc);
        assert_eq!(inline.text, "a b c d e ~f~ site run\nnext *line*");
        assert_eq!(
            spans(inline),
            [
                ("b c d", Style::Emphasis),
                ("c", Style::Strong),
                ("e", Style::Strike),
                ("site", Style::Link("https://x.org".to_owned())),
            ]
        );
        // Bare links are links too.
        let bare = parse("see https://example.com/a.", &[]);
        assert_eq!(
            spans(text(&bare)),
            [(
                "https://example.com/a",
                Style::Link("https://example.com/a".to_owned())
            )]
        );
        // The pieces combine what is over them.
        let pieces = inline.pieces();
        let c = pieces
            .iter()
            .find(|p| inline.text.get(p.range.clone()) == Some("c"));
        assert!(c.is_some_and(|c| c.strong && c.emphasis && !c.code));
    }

    #[test]
    fn lists_nest_quote_and_number_from_their_start() {
        let doc = parse(
            "3. three\n4. four\n   - inner\n     - deeper\n- [x] done\n\n> quoted\n> on\n\n---\n\n# Title",
            &[],
        );
        let [
            Block::List(numbered),
            Block::List(tasks),
            Block::Quote(quote),
            Block::Rule,
            Block::Text(title),
        ] = doc.blocks.as_slice()
        else {
            panic!("blocks: {doc:?}");
        };
        assert_eq!(numbered.start, Some(3));
        assert_eq!(numbered.items.len(), 2);
        let Some(Item { blocks, .. }) = numbered.items.get(1) else {
            panic!("no second item");
        };
        let [Block::Text(four), Block::List(inner)] = blocks.as_slice() else {
            panic!("item: {blocks:?}");
        };
        assert_eq!(four.text, "four");
        assert_eq!(inner.start, None);
        assert!(matches!(
            inner.items.first().map(|i| i.blocks.as_slice()),
            Some([Block::Text(_), Block::List(List { .. })])
        ));
        assert_eq!(tasks.items.first().and_then(|i| i.checked), Some(true));
        assert!(matches!(quote.as_slice(), [Block::Text(t)] if t.text == "quoted\non"));
        assert_eq!(spans(title), [("Title", Style::Strong)]);
    }

    #[test]
    fn what_is_not_drawn_shows_as_written() {
        let source = "| a | b |\n|---|---|\n| 1 | 2 |\n\n<b>x</b> ![img](p.png)";
        let doc = parse(source, &[]);
        let shown: Vec<&str> = texts(&doc.blocks)
            .into_iter()
            .map(|i| i.text.as_str())
            .collect();
        assert_eq!(
            shown,
            ["| a | b |\n|---|---|\n| 1 | 2 |", "<b>x</b> ![img](p.png)"]
        );
    }

    #[test]
    fn mentions_follow_their_text_but_not_into_code() {
        let source = "**@ketchup** see `@Bob` and\n- @Bob \u{e9}t\u{e9} @ketchup";
        let marks = [
            mention(2..10, true),
            mention(18..22, false),
            mention(30..34, false),
            mention(41..49, true),
            // Over one before it: left out.
            mention(3..6, false),
            // Not of the text.
            mention(40..90, false),
        ];
        let doc = parse(source, &marks);
        let [Block::Text(first), Block::List(list)] = doc.blocks.as_slice() else {
            panic!("blocks: {doc:?}");
        };
        assert_eq!(first.text, "@You see @Bob and");
        assert_eq!(
            spans(first),
            [
                ("@You", Style::Strong),
                ("@You", Style::Mark(0)),
                ("@Bob", Style::Code),
            ]
        );
        let Some(Block::Text(item)) = list.items.first().and_then(|i| i.blocks.first()) else {
            panic!("list: {list:?}");
        };
        assert_eq!(item.text, "@Bob \u{e9}t\u{e9} @You");
        assert_eq!(
            spans(item),
            [("@Bob", Style::Mark(2)), ("@You", Style::Mark(3))]
        );
    }

    #[test]
    fn marks_kept_in_code_carry_into_code_blocks() {
        let source = "x `main+3A`\n\n```\nmain();\n```";
        let link = |range| Mark {
            range,
            shown: None,
            in_code: true,
        };
        let doc = parse(source, &[link(3..10), link(17..21)]);
        let [Block::Text(first), Block::Code(Code { lang: None, body })] = doc.blocks.as_slice()
        else {
            panic!("blocks: {doc:?}");
        };
        assert!(spans(first).contains(&("main+3A", Style::Mark(0))));
        // No language: coloured as C.
        assert!(spans(body).contains(&("main", Style::Mark(1))));
        assert!(spans(body).contains(&("main", Style::C(CTokenKind::Function))));
        assert!(c_like(Some("C++")) && !c_like(Some("python")));
    }

    #[test]
    fn a_slice_keeps_the_spans_over_it() {
        let doc = parse("a **bc** d", &[]);
        let sliced = text(&doc).slice(3..6);
        assert_eq!(
            sliced.as_ref().map(|s| (s.text.as_str(), spans(s))),
            Some(("c d", vec![("c", Style::Strong)]))
        );
        assert_eq!(text(&doc).slice(3..60), None);
    }
}

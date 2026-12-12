//! Rendering a [`Document`] under a [`Style`]: to text ([`render`]), or
//! to text and the span of every token with its kind and node
//! ([`render_spans`]), for a UI, and where each top-level item starts
//! ([`render_items`]).
//!
//! The engine is Wadler's: a stack of pieces still to lay out, each with
//! its indentation and mode (flat or broken); a [`Doc::Group`] is flat if
//! it and what follows it up to the next possible break fit before the
//! column limit; a broken [`Doc::Fill`] breaks each of its lines only
//! where what follows it, up to the next, does not fit. [`Doc::Block`]s
//! are always broken, their braces placed as the [`BraceStyle`] says (a
//! body without braces on its header's line where it fits, under
//! [`ShortBodies::SameLine`]). Lines never end in whitespace.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use binbun_ast::ir::Node;

use crate::document::{BlockKind, Braces, Doc, Document, Token, TokenKind};
use crate::style::{BraceStyle, Indent, ShortBodies, SingleStatementBraces, Spacing, Style};

/// Where a token was rendered.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    /// Its bytes in the text.
    pub range: Range<usize>,
    /// What it is.
    pub kind: TokenKind,
    /// The L2 node it stands for, if any.
    pub node: Option<Node>,
    /// Whether it is a name binbun made up ([`Token::automatic`]).
    pub automatic: bool,
    /// Whether it is part of a cast ([`Token::cast`]).
    pub cast: bool,
}

/// The text of `document` under `style`.
pub fn render(document: &Document, style: &Style) -> String {
    render_spans(document, style).0
}

/// The text of `document` under `style`, and every token's span in it
/// (braces included), in order.
pub fn render_spans(document: &Document, style: &Style) -> (String, Vec<Span>) {
    let (text, spans, _) = render_items(document, style);
    (text, spans)
}

/// The text of `document` under `style`, every token's span in it
/// ([`render_spans`]), and where each of its top-level items starts in it
/// (a byte offset, the start of its first line, one per item).
pub fn render_items(document: &Document, style: &Style) -> (String, Vec<Span>, Vec<usize>) {
    let mut engine = Engine {
        style,
        text: String::new(),
        spans: Vec::new(),
        column: 0,
        pending: Some(0),
        omitted: false,
    };
    let mut stack = Vec::new();
    let mut starts = Vec::with_capacity(document.items.len());
    // Item by item: a group's fit looks no further than the next line
    // break, so laying each out alone is laying out the whole.
    for (index, item) in document.items.iter().enumerate() {
        if index > 0 {
            engine.step(Cmd::Newline { indent: 0 }, &mut stack);
        }
        starts.push(engine.text.len());
        stack.push(Cmd::Doc {
            indent: 0,
            mode: Mode::Break,
            doc: item,
        });
        while let Some(cmd) = stack.pop() {
            engine.step(cmd, &mut stack);
        }
    }
    if !engine.text.is_empty() {
        engine.text.push('\n');
    }
    (engine.text, engine.spans, starts)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Flat,
    Break,
}

#[derive(Clone, Copy, Debug)]
enum Cmd<'a> {
    Doc {
        indent: usize,
        mode: Mode,
        doc: &'a Doc,
    },
    Newline {
        indent: usize,
    },
    /// What is left of a broken [`Doc::Fill`]'s items.
    Fill {
        indent: usize,
        items: &'a [Doc],
    },
    /// The end of a block: its closing brace at `column`, or nothing if
    /// its braces were left out.
    Close {
        column: usize,
        omitted: bool,
        node: Option<Node>,
    },
}

struct Engine<'a> {
    style: &'a Style,
    text: String,
    spans: Vec<Span>,
    column: usize,
    /// The indentation of the line just started, not yet written (lines
    /// that stay empty get none).
    pending: Option<usize>,
    /// Whether the last block closed had its braces left out.
    omitted: bool,
}

impl<'a> Engine<'a> {
    fn width(&self) -> usize {
        usize::from(self.style.indent_width)
    }

    fn step(&mut self, cmd: Cmd<'a>, stack: &mut Vec<Cmd<'a>>) {
        match cmd {
            Cmd::Doc { indent, mode, doc } => self.doc(indent, mode, doc, stack),
            Cmd::Newline { indent } => self.newline(indent),
            Cmd::Fill { indent, items } => self.fill(indent, items, stack),
            Cmd::Close {
                column,
                omitted,
                node,
            } => {
                if !omitted {
                    self.newline(column);
                    self.brace("}", node);
                }
                self.omitted = omitted;
            }
        }
    }

    fn doc(&mut self, indent: usize, mode: Mode, doc: &'a Doc, stack: &mut Vec<Cmd<'a>>) {
        let children = |stack: &mut Vec<Cmd<'a>>, items: &'a [Doc], indent, mode| {
            stack.extend(items.iter().rev().map(|doc| Cmd::Doc { indent, mode, doc }));
        };
        match doc {
            Doc::Token(token) => self.token(token),
            Doc::Space => self.space(),
            Doc::Line => match mode {
                Mode::Flat => self.space(),
                Mode::Break => self.newline(indent),
            },
            Doc::SoftLine => {
                if mode == Mode::Break {
                    self.newline(indent);
                }
            }
            Doc::HardLine => self.newline(indent),
            Doc::BlankLine => {
                self.newline(indent);
                self.newline(indent);
            }
            // A block's gaps are its body's lines ([`Self::block`]).
            Doc::Gap => {}
            Doc::Group(items) => {
                let flat = mode == Mode::Flat || self.fits(doc, stack);
                let mode = if flat { Mode::Flat } else { Mode::Break };
                children(stack, items, indent, mode);
            }
            Doc::Fill(items) => {
                if mode == Mode::Flat || self.fits(doc, stack) {
                    children(stack, items, indent, Mode::Flat);
                } else {
                    stack.push(Cmd::Fill { indent, items });
                }
            }
            Doc::Nest(items) => children(stack, items, indent + self.width(), mode),
            Doc::Outdent(items) => {
                let indent = indent.saturating_sub(self.width());
                if self.pending.is_some() {
                    self.pending = Some(indent);
                }
                children(stack, items, indent, mode);
            }
            Doc::Block {
                kind,
                braces,
                body,
                node,
            } => self.block(indent, *kind, *braces, body, *node, stack),
            Doc::AfterBlock => {
                let own_line = self.omitted
                    || matches!(self.style.braces, BraceStyle::Allman | BraceStyle::Gnu);
                if own_line {
                    self.newline(indent);
                } else {
                    self.space();
                }
            }
        }
    }

    fn block(
        &mut self,
        indent: usize,
        kind: BlockKind,
        braces: Braces,
        body: &'a [Doc],
        node: Option<Node>,
        stack: &mut Vec<Cmd<'a>>,
    ) {
        let width = self.width();
        if braces == Braces::Optional
            && self.style.single_statement_braces == SingleStatementBraces::WhenNeeded
            && let [only] = body
        {
            stack.push(Cmd::Close {
                column: indent,
                omitted: true,
                node,
            });
            stack.push(Cmd::Doc {
                indent: indent + width,
                mode: Mode::Break,
                doc: only,
            });
            let same_line = self.style.short_bodies == ShortBodies::SameLine
                && kind == BlockKind::Statement
                && self.pending.is_none()
                && self.fits_from(1, alloc::vec![(true, Mode::Flat, only)], &[]);
            if same_line {
                self.space();
            } else {
                stack.push(Cmd::Newline {
                    indent: indent + width,
                });
            }
            return;
        }
        let (column, own_line) = match (self.style.braces, kind) {
            (BraceStyle::Attach, _)
            | (
                BraceStyle::KernighanRitchie | BraceStyle::Linux,
                BlockKind::Statement | BlockKind::Aggregate,
            ) => (indent, false),
            (BraceStyle::KernighanRitchie | BraceStyle::Linux, BlockKind::Function)
            | (BraceStyle::Allman, _)
            | (BraceStyle::Gnu, BlockKind::Function | BlockKind::Aggregate) => (indent, true),
            (BraceStyle::Gnu, BlockKind::Statement) => (indent + width, true),
        };
        if own_line {
            self.newline(column);
        } else {
            self.space();
        }
        // A function's node is the `return;` its closing brace stands for.
        let opening = if kind == BlockKind::Function {
            None
        } else {
            node
        };
        self.brace("{", opening);
        stack.push(Cmd::Close {
            column,
            omitted: false,
            node,
        });
        for item in body.iter().rev() {
            // A gap is an empty line under paragraph spacing, else nothing.
            if matches!(item, Doc::Gap) {
                if self.style.spacing == Spacing::Paragraphs {
                    stack.push(Cmd::Newline {
                        indent: column + width,
                    });
                }
                continue;
            }
            stack.push(Cmd::Doc {
                indent: column + width,
                mode: Mode::Break,
                doc: item,
            });
            stack.push(Cmd::Newline {
                indent: column + width,
            });
        }
    }

    /// The rest of a broken [`Doc::Fill`]: a line among its items broken
    /// only if what follows it up to the next line (and what follows the
    /// fill, after its last) does not fit.
    fn fill(&mut self, indent: usize, items: &'a [Doc], stack: &mut Vec<Cmd<'a>>) {
        let Some((first, rest)) = items.split_first() else {
            return;
        };
        stack.push(Cmd::Fill {
            indent,
            items: rest,
        });
        let space = match first {
            Doc::Line => 1,
            Doc::SoftLine => 0,
            Doc::Token(_)
            | Doc::Space
            | Doc::HardLine
            | Doc::BlankLine
            | Doc::Gap
            | Doc::Group(_)
            | Doc::Fill(_)
            | Doc::Nest(_)
            | Doc::Block { .. }
            | Doc::AfterBlock
            | Doc::Outdent(_) => {
                stack.push(Cmd::Doc {
                    indent,
                    mode: Mode::Break,
                    doc: first,
                });
                return;
            }
        };
        let end = rest
            .iter()
            .position(|doc| matches!(doc, Doc::Line | Doc::SoftLine))
            .unwrap_or(rest.len());
        let run = rest.get(..end).unwrap_or_default();
        let pieces = run
            .iter()
            .rev()
            .map(|doc| (true, Mode::Flat, doc))
            .collect();
        // After the last run, what follows the fill.
        let after: &[Cmd<'a>] = if end == rest.len() {
            stack.get(..stack.len() - 1).unwrap_or_default()
        } else {
            &[]
        };
        if self.fits_from(space, pieces, after) {
            if space == 1 {
                self.space();
            }
        } else {
            self.newline(indent);
        }
    }

    /// Whether `group`, flat, and what follows it up to the next break fit
    /// before the column limit.
    fn fits<'d>(&self, group: &'d Doc, rest: &[Cmd<'d>]) -> bool {
        self.fits_from(0, alloc::vec![(true, Mode::Flat, group)], rest)
    }

    /// Whether `used` columns, then `local` (pieces taken from its end:
    /// whether each is inside what is measured, its mode, the piece), then
    /// `rest` up to its next break, fit before the column limit.
    fn fits_from<'d>(
        &self,
        used: usize,
        mut local: Vec<(bool, Mode, &'d Doc)>,
        rest: &[Cmd<'d>],
    ) -> bool {
        let limit = usize::from(self.style.column_limit);
        let start = self.pending.unwrap_or(self.column) + used;
        let Some(mut room) = limit.checked_sub(start) else {
            return false;
        };
        let mut rest = rest.iter().rev();
        loop {
            let (inside, mode, doc) = match local.pop() {
                Some(piece) => piece,
                None => match rest.next() {
                    Some(&Cmd::Doc { mode, doc, .. }) => (false, mode, doc),
                    // A fill's next line may break.
                    Some(&Cmd::Fill { items, .. }) => {
                        local.extend(items.iter().rev().map(|doc| (false, Mode::Break, doc)));
                        continue;
                    }
                    Some(Cmd::Newline { .. } | Cmd::Close { .. }) | None => return true,
                },
            };
            let used = match doc {
                Doc::Token(token) => token.text.chars().count(),
                Doc::Space => 1,
                Doc::Line => match mode {
                    Mode::Flat => 1,
                    Mode::Break => return true,
                },
                Doc::SoftLine => match mode {
                    Mode::Flat => 0,
                    Mode::Break => return true,
                },
                Doc::HardLine | Doc::BlankLine | Doc::Gap | Doc::Block { .. } | Doc::AfterBlock => {
                    return !inside;
                }
                Doc::Group(items) | Doc::Fill(items) | Doc::Nest(items) | Doc::Outdent(items) => {
                    let mode = if inside { Mode::Flat } else { mode };
                    local.extend(items.iter().rev().map(|doc| (inside, mode, doc)));
                    0
                }
            };
            match room.checked_sub(used) {
                Some(left) => room = left,
                None => return false,
            }
        }
    }

    fn newline(&mut self, indent: usize) {
        while self.text.ends_with(' ') || self.text.ends_with('\t') {
            self.text.pop();
        }
        self.text.push('\n');
        self.column = 0;
        self.pending = Some(indent);
    }

    fn space(&mut self) {
        if self.pending.is_none() {
            self.text.push(' ');
            self.column += 1;
        }
    }

    fn token(&mut self, token: &Token) {
        self.span(
            &token.text,
            token.kind,
            token.node,
            (token.automatic, token.cast),
        );
    }

    fn brace(&mut self, text: &str, node: Option<Node>) {
        self.span(text, TokenKind::Punctuation, node, (false, false));
    }

    /// A token of `text`, `kind` and `node`, `(automatic, cast)` as `flags`.
    fn span(&mut self, text: &str, kind: TokenKind, node: Option<Node>, flags: (bool, bool)) {
        if let Some(indent) = self.pending.take() {
            match self.style.indent {
                Indent::Spaces => {
                    self.text.extend(core::iter::repeat_n(' ', indent));
                }
                Indent::Tabs => {
                    let tab = usize::from(self.style.tab_width.max(1));
                    self.text.extend(core::iter::repeat_n('\t', indent / tab));
                    self.text.extend(core::iter::repeat_n(' ', indent % tab));
                }
            }
            self.column = indent;
        }
        let start = self.text.len();
        self.text.push_str(text);
        self.column += text.chars().count();
        self.spans.push(Span {
            range: start..self.text.len(),
            kind,
            node,
            automatic: flags.0,
            cast: flags.1,
        });
    }
}

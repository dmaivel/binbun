//! Code folding in the C: the regions a document folds, each keyed so a
//! fold survives every reprint, a tab's folds, and the lines shown under
//! them.
//!
//! - **Regions** ([`regions`], found once when the document comes:
//!   [`CDocument::regions`]): the preamble (every line before the
//!   function's definition: the header comment, the includes, the
//!   prototypes, the declarations), each block between braces on lines of
//!   their own (a statement's body, a struct's or an enum's members, the
//!   function's body) and each `case` arm of a `switch`. The braces are
//!   no tokens of the print: they are found in its text, outside strings,
//!   characters and comments. A block's header is the line of the
//!   statement it is the body of: the brace's own line, else (a brace on a
//!   line of its own, as Allman's style puts it) the line before; and a
//!   statement broken over lines starts where its parentheses open.
//! - **Folded**, a region hides the lines after its header up to its
//!   closing line, which stays shown: it often goes on (`} else {`,
//!   `} while (c);`) and carries the next region's chevron, so an
//!   `if`/`else` chain folds arm by arm and reads as one.
//! - **Keys** ([`FoldKey`]): the preamble is one; a struct's or union's
//!   definition is its struct's key (`struct pair`); another block of the
//!   declarations its header's text; a block of the function the first
//!   instruction a line from its header on is made from, with which of the
//!   blocks found by that instruction it is (in their headers' order). A
//!   rename, a retype or another layout (spacing, braces, declarations)
//!   moves the lines, never these: the same blocks stay folded.
//! - **Folds** ([`Folds`]): a tab's folded keys (nothing folded at
//!   first); a target opens only the folds hiding it ([`Folds::open_to`]).
//! - **Shown** ([`Shown`]): the rows are the lines not hidden; a line's
//!   number never changes (the gutter jumps over a fold, as threads and
//!   evidence cite lines), a hidden line's row is its fold's header's, and
//!   its marks go to that header ([`Shown::onto`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use super::CDocument;

/// What finds a region again in another print of its function.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FoldKey {
    /// Every line before the function's definition.
    Preamble,
    /// A struct's or union's definition, by its struct's key
    /// (`struct pair`).
    Definition(String),
    /// Another block of the declarations before the function (an enum's),
    /// by its header's text, trimmed.
    Declaration(String),
    /// A block of the function (a statement's body, a `case` arm, the
    /// body itself): the first instruction a line from its header on is
    /// made from (the function's entry if none is), and which of the
    /// blocks found by that instruction it is, in their headers' order.
    Block(u64, u32),
}

impl FoldKey {
    /// As a layout file writes it: `preamble`, `def:struct pair`,
    /// `decl:enum color {`, `block:0x401020` (the first of its
    /// instruction's blocks), `block:0x401020:1`.
    pub fn text(&self) -> String {
        match self {
            Self::Preamble => "preamble".to_owned(),
            Self::Definition(key) => format!("def:{key}"),
            Self::Declaration(text) => format!("decl:{text}"),
            Self::Block(address, 0) => format!("block:0x{address:X}"),
            Self::Block(address, nth) => format!("block:0x{address:X}:{nth}"),
        }
    }

    /// A key read back from its [`Self::text`]; `None` if it does not
    /// read.
    pub fn read(text: &str) -> Option<Self> {
        if text == "preamble" {
            return Some(Self::Preamble);
        }
        if let Some(key) = text.strip_prefix("def:") {
            return Some(Self::Definition(key.to_owned()));
        }
        if let Some(header) = text.strip_prefix("decl:") {
            return Some(Self::Declaration(header.to_owned()));
        }
        let block = text.strip_prefix("block:0x")?;
        let (address, nth) = match block.split_once(':') {
            Some((address, nth)) => (address, nth.parse().ok()?),
            None => (block, 0),
        };
        Some(Self::Block(u64::from_str_radix(address, 16).ok()?, nth))
    }
}

/// A region of a document that folds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// What finds it again in another print.
    pub key: FoldKey,
    /// Its header: the line shown while it is folded.
    pub header: usize,
    /// The lines it hides folded: after the header up to its closing
    /// line (never empty). The closing line stays shown.
    pub hidden: Range<usize>,
    /// It is the function's own body (Fold All leaves it open).
    pub body: bool,
}

impl Region {
    /// Whether line `n` is in it: its header or a line it hides.
    pub fn holds(&self, n: usize) -> bool {
        self.header <= n && n < self.hidden.end
    }
}

/// The regions of `document` with header `n` (outermost first).
pub fn headed(regions: &[Region], n: usize) -> impl Iterator<Item = &Region> {
    let from = regions.partition_point(|r| r.header < n);
    regions
        .get(from..)
        .unwrap_or(&[])
        .iter()
        .take_while(move |r| r.header == n)
}

/// A line as the scan of the text leaves it.
#[derive(Clone, Copy, Debug, Default)]
struct Scanned {
    /// The braces open at its start.
    depth: usize,
    /// The fewest braces open anywhere on it (a `}` closes one).
    least: usize,
    /// The parentheses open at its start.
    parens: usize,
    /// It starts inside a comment.
    in_comment: bool,
}

/// A pair of braces on two lines.
#[derive(Clone, Copy, Debug)]
struct Pair {
    /// The opening brace's line.
    open: usize,
    /// The opening brace is its line's first character (Allman's style).
    alone: bool,
    /// The parentheses open at the opening brace.
    parens: usize,
    /// The closing brace's line.
    close: usize,
}

/// Where the scan is in the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lexing {
    /// In code.
    Code,
    /// In a `//` comment.
    LineComment,
    /// In a `/* */` comment.
    BlockComment,
    /// In a string.
    String,
    /// In a character.
    Character,
}

/// `text`'s lines, as braces and parentheses outside strings, characters
/// and comments open and close them, and its pairs of braces on two lines.
fn scan(text: &str) -> (Vec<Scanned>, Vec<Pair>) {
    let mut lines = vec![Scanned::default()];
    let mut pairs = Vec::new();
    // The braces open: each one's line, whether first on it, and the
    // parentheses open there.
    let mut open: Vec<(usize, bool, usize)> = Vec::new();
    let mut parens = 0usize;
    let mut lexing = Lexing::Code;
    // Whether the line has shown anything but whitespace yet.
    let mut started = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' {
            if lexing == Lexing::LineComment {
                lexing = Lexing::Code;
            }
            lines.push(Scanned {
                depth: open.len(),
                least: open.len(),
                parens,
                in_comment: lexing == Lexing::BlockComment,
            });
            started = false;
            continue;
        }
        let first = !started && !c.is_whitespace();
        started |= !c.is_whitespace();
        match lexing {
            Lexing::LineComment => {}
            Lexing::BlockComment => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    lexing = Lexing::Code;
                }
            }
            Lexing::String | Lexing::Character => {
                let end = if lexing == Lexing::String { '"' } else { '\'' };
                if c == '\\' {
                    // An escape never ends it (but a line does).
                    if chars.peek().is_some_and(|&next| next != '\n') {
                        chars.next();
                    }
                } else if c == end {
                    lexing = Lexing::Code;
                }
            }
            Lexing::Code => match c {
                '/' if chars.peek() == Some(&'/') => lexing = Lexing::LineComment,
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    lexing = Lexing::BlockComment;
                }
                '"' => lexing = Lexing::String,
                '\'' => lexing = Lexing::Character,
                '(' => parens += 1,
                ')' => parens = parens.saturating_sub(1),
                '{' => open.push((lines.len() - 1, first, parens)),
                '}' => {
                    let line = lines.len() - 1;
                    if let Some((at, alone, parens)) = open.pop()
                        && at < line
                    {
                        pairs.push(Pair {
                            open: at,
                            alone,
                            parens,
                            close: line,
                        });
                    }
                    if let Some(scanned) = lines.last_mut() {
                        scanned.least = scanned.least.min(open.len());
                    }
                }
                _ => {}
            },
        }
    }
    (lines, pairs)
}

/// Whether line `text` heads a `switch`'s arm (`case 1:`, `default:`).
fn is_arm(text: &str) -> bool {
    let text = text.trim_start();
    text.starts_with("case ")
        || text
            .strip_prefix("default")
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
}

/// The header of the block `pair` opens in `document`: the opening
/// brace's line, else (a brace first on its line after a line that does
/// not end a statement) the line before, past the lines of a comment
/// under it; back to where the statement's parentheses open.
fn header_of(document: &CDocument, lines: &[Scanned], pair: Pair) -> usize {
    let mut header = pair.open;
    if pair.alone
        && let Some(before) = pair.open.checked_sub(1)
    {
        let before = document.comment_owner(before);
        let text = document.line_text(before);
        let code = text.get(..document.code_end(before)).unwrap_or(text).trim();
        if !code.is_empty() && !code.ends_with([';', '{', '}']) {
            header = before;
        }
    }
    while header > 0 && lines.get(header).is_some_and(|l| l.parens > pair.parens) {
        header -= 1;
    }
    header
}

/// The regions `document` folds, by header, the outer of two with one
/// header first.
pub fn regions(document: &CDocument) -> Vec<Region> {
    let (lines, pairs) = scan(&document.text);
    let body = document.body_start();
    let definitions: BTreeMap<usize, String> = document
        .definitions()
        .filter_map(|(of, lines)| Some((lines.start, document.struct_key(of)?)))
        .collect();
    // Each region's header, hidden lines and key (a block's found below).
    let mut found: Vec<(usize, Range<usize>, Option<FoldKey>)> = Vec::new();
    if body > 1 {
        found.push((0, 1..body, Some(FoldKey::Preamble)));
    }
    for &pair in &pairs {
        let header = header_of(document, &lines, pair);
        let key = if let Some(key) = definitions.get(&header) {
            Some(FoldKey::Definition(key.clone()))
        } else if header < body {
            Some(FoldKey::Declaration(
                document.line_text(header).trim().to_owned(),
            ))
        } else {
            None
        };
        found.push((header, header + 1..pair.close, key));
    }
    // A `case` arm: to the next arm of its `switch`, or the brace closing
    // it.
    for (n, line) in lines.iter().enumerate() {
        if line.in_comment || !is_arm(document.line_text(n)) {
            continue;
        }
        let end = lines
            .iter()
            .enumerate()
            .skip(n + 1)
            .find(|&(m, l)| {
                l.least < line.depth
                    || (l.depth == line.depth && !l.in_comment && is_arm(document.line_text(m)))
            })
            .map_or(lines.len(), |(m, _)| m);
        found.push((n, n + 1..end, None));
    }
    found.retain(|(_, hidden, _)| !hidden.is_empty());
    found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.end.cmp(&a.1.end)));
    found.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    // The first instruction a line from each line on is made from.
    let mut next = vec![document.entry; document.lines.len() + 1];
    for (n, line) in document.lines.iter().enumerate().rev() {
        let after = next.get(n + 1).copied().unwrap_or(document.entry);
        if let Some(slot) = next.get_mut(n) {
            *slot = line.addresses.first().copied().unwrap_or(after);
        }
    }
    let mut blocks: HashMap<u64, u32> = HashMap::new();
    found
        .into_iter()
        .map(|(header, hidden, key)| {
            let key = key.unwrap_or_else(|| {
                let at = next.get(header).copied().unwrap_or(document.entry);
                let nth = blocks.entry(at).or_insert(0);
                *nth += 1;
                FoldKey::Block(at, *nth - 1)
            });
            Region {
                key,
                body: header == body,
                header,
                hidden,
            }
        })
        .collect()
}

/// A tab's folds: the keys of the regions folded (of any function the
/// tab showed; a key another print does not have folds nothing).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folds {
    /// The keys folded.
    folded: BTreeSet<FoldKey>,
}

impl Folds {
    /// The folds of `keys`.
    pub fn new(keys: impl IntoIterator<Item = FoldKey>) -> Self {
        Self {
            folded: keys.into_iter().collect(),
        }
    }

    /// The keys folded, in order.
    pub fn keys(&self) -> impl Iterator<Item = &FoldKey> {
        self.folded.iter()
    }

    /// Whether nothing is folded.
    pub fn is_empty(&self) -> bool {
        self.folded.is_empty()
    }

    /// Whether `key` is folded.
    pub fn is_folded(&self, key: &FoldKey) -> bool {
        self.folded.contains(key)
    }

    /// Folds the innermost region of `regions` holding line `n` not
    /// folded yet (again, the one around it); its header, if one folded.
    pub fn fold_at(&mut self, regions: &[Region], n: usize) -> Option<usize> {
        let region = regions
            .iter()
            .filter(|r| r.holds(n) && !self.is_folded(&r.key))
            .min_by_key(|r| (r.hidden.len(), std::cmp::Reverse(r.header)))?;
        self.folded.insert(region.key.clone());
        Some(region.header)
    }

    /// Opens the folded regions of `regions` with header `n`; whether any
    /// was.
    pub fn open_at(&mut self, regions: &[Region], n: usize) -> bool {
        let mut opened = false;
        for region in headed(regions, n) {
            opened |= self.folded.remove(&region.key);
        }
        opened
    }

    /// A chevron's click on header `n`: its folds opened, else its
    /// outermost region folded.
    pub fn toggle_at(&mut self, regions: &[Region], n: usize) {
        if !self.open_at(regions, n)
            && let Some(region) = headed(regions, n).next()
        {
            self.folded.insert(region.key.clone());
        }
    }

    /// Folds every region of `regions` but the function's body: its
    /// statements show, each block folded. Whether any was not.
    pub fn fold_all(&mut self, regions: &[Region]) -> bool {
        let mut folded = false;
        for region in regions.iter().filter(|r| !r.body) {
            folded |= self.folded.insert(region.key.clone());
        }
        folded
    }

    /// Opens every region of `regions`; whether any was folded.
    pub fn open_all(&mut self, regions: &[Region]) -> bool {
        let mut opened = false;
        for region in regions {
            opened |= self.folded.remove(&region.key);
        }
        opened
    }

    /// Opens the folds of `regions` hiding line `n` (those it lands
    /// inside, no other); whether any was.
    pub fn open_to(&mut self, regions: &[Region], n: usize) -> bool {
        let mut opened = false;
        for region in regions.iter().filter(|r| r.hidden.contains(&n)) {
            opened |= self.folded.remove(&region.key);
        }
        opened
    }
}

/// The lines a document shows under its folds: the rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// The lines hidden, in order, apart (each the lines its outermost
    /// fold hides: the line before it is the fold's header).
    hidden: Vec<Range<usize>>,
    /// The lines hidden up to each of `hidden`'s, it included.
    through: Vec<usize>,
    /// The document's lines.
    lines: usize,
}

impl Shown {
    /// The rows of a document of `lines` lines, `regions` folded as
    /// `folds` say.
    pub fn new(regions: &[Region], folds: &Folds, lines: usize) -> Self {
        let mut hidden: Vec<Range<usize>> = Vec::new();
        if !folds.is_empty() {
            for region in regions.iter().filter(|r| folds.is_folded(&r.key)) {
                let end = region.hidden.end.min(lines);
                match hidden.last_mut() {
                    // Its header that fold's or hidden by it: in that fold
                    // (an overlap widens it).
                    Some(last) if region.header < last.end => {
                        last.end = last.end.max(end);
                    }
                    _ => hidden.push(region.hidden.start..end),
                }
            }
        }
        hidden.retain(|r| !r.is_empty());
        let mut total = 0;
        let through = hidden
            .iter()
            .map(|r| {
                total += r.len();
                total
            })
            .collect();
        Self {
            hidden,
            through,
            lines,
        }
    }

    /// The rows of a document of `lines` lines, nothing folded.
    pub fn all(lines: usize) -> Self {
        Self {
            lines,
            ..Self::default()
        }
    }

    /// How many rows there are.
    pub fn rows(&self) -> usize {
        self.lines - self.through.last().copied().unwrap_or(0)
    }

    /// The fold hiding line `n` (its index), if one does.
    fn hiding(&self, n: usize) -> Option<usize> {
        let i = self
            .hidden
            .partition_point(|r| r.start <= n)
            .checked_sub(1)?;
        self.hidden.get(i).filter(|r| r.contains(&n)).map(|_| i)
    }

    /// Whether any line is hidden.
    pub fn hides_any(&self) -> bool {
        !self.hidden.is_empty()
    }

    /// Whether line `n` is hidden.
    pub fn hides(&self, n: usize) -> bool {
        self.hiding(n).is_some()
    }

    /// The line showing line `n`: itself, or the header of the fold hiding
    /// it.
    pub fn shown(&self, n: usize) -> usize {
        self.hiding(n)
            .and_then(|i| self.hidden.get(i))
            .map_or(n, |r| r.start - 1)
    }

    /// Line `n`'s row (a hidden line's is its fold's header's).
    pub fn row(&self, n: usize) -> usize {
        let n = self.shown(n);
        let before = self.hidden.partition_point(|r| r.end <= n);
        let hidden = before
            .checked_sub(1)
            .and_then(|i| self.through.get(i))
            .copied()
            .unwrap_or(0);
        n - hidden
    }

    /// The line row `row` shows, if there is one.
    pub fn line(&self, row: usize) -> Option<usize> {
        // The folds before it: each one's first line would be at its
        // start's row were it shown.
        let before = self
            .hidden
            .iter()
            .zip(&self.through)
            .take_while(|(r, through)| r.start + r.len() <= row + *through)
            .count();
        let hidden = before
            .checked_sub(1)
            .and_then(|i| self.through.get(i))
            .copied()
            .unwrap_or(0);
        Some(row + hidden).filter(|&n| n < self.lines)
    }

    /// The lines folded under header `n`, if it heads a fold.
    pub fn folded(&self, n: usize) -> Option<Range<usize>> {
        let i = self.hidden.partition_point(|r| r.start <= n);
        self.hidden.get(i).filter(|r| r.start == n + 1).cloned()
    }

    /// The lines from `from` on, the first of each row (`from`'s row's
    /// first).
    pub fn from(&self, from: usize) -> impl Iterator<Item = usize> + '_ {
        let mut row = self.row(from);
        std::iter::from_fn(move || {
            let n = self.line(row)?;
            row += 1;
            Some(n)
        })
    }

    /// `by_line` with each hidden line's value moved onto the header
    /// showing it, merged there by `merge` (into the header's own, or the
    /// first moved there).
    pub fn onto<T>(
        &self,
        by_line: BTreeMap<usize, T>,
        mut merge: impl FnMut(&mut T, T),
    ) -> BTreeMap<usize, T> {
        if self.hidden.is_empty() {
            return by_line;
        }
        let mut out: BTreeMap<usize, T> = BTreeMap::new();
        for (n, value) in by_line {
            match out.entry(self.shown(n)) {
                std::collections::btree_map::Entry::Occupied(mut at) => merge(at.get_mut(), value),
                std::collections::btree_map::Entry::Vacant(at) => {
                    at.insert(value);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;

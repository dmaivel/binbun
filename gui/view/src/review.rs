//! The Review panel's Changes without the framework: the history's steps
//! that change the program as rows (an undo or a redo folded under the
//! step it undid or made again, one author's steps in a row under one
//! heading), the filters, a change's edits by kind, and the line diff of
//! a function's C before a change against now.

use std::collections::{BTreeMap, BTreeSet};

use binbun_session::journal::{ChangeId, Key, Origin, PublicKey, Value};
use binbun_session::{HistoryEntry, Typed};

use crate::talk::{EditRow, edit_row};

/// The most steps listed (newest first).
pub const ROWS: usize = 400;

/// The renames of a change shown before "and N more".
pub const RENAMES_SHOWN: usize = 5;

/// Unchanged lines shown around a change in the C's diff.
const CONTEXT: usize = 1;

/// The most cells of a diff's table (lines by lines, words by words):
/// past it what differs is all removed then all added.
const MAX_CELLS: usize = 4_000_000;

/// What an edit changes, as the expanded row groups them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EditKind {
    /// A function's, global's, variable's or frame slot's name.
    Names,
    /// A comment.
    Comments,
    /// A number's form.
    NumberForms,
    /// A type or a definition.
    Types,
    /// A function's prototype, or a library signature's match.
    Prototypes,
    /// What bytes are, a function's bounds, the debug information.
    Corrections,
    /// Anything else (a bookmark).
    Other,
}

impl EditKind {
    /// The kind of an edit of `key`.
    pub fn of(key: &Key) -> Self {
        match key {
            Key::FunctionName(_) | Key::GlobalName(_) | Key::VariableName(_) | Key::Slot(..) => {
                Self::Names
            }
            Key::Comment(_) => Self::Comments,
            Key::Number(..) => Self::NumberForms,
            Key::Type(Typed::Prototype(_)) | Key::Signature(_) => Self::Prototypes,
            Key::Type(Typed::Global(_) | Typed::Variable(_) | Typed::Struct { .. })
            | Key::Definition(_) => Self::Types,
            Key::Item(_) | Key::Bounds(_) | Key::DebugFile => Self::Corrections,
            Key::Bookmark(..)
            | Key::Thread(_)
            | Key::Post(_)
            | Key::Suggestion(_)
            | Key::Finding(_)
            | Key::Reviewed(..) => Self::Other,
        }
    }

    /// Its group's title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Names => "Names",
            Self::Comments => "Comments",
            Self::NumberForms => "Number forms",
            Self::Types => "Types",
            Self::Prototypes => "Prototypes and signatures",
            Self::Corrections => "Corrections",
            Self::Other => "Other",
        }
    }
}

/// The kind of edit a change must hold to be listed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KindFilter {
    /// Any change.
    #[default]
    Any,
    /// Changes naming something.
    Names,
    /// Changes commenting.
    Comments,
    /// Changes of types, definitions or prototypes.
    Types,
    /// Changes correcting the analysis.
    Corrections,
}

impl KindFilter {
    /// Every filter, in the menu's order.
    pub const ALL: [Self; 5] = [
        Self::Any,
        Self::Names,
        Self::Comments,
        Self::Types,
        Self::Corrections,
    ];

    /// Its title in the menu and on its button.
    pub fn title(self) -> &'static str {
        match self {
            Self::Any => "Any edit",
            Self::Names => "Names",
            Self::Comments => "Comments",
            Self::Types => "Types",
            Self::Corrections => "Corrections",
        }
    }

    /// Whether a change of edits of `kinds` is listed.
    fn takes(self, kinds: &BTreeSet<EditKind>) -> bool {
        let wanted: &[EditKind] = match self {
            Self::Any => return true,
            Self::Names => &[EditKind::Names],
            Self::Comments => &[EditKind::Comments],
            Self::Types => &[EditKind::Types, EditKind::Prototypes],
            Self::Corrections => &[EditKind::Corrections],
        };
        wanted.iter().any(|kind| kinds.contains(kind))
    }
}

/// The filters over the rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    /// Only this author's steps (none: everyone's).
    pub author: Option<PublicKey>,
    /// Only the steps this person has not marked reviewed.
    pub unreviewed: bool,
    /// Only steps with an edit of this kind.
    pub kind: KindFilter,
    /// Only steps with an edit in the function at this entry.
    pub function: Option<u64>,
}

/// What the filters ask of a change beyond its entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The kinds of its edits.
    pub kinds: BTreeSet<EditKind>,
    /// The functions its edits are in, by entry.
    pub functions: Vec<u64>,
}

impl Facts {
    /// Of a change of `edits` (key, value, before) in `functions`.
    pub fn of(edits: &[(Key, Value, Value)], functions: Vec<u64>) -> Self {
        Self {
            kinds: edits.iter().map(|(key, _, _)| EditKind::of(key)).collect(),
            functions,
        }
    }
}

/// An undo or a redo of a step, under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fold {
    /// The undo or redo.
    pub entry: HistoryEntry,
    /// Whether it made the step again ("Redone by"), else undid it
    /// ("Reverted by").
    pub redo: bool,
}

/// A listed change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The change.
    pub entry: HistoryEntry,
    /// Whether it can be reverted (not an undo or a redo).
    pub revertible: bool,
    /// Its undos and redos, oldest first.
    pub folds: Vec<Fold>,
    /// Whether this person marked it reviewed.
    pub reviewed: bool,
    /// Who else did.
    pub others: Vec<PublicKey>,
}

/// One author's steps one after another, under one heading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// Their author.
    pub author: PublicKey,
    /// The steps, newest first.
    pub rows: Vec<Row>,
}

/// The steps listed of `history` (newest first): those that change the
/// program, at most [`ROWS`].
pub fn listed(history: &[HistoryEntry]) -> impl Iterator<Item = &HistoryEntry> {
    history.iter().filter(|entry| entry.program > 0).take(ROWS)
}

/// The authors of the steps listed, the newest's first: the author
/// filter's choices.
pub fn authors(history: &[HistoryEntry]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = Vec::new();
    for entry in listed(history) {
        if !out.contains(&entry.author) {
            out.push(entry.author);
        }
    }
    out
}

/// The step an undo or a redo `id` is of, through undos and redos of
/// undos and redos; `id` itself if it is none.
fn root(id: ChangeId, targets: &BTreeMap<ChangeId, ChangeId>) -> ChangeId {
    let mut at = id;
    // A target is older than its undo: no cycle, but bound it anyway.
    for _ in 0..=targets.len() {
        match targets.get(&at) {
            Some(&target) => at = target,
            None => break,
        }
    }
    at
}

/// The listed steps of `history` (newest first) as rows under their
/// authors' headings, as `filters` keep them: `reviews` saying who marked
/// each reviewed, `facts` each change's kinds and functions, `me` this
/// person. An undo or a redo of a step listed folds under it; one of a
/// step not listed is a row of its own, which cannot be reverted.
pub fn rows(
    history: &[HistoryEntry],
    reviews: &BTreeMap<ChangeId, Vec<PublicKey>>,
    facts: &BTreeMap<ChangeId, Facts>,
    me: PublicKey,
    filters: &Filters,
) -> Vec<Run> {
    let targets: BTreeMap<ChangeId, ChangeId> = history
        .iter()
        .filter_map(|entry| match entry.origin {
            Origin::Undo(target) | Origin::Redo(target) => Some((entry.id, target)),
            Origin::User
            | Origin::Script(_)
            | Origin::Plugin(_)
            | Origin::Agent
            | Origin::Import(_)
            | Origin::Accept(_)
            | Origin::Signature(_) => None,
        })
        .collect();
    let steps: BTreeSet<ChangeId> = listed(history)
        .filter(|entry| !targets.contains_key(&entry.id))
        .map(|entry| entry.id)
        .collect();
    let mut folds: BTreeMap<ChangeId, Vec<Fold>> = BTreeMap::new();
    let mut shown: Vec<&HistoryEntry> = Vec::new();
    for entry in listed(history) {
        let step = root(entry.id, &targets);
        if step != entry.id && steps.contains(&step) {
            folds.entry(step).or_default().push(Fold {
                entry: entry.clone(),
                redo: matches!(entry.origin, Origin::Redo(_)),
            });
        } else {
            shown.push(entry);
        }
    }
    let none = Facts::default();
    let mut runs: Vec<Run> = Vec::new();
    for entry in shown {
        let marked = reviews.get(&entry.id).map_or(&[][..], Vec::as_slice);
        let reviewed = marked.contains(&me);
        let fact = facts.get(&entry.id).unwrap_or(&none);
        let kept = filters.author.is_none_or(|author| author == entry.author)
            && !(filters.unreviewed && reviewed)
            && filters.kind.takes(&fact.kinds)
            && filters
                .function
                .is_none_or(|function| fact.functions.contains(&function));
        if !kept {
            continue;
        }
        let mut under = folds.remove(&entry.id).unwrap_or_default();
        under.reverse();
        let row = Row {
            revertible: !targets.contains_key(&entry.id),
            folds: under,
            reviewed,
            others: marked.iter().copied().filter(|key| *key != me).collect(),
            entry: entry.clone(),
        };
        match runs.last_mut() {
            Some(run) if run.author == entry.author => run.rows.push(row),
            Some(_) | None => runs.push(Run {
                author: entry.author,
                rows: vec![row],
            }),
        }
    }
    runs
}

/// The changes of `runs` this person has not marked reviewed: what Mark
/// Shown Reviewed marks.
pub fn unreviewed(runs: &[Run]) -> Vec<ChangeId> {
    runs.iter()
        .flat_map(|run| &run.rows)
        .filter(|row| !row.reviewed)
        .map(|row| row.entry.id)
        .collect()
}

/// A change's edits of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditGroup {
    /// Their kind.
    pub kind: EditKind,
    /// Each edit shown, numbered as the change lists them.
    pub rows: Vec<EditRow>,
    /// How many more are not shown (renames past [`RENAMES_SHOWN`]).
    pub more: usize,
}

/// A change's `edits` (key, value, the value before) by kind, each as
/// `key: before → after` (`engine_name` naming a key nobody named before);
/// renames past [`RENAMES_SHOWN`] counted unless `all`.
pub fn edit_groups(
    edits: &[(Key, Value, Value)],
    engine_name: &dyn Fn(&Key) -> Option<String>,
    all: bool,
) -> Vec<EditGroup> {
    let mut by_kind: BTreeMap<EditKind, Vec<EditRow>> = BTreeMap::new();
    for (n, (key, value, before)) in edits.iter().enumerate() {
        by_kind.entry(EditKind::of(key)).or_default().push(edit_row(
            n,
            key,
            value,
            Some(before),
            engine_name,
        ));
    }
    by_kind
        .into_iter()
        .map(|(kind, mut rows)| {
            let more = if kind == EditKind::Names && !all {
                rows.len().saturating_sub(RENAMES_SHOWN)
            } else {
                0
            };
            rows.truncate(rows.len() - more);
            EditGroup { kind, rows, more }
        })
        .collect()
}

/// A run of a line's text, changed in its pair or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Its text.
    pub text: String,
    /// Whether it differs from the line it is paired with.
    pub changed: bool,
}

/// A line of the diff of the C before a change against now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    /// A line the same in both, beside a change.
    Same(String),
    /// Unchanged lines not shown: how many.
    Skipped(usize),
    /// A line before that is gone now: its words, those changed against
    /// the added line it pairs with marked.
    Removed(Vec<Piece>),
    /// A line now that was not before, likewise.
    Added(Vec<Piece>),
}

/// The pairs of indices of `old` and `new` the longest common
/// subsequence matches, in order: their common start and end, and between
/// them as far as a table of [`MAX_CELLS`] reaches.
fn matched<T: PartialEq>(old: &[T], new: &[T]) -> Vec<(usize, usize)> {
    let head = old.iter().zip(new).take_while(|(x, y)| x == y).count();
    let tail = old
        .iter()
        .skip(head)
        .rev()
        .zip(new.iter().skip(head).rev())
        .take_while(|(x, y)| x == y)
        .count();
    let gone = old.get(head..old.len() - tail).unwrap_or_default();
    let came = new.get(head..new.len() - tail).unwrap_or_default();
    let mut out: Vec<(usize, usize)> = (0..head).map(|k| (k, k)).collect();
    let (rows, cols) = (gone.len(), came.len());
    if rows > 0 && cols > 0 && (rows + 1).saturating_mul(cols + 1) <= MAX_CELLS {
        // The table from the end: what of gone[row..] and came[col..] is
        // common.
        let width = cols + 1;
        let mut table = vec![0u32; (rows + 1) * width];
        let at = |table: &[u32], row: usize, col: usize| table.get(row * width + col).copied();
        for row in (0..rows).rev() {
            for col in (0..cols).rev() {
                let value = if gone.get(row) == came.get(col) {
                    at(&table, row + 1, col + 1).unwrap_or(0) + 1
                } else {
                    at(&table, row + 1, col)
                        .unwrap_or(0)
                        .max(at(&table, row, col + 1).unwrap_or(0))
                };
                if let Some(cell) = table.get_mut(row * width + col) {
                    *cell = value;
                }
            }
        }
        let (mut row, mut col) = (0, 0);
        while row < rows && col < cols {
            if gone.get(row) == came.get(col) {
                out.push((head + row, head + col));
                row += 1;
                col += 1;
            } else if at(&table, row + 1, col) >= at(&table, row, col + 1) {
                row += 1;
            } else {
                col += 1;
            }
        }
    }
    out.extend((0..tail).map(|k| (old.len() - tail + k, new.len() - tail + k)));
    out
}

/// `line`'s words: identifiers and numbers, runs of spaces, each other
/// character alone.
fn words(line: &str) -> Vec<&str> {
    let class = |c: char| {
        if c.is_alphanumeric() || c == '_' {
            0
        } else if c.is_whitespace() {
            1
        } else {
            2
        }
    };
    let mut out = Vec::new();
    let mut start = 0;
    let mut last: Option<u8> = None;
    for (at, c) in line.char_indices() {
        let now = class(c);
        if last.is_some_and(|last| last != now || now == 2) {
            out.extend(line.get(start..at));
            start = at;
        }
        last = Some(now);
    }
    out.extend(line.get(start..).filter(|rest| !rest.is_empty()));
    out
}

/// `words` as pieces, those not in `kept` (indices) changed, neighbours
/// alike joined.
fn pieces(words: &[&str], kept: &BTreeSet<usize>) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let changed = !kept.contains(&i);
        match out.last_mut() {
            Some(last) if last.changed == changed => last.text.push_str(word),
            Some(_) | None => out.push(Piece {
                text: (*word).to_owned(),
                changed,
            }),
        }
    }
    out
}

/// A removed line paired with an added one: each as pieces, the words
/// that differ marked.
fn paired(before: &str, now: &str) -> (Vec<Piece>, Vec<Piece>) {
    let (a, b) = (words(before), words(now));
    let common = matched(&a, &b);
    let kept_a = common.iter().map(|&(i, _)| i).collect();
    let kept_b = common.iter().map(|&(_, j)| j).collect();
    (pieces(&a, &kept_a), pieces(&b, &kept_b))
}

/// A line removed or added alone, as one unmarked piece.
fn whole(line: &str) -> Vec<Piece> {
    vec![Piece {
        text: line.to_owned(),
        changed: false,
    }]
}

/// The lines of `removed` against those of `added` (one change's block):
/// the removed ones, then the added ones, the first of each paired in
/// order with the words that differ marked, the rest whole.
fn block(removed: &[&str], added: &[&str], out: &mut Vec<DiffLine>) {
    let mut gone = Vec::with_capacity(removed.len());
    let mut came = Vec::with_capacity(added.len());
    for k in 0..removed.len().max(added.len()) {
        match (removed.get(k), added.get(k)) {
            (Some(before), Some(now)) => {
                let (a, b) = paired(before, now);
                gone.push(DiffLine::Removed(a));
                came.push(DiffLine::Added(b));
            }
            (Some(before), None) => gone.push(DiffLine::Removed(whole(before))),
            (None, Some(now)) => came.push(DiffLine::Added(whole(now))),
            (None, None) => {}
        }
    }
    out.extend(gone);
    out.extend(came);
}

/// The lines unchanged `same` between changes (`first`: before the first,
/// `last`: after the last): [`CONTEXT`] beside each change, the rest
/// skipped.
fn between(same: &[&str], first: bool, last: bool, out: &mut Vec<DiffLine>) {
    let after = if first { 0 } else { CONTEXT.min(same.len()) };
    let before = if last {
        0
    } else {
        CONTEXT.min(same.len() - after)
    };
    let skipped = same.len() - after - before;
    let line = |text: &&str| DiffLine::Same((*text).to_owned());
    out.extend(same.iter().take(after).map(line));
    if skipped > 0 {
        out.push(DiffLine::Skipped(skipped));
    }
    out.extend(same.iter().skip(after + skipped).map(line));
}

/// The diff of the text `before` against `now` by line: each change's
/// removed lines then its added ones (paired in order, the words that
/// differ marked), [`CONTEXT`] unchanged lines beside it and the others
/// counted. None if they are the same.
pub fn line_diff(before: &str, now: &str) -> Vec<DiffLine> {
    let (a, b): (Vec<&str>, Vec<&str>) = (before.lines().collect(), now.lines().collect());
    let common = matched(&a, &b);
    if common.len() == a.len() && a.len() == b.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    let mut same: Vec<&str> = Vec::new();
    let mut first = true;
    // The matches, then the end as one.
    for (mi, mj) in common.into_iter().chain([(a.len(), b.len())]) {
        if mi > i || mj > j {
            between(&same, first, false, &mut out);
            same.clear();
            first = false;
            block(
                a.get(i..mi).unwrap_or_default(),
                b.get(j..mj).unwrap_or_default(),
                &mut out,
            );
        }
        same.extend(a.get(mi));
        (i, j) = (mi + 1, mj + 1);
    }
    between(&same, first, true, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use binbun_session::Variable;
    use binbun_session::journal::{ChainId, Hlc};

    use super::*;

    fn key(n: u8) -> PublicKey {
        PublicKey([n; 32])
    }

    fn change(seq: u64) -> ChangeId {
        ChangeId {
            chain: ChainId([1; 16]),
            seq,
        }
    }

    fn entry(seq: u64, author: u8, origin: Origin, program: usize) -> HistoryEntry {
        HistoryEntry {
            id: change(seq),
            author: key(author),
            origin,
            label: format!("step {seq}"),
            time: Hlc::new(seq * 1000, 0),
            edits: program.max(1),
            program,
            mine: author == 1,
            suggested_by: None,
        }
    }

    /// The ids of `runs`' rows, by run: its author and its rows' seqs.
    fn ids(runs: &[Run]) -> Vec<(u8, Vec<u64>)> {
        runs.iter()
            .map(|run| {
                (
                    run.author.0[0],
                    run.rows.iter().map(|row| row.entry.id.seq).collect(),
                )
            })
            .collect()
    }

    fn all(history: &[HistoryEntry], filters: &Filters) -> Vec<Run> {
        rows(history, &BTreeMap::new(), &BTreeMap::new(), key(1), filters)
    }

    /// Only steps that change the program are listed: conversation and
    /// review marks alone are not.
    #[test]
    fn only_program_steps_are_listed() {
        let history = vec![
            entry(4, 1, Origin::User, 0),
            entry(3, 1, Origin::User, 2),
            entry(2, 2, Origin::Agent, 0),
            entry(1, 2, Origin::Agent, 1),
        ];
        let runs = all(&history, &Filters::default());
        assert_eq!(ids(&runs), vec![(1, vec![3]), (2, vec![1])]);
        assert_eq!(authors(&history), vec![key(1), key(2)]);
        let many: Vec<HistoryEntry> = (1..=ROWS as u64 + 10)
            .rev()
            .map(|seq| entry(seq, 1, Origin::User, 1))
            .collect();
        assert_eq!(listed(&many).count(), ROWS);
    }

    /// An undo and a redo of a listed step fold under it, oldest first,
    /// and cannot be reverted; an undo of a step not listed is its own
    /// row, which cannot be reverted either.
    #[test]
    fn undos_fold_under_their_step_and_orphans_stand_alone() {
        let history = vec![
            entry(6, 1, Origin::Undo(change(90)), 1),
            entry(5, 2, Origin::Undo(change(4)), 1),
            entry(4, 1, Origin::Redo(change(2)), 1),
            entry(3, 2, Origin::Undo(change(2)), 1),
            entry(2, 1, Origin::User, 1),
        ];
        let runs = all(&history, &Filters::default());
        assert_eq!(ids(&runs), vec![(1, vec![6, 2])]);
        let rows = &runs[0].rows;
        assert!(!rows[0].revertible && rows[0].folds.is_empty());
        assert!(rows[1].revertible);
        let folds: Vec<(u64, bool)> = rows[1]
            .folds
            .iter()
            .map(|fold| (fold.entry.id.seq, fold.redo))
            .collect();
        // Undone, made again, undone again (the redo's undo).
        assert_eq!(folds, vec![(3, false), (4, true), (5, false)]);
    }

    /// One author's steps one after another share a heading; another's
    /// between them starts a new one.
    #[test]
    fn an_authors_steps_in_a_row_share_a_heading() {
        let history = vec![
            entry(5, 1, Origin::User, 1),
            entry(4, 1, Origin::User, 1),
            entry(3, 2, Origin::Agent, 1),
            entry(2, 1, Origin::User, 1),
            entry(1, 1, Origin::User, 1),
        ];
        let runs = all(&history, &Filters::default());
        assert_eq!(
            ids(&runs),
            vec![(1, vec![5, 4]), (2, vec![3]), (1, vec![2, 1])]
        );
    }

    /// Each filter keeps what it says; reviews say who marked a step,
    /// this person apart.
    #[test]
    fn filters_keep_what_they_say() {
        let history = vec![
            entry(4, 2, Origin::Agent, 1),
            entry(3, 1, Origin::User, 1),
            entry(2, 2, Origin::Agent, 1),
            entry(1, 1, Origin::User, 1),
        ];
        let name = (
            Key::FunctionName(0x1000),
            Value::Text(Some("parse".into())),
            Value::Text(None),
        );
        let comment = (
            Key::Comment(0x2004),
            Value::Text(Some("why".into())),
            Value::Text(None),
        );
        let prototype = (
            Key::Type(Typed::Prototype(0x2000)),
            Value::Text(Some("int f(void)".into())),
            Value::Text(None),
        );
        let item = (Key::Item(0x3000), Value::Item(None), Value::Item(None));
        let facts: BTreeMap<ChangeId, Facts> = [
            (change(4), Facts::of(&[name], vec![0x1000])),
            (change(3), Facts::of(&[comment], vec![0x2000])),
            (change(2), Facts::of(&[prototype], vec![0x2000])),
            (change(1), Facts::of(&[item], vec![0x3000])),
        ]
        .into();
        let reviews: BTreeMap<ChangeId, Vec<PublicKey>> =
            [(change(4), vec![key(1), key(3)]), (change(2), vec![key(3)])].into();
        let seqs = |filters: Filters| -> Vec<u64> {
            rows(&history, &reviews, &facts, key(1), &filters)
                .iter()
                .flat_map(|run| run.rows.iter().map(|row| row.entry.id.seq))
                .collect()
        };
        assert_eq!(seqs(Filters::default()), vec![4, 3, 2, 1]);
        let by = |author| Filters {
            author: Some(key(author)),
            ..Filters::default()
        };
        assert_eq!(seqs(by(2)), vec![4, 2]);
        assert_eq!(seqs(by(1)), vec![3, 1]);
        let unreviewed = Filters {
            unreviewed: true,
            ..Filters::default()
        };
        assert_eq!(seqs(unreviewed), vec![3, 2, 1]);
        let kind = |kind| Filters {
            kind,
            ..Filters::default()
        };
        assert_eq!(seqs(kind(KindFilter::Names)), vec![4]);
        assert_eq!(seqs(kind(KindFilter::Comments)), vec![3]);
        assert_eq!(seqs(kind(KindFilter::Types)), vec![2]);
        assert_eq!(seqs(kind(KindFilter::Corrections)), vec![1]);
        let function = Filters {
            function: Some(0x2000),
            ..Filters::default()
        };
        assert_eq!(seqs(function), vec![3, 2]);

        let runs = rows(&history, &reviews, &facts, key(1), &Filters::default());
        let first = &runs[0].rows[0];
        assert!(first.reviewed);
        assert_eq!(first.others, vec![key(3)]);
        let ids: Vec<u64> = unreviewed_ids(&runs);
        assert_eq!(ids, vec![3, 2, 1]);
    }

    fn unreviewed_ids(runs: &[Run]) -> Vec<u64> {
        unreviewed(runs).iter().map(|id| id.seq).collect()
    }

    /// A change's edits group by kind, renames past five counted unless
    /// all are asked for; each row says before → after.
    #[test]
    fn edits_group_by_kind_and_many_renames_fold() {
        let rename = |n: u64| {
            (
                Key::VariableName(Variable {
                    function: 0x1000,
                    origins: vec![format!("r{n}")],
                    ordinal: 0,
                }),
                Value::Text(Some(format!("v{n}_new"))),
                Value::Text(Some(format!("v{n}"))),
            )
        };
        let mut edits: Vec<(Key, Value, Value)> = (0..7).map(rename).collect();
        edits.insert(
            2,
            (
                Key::Comment(0x1004),
                Value::Text(Some("checks the key".into())),
                Value::Text(None),
            ),
        );
        let none = |_: &Key| None;
        let groups = edit_groups(&edits, &none, false);
        let shape: Vec<(EditKind, usize, usize)> = groups
            .iter()
            .map(|g| (g.kind, g.rows.len(), g.more))
            .collect();
        assert_eq!(
            shape,
            vec![(EditKind::Names, 5, 2), (EditKind::Comments, 1, 0)]
        );
        let first = &groups[0].rows[0];
        assert_eq!(
            (first.n, first.now.as_deref(), first.proposed.as_str()),
            (0, Some("v0"), "v0_new")
        );
        assert_eq!(groups[1].rows[0].n, 2);
        assert_eq!(groups[1].rows[0].now.as_deref(), Some("(none)"));
        let every = edit_groups(&edits, &none, true);
        assert_eq!((every[0].rows.len(), every[0].more), (7, 0));
    }

    fn piece(text: &str, changed: bool) -> Piece {
        Piece {
            text: text.to_owned(),
            changed,
        }
    }

    /// A changed line pairs with its new form, the words that differ
    /// marked; a line added alone is whole; unchanged lines beside a
    /// change show, the others are counted.
    #[test]
    fn the_c_diff_pairs_lines_and_marks_changed_words() {
        let before = "int f(void)\n{\n    int a = foo(x);\n    a += 1;\n    a += 2;\n    a += 3;\n    return a;\n}\n";
        let now = "int f(void)\n{\n    int a = parse(x);\n    a += 1;\n    a += 2;\n    a += 3;\n    puts(\"x\");\n    return a;\n}\n";
        let diff = line_diff(before, now);
        assert_eq!(
            diff,
            vec![
                DiffLine::Skipped(1),
                DiffLine::Same("{".into()),
                DiffLine::Removed(vec![
                    piece("    int a = ", false),
                    piece("foo", true),
                    piece("(x);", false),
                ]),
                DiffLine::Added(vec![
                    piece("    int a = ", false),
                    piece("parse", true),
                    piece("(x);", false),
                ]),
                DiffLine::Same("    a += 1;".into()),
                DiffLine::Skipped(1),
                DiffLine::Same("    a += 3;".into()),
                DiffLine::Added(vec![piece("    puts(\"x\");", false)]),
                DiffLine::Same("    return a;".into()),
                DiffLine::Skipped(1),
            ]
        );
        assert_eq!(line_diff(before, before), Vec::<DiffLine>::new());
        assert_eq!(
            words("a1 += f_x(2);"),
            vec!["a1", " ", "+", "=", " ", "f_x", "(", "2", ")", ";"]
        );
    }
}

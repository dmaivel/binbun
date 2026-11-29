//! The Review panel's Changes without the framework: the history's steps
//! that change the program as rows (an undo or a redo folded into the
//! step it undid or made again) under the day they were made, the filters
//! and what they count, a change's edits by kind, and the line diff of a
//! function's C before a change against now.

use std::collections::{BTreeMap, BTreeSet};

use binbun_session::journal::{ChangeId, Key, Origin, PublicKey, Value};
use binbun_session::{HistoryEntry, Typed};
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::collab::local_clock;
use crate::talk::{EditRow, NOTHING, Names, edit_row};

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
    /// Its edit (key, value, before) when it made only one: what its
    /// title says when its label is a generic one ([`title`]).
    pub only: Option<(Key, Value, Value)>,
}

impl Facts {
    /// Of a change of `edits` (key, value, before) in `functions`.
    pub fn of(edits: &[(Key, Value, Value)], functions: Vec<u64>) -> Self {
        Self {
            kinds: edits.iter().map(|(key, _, _)| EditKind::of(key)).collect(),
            functions,
            only: match edits {
                [edit] => Some(edit.clone()),
                _ => None,
            },
        }
    }
}

/// The labels the app and the protocol give a write made alone: they say
/// only its kind of edit (an agent's intent, a script's label, a group's
/// say more).
const GENERIC: [&str; 15] = [
    "Rename",
    "Rename function",
    "Rename global",
    "Rename variable",
    "Rename frame slot",
    "Set type",
    "Set prototype",
    "Comment",
    "Bookmark",
    "Number form",
    "Define type",
    "Undefine type",
    "Edit member",
    "Correct recovery",
    "Reject signature",
];

/// A change's title: `what` (its label as the history says it), unless
/// its label `label` is a generic one ([`GENERIC`]) and it made one edit,
/// `only`: then what that edit did, `names` naming it: `total → sum in
/// loop_sum`, `checked → checked_add`, `Comment on loop_sum+12`,
/// `loop_sum's prototype`, `Type of i in loop_sum`.
pub fn title(
    label: &str,
    what: &str,
    only: Option<&(Key, Value, Value)>,
    names: &Names<'_>,
) -> String {
    let Some((key, value, before)) = only.filter(|_| GENERIC.contains(&label)) else {
        return what.to_owned();
    };
    let row = edit_row(0, key, value, Some(before), names);
    let renamed = || match row.now.as_deref().filter(|now| *now != NOTHING) {
        Some(now) => format!("{now} → {}", row.proposed),
        None => format!("Named {}", row.proposed),
    };
    let place = names.place;
    match key {
        Key::FunctionName(_) | Key::GlobalName(_) => renamed(),
        Key::VariableName(variable) => format!("{} in {}", renamed(), place(variable.function)),
        Key::Slot(entry, _) => format!("{} in {}", renamed(), place(*entry)),
        Key::Comment(address) if *value == Value::Text(None) => {
            format!("Comment removed at {}", place(*address))
        }
        Key::Comment(address) => format!("Comment on {}", place(*address)),
        Key::Bookmark(..)
        | Key::Number(..)
        | Key::Type(_)
        | Key::Definition(_)
        | Key::Item(_)
        | Key::Bounds(_)
        | Key::DebugFile
        | Key::Signature(_)
        | Key::Thread(_)
        | Key::Post(_)
        | Key::Suggestion(_)
        | Key::Finding(_)
        | Key::Reviewed(..) => row.what,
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

impl Fold {
    /// What it did to the step, as its note says it: `reverted`, `redone`.
    pub const fn verb(&self) -> &'static str {
        if self.redo { "redone" } else { "reverted" }
    }
}

/// What a row's icon says of its change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glyph {
    /// Its edits are all of this kind (or it has none known: `Other`).
    Kind(EditKind),
    /// Its edits are of several kinds.
    Several,
    /// It undid a step not listed.
    Undo,
    /// It made again a step not listed.
    Redo,
}

impl Glyph {
    /// The glyph of a change made as `origin`, of edits of `kinds`.
    fn of(origin: &Origin, kinds: &BTreeSet<EditKind>) -> Self {
        match origin {
            Origin::Undo(_) => return Self::Undo,
            Origin::Redo(_) => return Self::Redo,
            Origin::User
            | Origin::Script(_)
            | Origin::Plugin(_)
            | Origin::Agent
            | Origin::NamedAgent(_)
            | Origin::Import(_)
            | Origin::Accept(_)
            | Origin::Signature(_) => {}
        }
        let mut each = kinds.iter();
        match (each.next(), each.next()) {
            (Some(&kind), None) => Self::Kind(kind),
            (None, _) => Self::Kind(EditKind::Other),
            (Some(_), Some(_)) => Self::Several,
        }
    }

    /// What it means, for its tooltip.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Kind(EditKind::Names) => "Renames",
            Self::Kind(EditKind::Comments) => "Comments",
            Self::Kind(EditKind::NumberForms) => "Number forms",
            Self::Kind(EditKind::Types) => "Types",
            Self::Kind(EditKind::Prototypes) => "Prototypes and signatures",
            Self::Kind(EditKind::Corrections) => "Corrections",
            Self::Kind(EditKind::Other) => "Other edits",
            Self::Several => "Edits of several kinds",
            Self::Undo => "An undo",
            Self::Redo => "A redo",
        }
    }
}

/// A listed change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The change.
    pub entry: HistoryEntry,
    /// What its icon says of it.
    pub glyph: Glyph,
    /// Whether it can be reverted (not an undo or a redo).
    pub revertible: bool,
    /// Its undos and redos, oldest first.
    pub folds: Vec<Fold>,
    /// Whether this person marked it reviewed.
    pub reviewed: bool,
    /// Who else did.
    pub others: Vec<PublicKey>,
}

impl Row {
    /// Whether its last undo or redo left it undone.
    pub fn undone(&self) -> bool {
        self.folds.last().is_some_and(|fold| !fold.redo)
    }
}

/// The rows the filters keep, and what the All | Not Reviewed switch
/// counts: the rows every other filter keeps, and those of them this
/// person has not marked reviewed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// The rows, newest first.
    pub rows: Vec<Row>,
    /// How many rows the filters but Not Reviewed keep.
    pub all: usize,
    /// How many of those this person has not marked reviewed.
    pub unreviewed: usize,
}

/// The rows made on one day, under its title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Day {
    /// `Today`, `Yesterday`, `Wed, Nov 26`, `Nov 26, 2025`.
    pub title: String,
    /// The rows, newest first.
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

/// The listed steps of `history` (newest first) as rows, as `filters`
/// keep them, with what they count: `reviews` saying who marked each
/// reviewed, `facts` each change's kinds and functions, `me` this person.
/// An undo or a redo of a step listed folds into it; one of a step not
/// listed is a row of its own, which cannot be reverted.
pub fn rows(
    history: &[HistoryEntry],
    reviews: &BTreeMap<ChangeId, Vec<PublicKey>>,
    facts: &BTreeMap<ChangeId, Facts>,
    me: PublicKey,
    filters: &Filters,
) -> Listed {
    let targets: BTreeMap<ChangeId, ChangeId> = history
        .iter()
        .filter_map(|entry| match entry.origin {
            Origin::Undo(target) | Origin::Redo(target) => Some((entry.id, target)),
            Origin::User
            | Origin::Script(_)
            | Origin::Plugin(_)
            | Origin::Agent
            | Origin::NamedAgent(_)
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
    let mut listed = Listed::default();
    for entry in shown {
        let marked = reviews.get(&entry.id).map_or(&[][..], Vec::as_slice);
        let reviewed = marked.contains(&me);
        let fact = facts.get(&entry.id).unwrap_or(&none);
        let kept = filters.author.is_none_or(|author| author == entry.author)
            && filters.kind.takes(&fact.kinds)
            && filters
                .function
                .is_none_or(|function| fact.functions.contains(&function));
        if !kept {
            continue;
        }
        listed.all += 1;
        if !reviewed {
            listed.unreviewed += 1;
        }
        if filters.unreviewed && reviewed {
            continue;
        }
        let mut under = folds.remove(&entry.id).unwrap_or_default();
        under.reverse();
        listed.rows.push(Row {
            glyph: Glyph::of(&entry.origin, &fact.kinds),
            revertible: !targets.contains_key(&entry.id),
            folds: under,
            reviewed,
            others: marked.iter().copied().filter(|key| *key != me).collect(),
            entry: entry.clone(),
        });
    }
    listed
}

/// The changes of `rows` this person has not marked reviewed: what Mark
/// Shown Reviewed marks.
pub fn unreviewed(rows: &[Row]) -> Vec<ChangeId> {
    rows.iter()
        .filter(|row| !row.reviewed)
        .map(|row| row.entry.id)
        .collect()
}

/// `ms` (Unix milliseconds) in `zone`, as a date and a time.
fn zoned(ms: u64, zone: &TimeZone) -> Option<jiff::Zoned> {
    let ms = i64::try_from(ms).ok()?;
    Some(Timestamp::from_millisecond(ms).ok()?.to_zoned(zone.clone()))
}

/// The day `ms` (Unix milliseconds) is in `zone`.
fn day_of(ms: u64, zone: &TimeZone) -> Option<Date> {
    zoned(ms, zone).map(|at| at.date())
}

/// The title of the day `ms` is in `zone`, `now_ms` being now: `Today`,
/// `Yesterday`, `Wed, Nov 26` this year, `Nov 26, 2025` before.
pub fn day_title(ms: u64, now_ms: u64, zone: &TimeZone) -> String {
    let (Some(then), Some(now)) = (zoned(ms, zone), zoned(now_ms, zone)) else {
        return String::new();
    };
    if then.date() == now.date() {
        "Today".to_owned()
    } else if now.date().yesterday().ok() == Some(then.date()) {
        "Yesterday".to_owned()
    } else if then.year() == now.year() {
        then.strftime("%a, %b %-d").to_string()
    } else {
        then.strftime("%b %-d, %Y").to_string()
    }
}

/// The time of day of `ms` in `zone`, as a row under its day says it:
/// `16:55`.
pub fn clock(ms: u64, zone: &TimeZone) -> String {
    zoned(ms, zone).map_or_else(String::new, |at| at.strftime("%H:%M").to_string())
}

/// When an undo or a redo at `ms` of a step made at `step_ms` was, as the
/// step's note says it in `zone`, `now_ms` being now: its time of day on
/// the step's day (under that day's title), `today 16:55` on a later day
/// that is today, else with its date.
pub fn fold_time(ms: u64, step_ms: u64, now_ms: u64, zone: &TimeZone) -> String {
    let day = day_of(ms, zone);
    if day == day_of(step_ms, zone) {
        clock(ms, zone)
    } else if day == day_of(now_ms, zone) {
        format!("today {}", clock(ms, zone))
    } else {
        local_clock(ms, now_ms, zone)
    }
}

/// `rows` (newest first) under the days they were made in `zone`, `now_ms`
/// being now: one day's rows one after another under its title.
pub fn days(rows: Vec<Row>, now_ms: u64, zone: &TimeZone) -> Vec<Day> {
    let mut out: Vec<(Option<Date>, Day)> = Vec::new();
    for row in rows {
        let ms = row.entry.time.millis();
        let day = day_of(ms, zone);
        match out.last_mut() {
            Some((last, under)) if *last == day => under.rows.push(row),
            Some(_) | None => out.push((
                day,
                Day {
                    title: day_title(ms, now_ms, zone),
                    rows: vec![row],
                },
            )),
        }
    }
    out.into_iter().map(|(_, day)| day).collect()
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
/// `key: before → after` (`names` naming what it is about and a key
/// nobody named before; no before where the key showed nothing); renames
/// past [`RENAMES_SHOWN`] counted unless `all`.
pub fn edit_groups(edits: &[(Key, Value, Value)], names: &Names<'_>, all: bool) -> Vec<EditGroup> {
    let mut by_kind: BTreeMap<EditKind, Vec<EditRow>> = BTreeMap::new();
    for (n, (key, value, before)) in edits.iter().enumerate() {
        let mut row = edit_row(n, key, value, Some(before), names);
        if row.now.as_deref() == Some(NOTHING) {
            row.now = None;
        }
        by_kind.entry(EditKind::of(key)).or_default().push(row);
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

    /// The seqs of `rows`.
    fn ids(rows: &[Row]) -> Vec<u64> {
        rows.iter().map(|row| row.entry.id.seq).collect()
    }

    fn all(history: &[HistoryEntry], filters: &Filters) -> Vec<Row> {
        rows(history, &BTreeMap::new(), &BTreeMap::new(), key(1), filters).rows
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
        let rows = all(&history, &Filters::default());
        assert_eq!(ids(&rows), vec![3, 1]);
        assert_eq!(authors(&history), vec![key(1), key(2)]);
        let many: Vec<HistoryEntry> = (1..=ROWS as u64 + 10)
            .rev()
            .map(|seq| entry(seq, 1, Origin::User, 1))
            .collect();
        assert_eq!(listed(&many).count(), ROWS);
    }

    /// An undo and a redo of a listed step fold into it, oldest first,
    /// and cannot be reverted; an undo of a step not listed is its own
    /// row, which cannot be reverted either and shows as an undo.
    #[test]
    fn undos_fold_under_their_step_and_orphans_stand_alone() {
        let history = vec![
            entry(6, 1, Origin::Undo(change(90)), 1),
            entry(5, 2, Origin::Undo(change(4)), 1),
            entry(4, 1, Origin::Redo(change(2)), 1),
            entry(3, 2, Origin::Undo(change(2)), 1),
            entry(2, 1, Origin::User, 1),
        ];
        let rows = all(&history, &Filters::default());
        assert_eq!(ids(&rows), vec![6, 2]);
        assert!(!rows[0].revertible && rows[0].folds.is_empty());
        assert_eq!(rows[0].glyph, Glyph::Undo);
        assert!(rows[1].revertible);
        let folds: Vec<(u64, bool)> = rows[1]
            .folds
            .iter()
            .map(|fold| (fold.entry.id.seq, fold.redo))
            .collect();
        // Undone, made again, undone again (the redo's undo).
        assert_eq!(folds, vec![(3, false), (4, true), (5, false)]);
        assert!(rows[1].undone());
    }

    /// Rows fall under the day they were made: today's, yesterday's, an
    /// older one's of this year by its weekday and date, another year's
    /// with its year; each row's time of day in the zone.
    #[test]
    fn rows_fall_under_their_days() {
        const HOUR: u64 = 3_600_000;
        // 2026-11-28 18:00 UTC.
        let now = 1_795_888_800_000;
        let at = |seq: u64, ms: u64| {
            let mut e = entry(seq, 1, Origin::User, 1);
            e.time = Hlc::new(ms, 0);
            e
        };
        let history = vec![
            at(6, now - HOUR),
            at(5, now - 2 * HOUR),
            at(4, now - 20 * HOUR),
            at(3, now - 22 * HOUR),
            at(2, now - 72 * HOUR),
            at(1, now - 400 * 24 * HOUR),
        ];
        let zone = TimeZone::UTC;
        let days = days(all(&history, &Filters::default()), now, &zone);
        let shape: Vec<(&str, Vec<u64>)> = days
            .iter()
            .map(|day| (day.title.as_str(), ids(&day.rows)))
            .collect();
        assert_eq!(
            shape,
            vec![
                ("Today", vec![6, 5]),
                ("Yesterday", vec![4, 3]),
                ("Wed, Nov 25", vec![2]),
                ("Oct 24, 2025", vec![1]),
            ]
        );
        assert_eq!(clock(now - HOUR, &zone), "17:00");
        // An undo on the step's day says its time; on a later day, which.
        assert_eq!(fold_time(now - HOUR, now - 2 * HOUR, now, &zone), "17:00");
        assert_eq!(
            fold_time(now - HOUR, now - 20 * HOUR, now, &zone),
            "today 17:00"
        );
        assert_eq!(
            fold_time(now - 19 * HOUR, now - 20 * HOUR, now, &zone),
            "23:00"
        );
        assert_eq!(
            fold_time(now - 72 * HOUR, now - 400 * 24 * HOUR, now, &zone),
            "Nov 25 18:00"
        );
    }

    /// A row's icon says its edits' kind, several kinds as such, none
    /// known as other edits.
    #[test]
    fn a_rows_glyph_says_its_kind_of_edit() {
        let kinds = |kinds: &[EditKind]| kinds.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            Glyph::of(&Origin::User, &kinds(&[EditKind::Comments])),
            Glyph::Kind(EditKind::Comments)
        );
        assert_eq!(
            Glyph::of(&Origin::Agent, &kinds(&[EditKind::Names, EditKind::Types])),
            Glyph::Several
        );
        assert_eq!(
            Glyph::of(&Origin::User, &kinds(&[])),
            Glyph::Kind(EditKind::Other)
        );
        assert_eq!(
            Glyph::of(&Origin::Redo(change(1)), &kinds(&[EditKind::Names])),
            Glyph::Redo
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
            ids(&rows(&history, &reviews, &facts, key(1), &filters).rows)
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
        assert_eq!(seqs(unreviewed.clone()), vec![3, 2, 1]);
        // Not Reviewed hides rows, not what the switch counts.
        let counted = rows(&history, &reviews, &facts, key(1), &unreviewed);
        assert_eq!((counted.all, counted.unreviewed), (4, 3));
        let agents = rows(&history, &reviews, &facts, key(1), &by(2));
        assert_eq!((agents.all, agents.unreviewed), (2, 1));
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

        let listed = rows(&history, &reviews, &facts, key(1), &Filters::default()).rows;
        let first = &listed[0];
        assert!(first.reviewed);
        assert_eq!(first.others, vec![key(3)]);
        assert_eq!(unreviewed_ids(&listed), vec![3, 2, 1]);
    }

    fn unreviewed_ids(rows: &[Row]) -> Vec<u64> {
        unreviewed(rows).iter().map(|id| id.seq).collect()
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
        let place = |address: u64| match address {
            0x1000 => "loop_sum".to_owned(),
            0x1004 => "loop_sum+4".to_owned(),
            _ => format!("{address:X}"),
        };
        let names = Names {
            engine: &none,
            place: &place,
        };
        let groups = edit_groups(&edits, &names, false);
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
            (
                first.what.as_str(),
                first.n,
                first.now.as_deref(),
                first.proposed.as_str()
            ),
            ("loop_sum", 0, Some("v0"), "v0_new")
        );
        assert_eq!(groups[1].rows[0].n, 2);
        assert_eq!(groups[1].rows[0].what, "Comment at loop_sum+4");
        // A first comment: nothing before it.
        assert_eq!(groups[1].rows[0].now, None);
        let every = edit_groups(&edits, &names, true);
        assert_eq!((every[0].rows.len(), every[0].more), (7, 0));
    }

    /// A change of one edit labelled only by its kind is titled by what it
    /// did; an agent's intent, or a change of several edits, keeps its
    /// label.
    #[test]
    fn a_generic_label_gives_way_to_what_the_edit_did() {
        let engine = |key: &Key| {
            if matches!(key, Key::FunctionName(_)) {
                Some("sub_1000".to_owned())
            } else {
                matches!(key, Key::VariableName(_)).then(|| "i".to_owned())
            }
        };
        let place = |address: u64| match address {
            0x1000 => "loop_sum".to_owned(),
            0x1012 => "loop_sum+12".to_owned(),
            _ => format!("{address:X}"),
        };
        let names = Names {
            engine: &engine,
            place: &place,
        };
        let text = |text: Option<&str>| Value::Text(text.map(str::to_owned));
        let variable = Variable {
            function: 0x1000,
            origins: vec!["r1".into()],
            ordinal: 0,
        };
        let title_of = |label: &str, edit: (Key, Value, Value)| {
            title(label, "what it says", Some(&edit), &names)
        };
        let renamed = (
            Key::VariableName(variable.clone()),
            text(Some("sum")),
            text(Some("total")),
        );
        assert_eq!(
            title_of("Rename variable", renamed.clone()),
            "total → sum in loop_sum"
        );
        // Nobody named it before: the engine's name.
        assert_eq!(
            title_of(
                "Rename function",
                (
                    Key::FunctionName(0x1000),
                    text(Some("loop_sum")),
                    text(None)
                )
            ),
            "sub_1000 → loop_sum"
        );
        assert_eq!(
            title_of(
                "Comment",
                (Key::Comment(0x1012), text(Some("why")), text(None))
            ),
            "Comment on loop_sum+12"
        );
        assert_eq!(
            title_of(
                "Comment",
                (Key::Comment(0x1012), text(None), text(Some("why")))
            ),
            "Comment removed at loop_sum+12"
        );
        assert_eq!(
            title_of(
                "Set prototype",
                (
                    Key::Type(Typed::Prototype(0x1000)),
                    text(Some("int loop_sum(int count)")),
                    text(None)
                )
            ),
            "loop_sum's prototype"
        );
        assert_eq!(
            title_of(
                "Set type",
                (
                    Key::Type(Typed::Variable(variable)),
                    text(Some("uint32_t")),
                    text(None)
                )
            ),
            "Type of i in loop_sum"
        );
        // An agent's intent, and a change of several edits, keep theirs.
        assert_eq!(title_of("Name the loop", renamed.clone()), "what it says");
        assert_eq!(
            title("Rename variable", "what it says", None, &names),
            "what it says"
        );
        let facts = Facts::of(&[renamed.clone(), renamed.clone()], Vec::new());
        assert_eq!(facts.only, None);
        assert_eq!(
            Facts::of(std::slice::from_ref(&renamed), Vec::new()).only,
            Some(renamed)
        );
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

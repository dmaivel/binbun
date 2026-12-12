//! Conversation as the window shows it, without the framework: threads
//! anchored to
//! addresses and their posts, mentions, suggestions under review, and the
//! history's lines.
//!
//! - **Marks** ([`listing_marks`], [`c_marks`]): the lines of the listing
//!   and of a function's C that a thread is about, found as the engine
//!   finds a thread's place (a C line by the first instruction it was made
//!   from); what a line's mark shows of its findings and threads
//!   ([`line_mark`]: the more urgent of them, a dot in the other's tone),
//!   the cursor line's hint ([`line_hint`]) and a thread's line in the
//!   mark's hover card ([`card_meta`]).
//! - **Anchors** ([`anchor_shown`]): where a thread is now, as its title
//!   says it and a click goes there; a detached one by the quote kept.
//! - **Posts** ([`group_posts`]): consecutive posts of one author (5
//!   minutes apart at most) under one header, as the chat groups messages;
//!   a deleted one says by whom ([`PostText`]).
//! - **A thread's list row and its timeline** ([`thread_summary`],
//!   [`timeline`]): what a thread is about (its first post), who is in it,
//!   how many posts, who wrote last; its posts grouped as above with what
//!   happened in it between them (a post deleted, a suggestion made there:
//!   waiting, or decided by whom and when; resolved or reopened), each
//!   said in a line ([`gone_text`], [`decision_text`], [`resolved_text`]).
//!   A post's text shows as Markdown ([`post_text`]), its mentions marked
//!   but in code, this person's written as `@You` as its headers name
//!   them; a thread's summary marks them in its text as written
//!   ([`mark_mentions`]).
//! - **Mentions** ([`mention_at`], [`completions`], [`complete`],
//!   [`mentions_in`]): `@` and a name's start offer the participants, the
//!   one taken written in; the post (or a chat message) mentions those it
//!   names, by the rule every client shares ([`binbun_session::mention`]).
//! - **Unread** ([`ChatUnread`], [`ThreadsUnread`]): what this person has
//!   not seen, each surface its own dot: the chat's (the status bar's Chat
//!   button) messages that came while it was hidden and its mentions,
//!   cleared by showing the chat; the threads' (the Threads button)
//!   new threads, replies in threads one is part of and mentions, cleared
//!   by showing the thread; the newest mention gone to first.
//! - **Suggestions** ([`edit_rows`], [`Chosen`], [`evidence_rows`],
//!   [`may_decide`]): each proposed edit against what its key holds now,
//!   which of them are chosen, what the suggestion rests on (stale items
//!   marked once asked again; which quotes are C, coloured as C), and
//!   whether this person may accept. A thread's quote is C where its
//!   anchor is ([`c_quote`]).
//! - **History** ([`history_line`]): who made a change, and who suggested
//!   what they accepted.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use binbun_session::HistoryEntry;
use binbun_session::Rechecked;
use binbun_session::journal::{Key, OpId, Origin, PublicKey, Value};
use binbun_session::mention::{self, handle_char};
use binbun_session::talk::{
    Anchor, Author, Evidence, EvidenceRef, Finding, Mention, Mentioned, Post, Suggestion,
    SuggestionState, Thread,
};
use binbun_session::{Assumptions, Located, Typed};

use crate::cdoc::CDocument;
use crate::collab::{Role, value_text};
use crate::findings::{Tone, status_shown};
use crate::markdown::{self, Doc};

/// How long apart two posts of one author may be and share a header.
const GROUPED_MS: u64 = 5 * 60 * 1000;

/// What names this person in headers and in a mention of them.
pub const YOU: &str = "You";

/// The most participants the `@` completion offers.
const OFFERED: usize = 8;

/// The threads about one line (a finding's own among them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    /// The threads, in the order opened.
    pub threads: Vec<OpId>,
}

/// The listing's marks: by address (a function's entry, an instruction's
/// or data item's, a C line's first instruction), each thread at the
/// address its anchor names.
pub fn listing_marks(threads: &[Thread]) -> BTreeMap<u64, Mark> {
    let mut marks: BTreeMap<u64, Mark> = BTreeMap::new();
    for thread in threads {
        if let Some(address) = thread.anchor.address() {
            marks.entry(address).or_default().threads.push(thread.id);
        }
    }
    marks
}

/// The marks of `document`'s lines, by line: a thread on the function or
/// one of its variables on its signature's line
/// ([`CDocument::body_start`]), one on a C line, an instruction or data
/// where a bookmark there shows ([`CDocument::marked_lines`]; `inside`
/// says which addresses are the function's): on the first line printing
/// its address (as `Session::locate` finds it), the entry's on the
/// signature, one no line is made from (folded away) on the next
/// statement.
pub fn c_marks(
    threads: &[Thread],
    document: &CDocument,
    inside: impl Fn(u64) -> bool,
) -> BTreeMap<usize, Mark> {
    let addresses: BTreeMap<u64, OpId> = threads
        .iter()
        .filter_map(|thread| match &thread.anchor {
            Anchor::Line { address, .. } | Anchor::Instruction(address) | Anchor::Data(address) => {
                Some((*address, thread.id))
            }
            Anchor::Function(_) | Anchor::Variable(_) | Anchor::Type(_) | Anchor::Suggestion(_) => {
                None
            }
        })
        .collect();
    // Each address on the first line it shows on.
    let mut placed: BTreeMap<u64, usize> = BTreeMap::new();
    for (line, found) in document.marked_lines(&addresses, inside) {
        for (address, _) in found {
            placed.entry(address).or_insert(line);
        }
    }
    let mut marks: BTreeMap<usize, Mark> = BTreeMap::new();
    let body_start = std::cell::OnceCell::new();
    let signature = || *body_start.get_or_init(|| document.body_start());
    for thread in threads {
        let line = match &thread.anchor {
            Anchor::Function(entry) => (*entry == document.entry).then(signature),
            Anchor::Variable(variable) => (variable.function == document.entry).then(signature),
            Anchor::Line { address, .. } | Anchor::Instruction(address) | Anchor::Data(address) => {
                placed.get(address).copied()
            }
            Anchor::Type(_) | Anchor::Suggestion(_) => None,
        };
        if let Some(line) = line {
            marks.entry(line).or_default().threads.push(thread.id);
        }
    }
    marks
}

/// A thread's state, as its bubble in the code's gutter is colored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bubble {
    /// Something in it this person has not seen: the accent.
    Unread,
    /// Open, and seen: muted.
    Read,
    /// Resolved: the placeholder's.
    Resolved,
}

/// What a line's mark (or its dot) shows: a thread's bubble, or a
/// finding's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glyph {
    /// A thread of its own.
    Thread(Bubble),
    /// A finding, by its status's tone.
    Finding(Tone),
}

impl Glyph {
    /// How much it asks to be looked at, the most first: a thread with
    /// something unread, an open finding, an open thread, a confirmed or
    /// rejected finding, a closed one, a resolved thread.
    const fn urgency(self) -> u8 {
        match self {
            Self::Thread(Bubble::Unread) => 0,
            Self::Finding(Tone::Open) => 1,
            Self::Thread(Bubble::Read) => 2,
            Self::Finding(Tone::Confirmed | Tone::Rejected) => 3,
            Self::Finding(Tone::Closed) => 4,
            Self::Thread(Bubble::Resolved) => 5,
        }
    }
}

/// One of the things a line is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineItem {
    /// A finding, by its id.
    Finding(OpId),
    /// A thread of its own (no finding's), by its id.
    Thread(OpId),
}

/// A line's mark in the code's gutter, and what its hover card
/// lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineMark {
    /// What it shows: its most urgent item's glyph.
    pub glyph: Glyph,
    /// On a line with findings and threads both: the most urgent glyph
    /// of the kind the mark does not show, as a dot at its corner.
    pub dot: Option<Glyph>,
    /// Its items: the findings, then the threads, each the most urgent
    /// first (in the order opened among equals).
    pub items: Vec<(LineItem, Glyph)>,
}

impl LineMark {
    /// What a click on the mark opens: the item it shows.
    pub fn first(&self) -> Option<LineItem> {
        self.items
            .iter()
            .find(|(_, glyph)| *glyph == self.glyph)
            .map(|(item, _)| *item)
    }

    /// The thread its hover card's Reply and Open Thread are for: the
    /// first of its own threads, else none.
    pub fn thread(&self) -> Option<OpId> {
        self.items.iter().find_map(|(item, _)| match item {
            LineItem::Thread(id) => Some(*id),
            LineItem::Finding(_) => None,
        })
    }
}

/// What `mark`'s line shows: each of its threads a finding's (in
/// `findings`) by the finding's status, the others (in `threads`) by
/// their state, `unread` saying which have something not seen; the most
/// urgent of them as the mark, the most urgent of the other kind as its
/// dot, so neither hides the other. None if none of them is known.
pub fn line_mark(
    mark: &Mark,
    threads: &[Thread],
    findings: &[Finding],
    unread: impl Fn(OpId) -> bool,
) -> Option<LineMark> {
    let mut found = Vec::new();
    let mut talked = Vec::new();
    for id in &mark.threads {
        if let Some(finding) = findings.iter().find(|f| f.thread == *id) {
            let tone = status_shown(&finding.status).tone;
            found.push((LineItem::Finding(finding.id), Glyph::Finding(tone)));
        } else if let Some(thread) = threads.iter().find(|t| t.id == *id) {
            let bubble = if unread(thread.id) {
                Bubble::Unread
            } else if thread.resolved {
                Bubble::Resolved
            } else {
                Bubble::Read
            };
            talked.push((LineItem::Thread(thread.id), Glyph::Thread(bubble)));
        }
    }
    // Stable: equals keep the order opened.
    found.sort_by_key(|(_, glyph)| glyph.urgency());
    talked.sort_by_key(|(_, glyph)| glyph.urgency());
    let most = |items: &[(LineItem, Glyph)]| items.first().map(|(_, glyph)| *glyph);
    let (glyph, dot) = match (most(&found), most(&talked)) {
        (Some(finding), Some(thread)) if thread.urgency() < finding.urgency() => {
            (thread, Some(finding))
        }
        (Some(finding), Some(thread)) => (finding, Some(thread)),
        (Some(one), None) | (None, Some(one)) => (one, None),
        (None, None) => return None,
    };
    found.extend(talked);
    Some(LineMark {
        glyph,
        dot,
        items: found,
    })
}

/// The cursor line's hint at its end: its own threads' posts, who wrote
/// the last of them and when, how many findings it has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineHint {
    /// How many threads of its own (the hint's bubble shown if any).
    pub threads: usize,
    /// Their posts still shown.
    pub posts: usize,
    /// Who wrote the last of them, and when (Unix milliseconds).
    pub last: Option<(Who, u64)>,
    /// How many findings.
    pub findings: usize,
}

impl LineHint {
    /// As the line says it after its bubble: `8 · Claude, 20:08 · 1
    /// finding`; `name` names an identity, `clock` says a time.
    pub fn text(
        &self,
        name: impl Fn(PublicKey) -> String,
        clock: impl Fn(u64) -> String,
    ) -> String {
        let mut parts = Vec::new();
        if self.threads > 0 {
            parts.push(self.posts.to_string());
            if let Some((who, time)) = &self.last {
                parts.push(format!("{}, {}", name(who.key), clock(*time)));
            }
        }
        match self.findings {
            0 => {}
            1 => parts.push("1 finding".to_owned()),
            n => parts.push(format!("{n} findings")),
        }
        parts.join(" \u{b7} ")
    }
}

/// `mark`'s line's hint, its threads looked up in `threads`.
pub fn line_hint(mark: &LineMark, threads: &[Thread]) -> LineHint {
    let mut hint = LineHint::default();
    for (item, _) in &mark.items {
        match item {
            LineItem::Finding(_) => hint.findings += 1,
            LineItem::Thread(id) => {
                let Some(thread) = threads.iter().find(|t| t.id == *id) else {
                    continue;
                };
                let summary = thread_summary(thread);
                hint.threads += 1;
                hint.posts += summary.posts;
                if let Some((who, time)) = summary.last
                    && hint.last.as_ref().is_none_or(|(_, last)| time >= *last)
                {
                    hint.last = Some((who, time));
                }
            }
        }
    }
    hint
}

/// A thread as a line's hover card says it under its first post: `8 posts
/// · last Claude 20:08 · 1 suggestion`, `resolved` if it is; `name`
/// names an identity, `clock` says a time.
pub fn card_meta(
    thread: &Thread,
    name: impl Fn(PublicKey) -> String,
    clock: impl Fn(u64) -> String,
) -> String {
    let summary = thread_summary(thread);
    let mut parts = vec![match summary.posts {
        1 => "1 post".to_owned(),
        n => format!("{n} posts"),
    }];
    if let Some((who, time)) = &summary.last {
        parts.push(format!("last {} {}", name(who.key), clock(*time)));
    }
    match thread.suggestions.len() {
        0 => {}
        1 => parts.push("1 suggestion".to_owned()),
        n => parts.push(format!("{n} suggestions")),
    }
    if thread.resolved {
        parts.push("resolved".to_owned());
    }
    parts.join(" \u{b7} ")
}

/// Where a click on an anchor or an evidence item goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goes {
    /// An address (the listing's cursor there, the C following).
    Address(u64),
    /// A line of a function's C.
    Line {
        /// The function's entry.
        function: u64,
        /// The view.
        view: Assumptions,
        /// The line, from 0.
        line: usize,
    },
}

/// A thread's anchor as its title shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorShown {
    /// What it says: the function, line or address; a detached thread's
    /// quote.
    pub text: String,
    /// Whether the thread is detached (its function gone).
    pub detached: bool,
    /// Where a click goes, if anywhere.
    pub goes: Option<Goes>,
}

/// `thread`'s anchor as shown, `located` where the engine finds it now;
/// `name` names an address (a function's entry by its name).
pub fn anchor_shown(
    thread: &Thread,
    located: &Located,
    name: &dyn Fn(u64) -> String,
) -> AnchorShown {
    let at = thread.anchor.address();
    let shown = |text: String, goes: Option<Goes>| AnchorShown {
        text,
        detached: false,
        goes,
    };
    match located {
        Located::Function(_) => {
            let entry = at.unwrap_or_default();
            shown(name(entry), Some(Goes::Address(entry)))
        }
        Located::Line {
            assume: view, line, ..
        } => {
            let (entry, address) = match &thread.anchor {
                Anchor::Line {
                    function, address, ..
                } => (*function, *address),
                Anchor::Function(entry) => (*entry, *entry),
                Anchor::Instruction(address) | Anchor::Data(address) => (*address, *address),
                Anchor::Variable(variable) => (variable.function, variable.function),
                Anchor::Type(_) | Anchor::Suggestion(_) => (0, 0),
            };
            match line {
                Some(line) => shown(
                    format!("{} \u{b7} line {}", name(entry), line + 1),
                    Some(Goes::Line {
                        function: entry,
                        view: *view,
                        line: *line,
                    }),
                ),
                None => shown(
                    format!("{} \u{b7} {address:X}", name(entry)),
                    Some(Goes::Address(address)),
                ),
            }
        }
        Located::Address(address) => shown(
            format!("{} \u{b7} {address:X}", name(*address)),
            Some(Goes::Address(*address)),
        ),
        Located::Type(key) => shown(key.clone(), None),
        Located::Suggestion(_) => shown("A suggestion".to_owned(), None),
        Located::Detached => AnchorShown {
            text: thread.quote.clone(),
            detached: true,
            goes: None,
        },
    }
}

/// What a post shows: its body, or who deleted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostText {
    /// What it says.
    Body(String),
    /// Its author deleted it.
    Deleted,
    /// An owner removed it (moderation).
    Removed,
}

impl PostText {
    /// `post`'s.
    pub fn of(post: &Post) -> Self {
        match &post.deleted {
            Some(deleted) if deleted.by_owner => Self::Removed,
            Some(_) => Self::Deleted,
            None => Self::Body(post.body.clone()),
        }
    }

    /// The text shown.
    pub fn shown(&self) -> &str {
        match self {
            Self::Body(body) => body,
            Self::Deleted => "deleted",
            Self::Removed => "removed by the owner",
        }
    }

    /// Whether it is gone (deleted or removed): shown muted, no actions.
    pub fn gone(&self) -> bool {
        !matches!(self, Self::Body(_))
    }
}

/// One post under its author's header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostLine {
    /// The post.
    pub id: OpId,
    /// What it shows.
    pub text: PostText,
    /// Whether its author edited it.
    pub edited: bool,
    /// Whether this identity wrote it (as the person: editable).
    pub mine: bool,
    /// How many items of evidence it carries.
    pub evidence: usize,
    /// Who it mentions.
    pub mentions: Vec<Mention>,
}

/// Posts one after another by one author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostGroup {
    /// Their author.
    pub author: PublicKey,
    /// Which of the author's scripts or agents, if one.
    pub agent: Option<String>,
    /// The first one's time (Unix milliseconds).
    pub time: u64,
    /// The posts, in order.
    pub posts: Vec<PostLine>,
}

/// `posts` grouped for showing: consecutive posts of one author (the
/// same person, or the same script or agent of theirs), 5 minutes apart
/// at most, under one header. `me` is this identity.
pub fn group_posts(posts: &[Post], me: PublicKey) -> Vec<PostGroup> {
    let mut groups: Vec<PostGroup> = Vec::new();
    let mut last = 0;
    for post in posts {
        let joins = groups.last().is_some_and(|group| group.takes(post, last));
        last = post.time.millis();
        let line = PostLine::of(post, me);
        match groups.last_mut() {
            Some(group) if joins => group.posts.push(line),
            _ => groups.push(PostGroup::of(post, line)),
        }
    }
    groups
}

impl PostLine {
    /// `post` as its line shows it, `me` this identity.
    fn of(post: &Post, me: PublicKey) -> Self {
        Self {
            id: post.id,
            text: PostText::of(post),
            edited: post.edited.is_some() && post.deleted.is_none(),
            mine: post.author.key == me && post.author.agent().is_none(),
            evidence: post.evidence.as_ref().map_or(0, |e| e.items.len()),
            mentions: post.mentions.clone(),
        }
    }
}

impl PostGroup {
    /// A group begun by `post`, as `line`.
    fn of(post: &Post, line: PostLine) -> Self {
        Self {
            author: post.author.key,
            agent: post.author.agent(),
            time: post.time.millis(),
            posts: vec![line],
        }
    }

    /// Whether `post` goes under this header: its author's (the same
    /// script or agent), at most 5 minutes after the one before (`last`).
    fn takes(&self, post: &Post, last: u64) -> bool {
        self.author == post.author.key
            && self.agent == post.author.agent()
            && post.time.millis().saturating_sub(last) <= GROUPED_MS
    }
}

/// Who wrote or did something: an identity, and which of its scripts or
/// agents (none: the person).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    /// The identity.
    pub key: PublicKey,
    /// Its script or agent, if one.
    pub agent: Option<String>,
}

impl Who {
    /// `author`'s.
    pub fn of(author: &Author) -> Self {
        Self {
            key: author.key,
            agent: author.agent(),
        }
    }
}

/// What a thread's row in the list says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadSummary {
    /// What it is about: its first post still shown, on one line; its
    /// quote if none is.
    pub topic: String,
    /// Who posted in it, each identity once, in the order they first did.
    pub participants: Vec<PublicKey>,
    /// Its posts still shown.
    pub posts: usize,
    /// Who wrote the last of them, and when (Unix milliseconds).
    pub last: Option<(Who, u64)>,
}

/// `thread` as its row in the list says it.
pub fn thread_summary(thread: &Thread) -> ThreadSummary {
    let shown: Vec<&Post> = thread
        .posts
        .iter()
        .filter(|p| p.deleted.is_none())
        .collect();
    let mut participants: Vec<PublicKey> = Vec::new();
    for post in &shown {
        if !participants.contains(&post.author.key) {
            participants.push(post.author.key);
        }
    }
    let topic = shown
        .first()
        .map_or(thread.quote.as_str(), |p| p.body.as_str())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    ThreadSummary {
        topic,
        participants,
        posts: shown.len(),
        last: shown.last().map(|p| (Who::of(&p.author), p.time.millis())),
    }
}

/// Something in a thread's timeline, in the order it came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Moment {
    /// Posts one after another by one author, under one header.
    Posts(PostGroup),
    /// A post deleted by its author, or removed by an owner: where it
    /// was.
    Gone {
        /// The post.
        post: OpId,
        /// Who wrote it.
        author: PublicKey,
        /// Who deleted it.
        by: Who,
        /// Whether an owner removed it (not its author).
        removed: bool,
        /// When it was deleted (Unix milliseconds).
        time: u64,
    },
    /// A suggestion made in the thread and waiting: its card, where it
    /// was made.
    Pending(OpId),
    /// A suggestion made in the thread and decided (accepted, dismissed,
    /// superseded), where it was made.
    Decided {
        /// The suggestion.
        id: OpId,
        /// Who decided it, and when (Unix milliseconds), if known.
        by: Option<(Who, u64)>,
    },
    /// The thread resolved, or opened again, last.
    Resolved {
        /// Resolved (else reopened).
        resolved: bool,
        /// By whom.
        by: Who,
        /// When (Unix milliseconds).
        time: u64,
    },
}

/// `thread`'s timeline, `suggestions` those made in it (others are left
/// out), `me` this identity: its posts grouped as [`group_posts`] groups
/// them, a deleted post a [`Moment::Gone`] where it was (parting the
/// posts around it), each suggestion where it was made, the thread's
/// last resolving or reopening when it was.
pub fn timeline(thread: &Thread, suggestions: &[Suggestion], me: PublicKey) -> Vec<Moment> {
    // Each part by when it came, posts before what came at their time.
    enum Part<'a> {
        Post(&'a Post),
        Suggestion(&'a Suggestion),
        Resolved,
    }
    let mut parts: Vec<(u64, Part<'_>)> = thread
        .posts
        .iter()
        .map(|p| (p.time.millis(), Part::Post(p)))
        .chain(
            suggestions
                .iter()
                .filter(|s| s.thread == Some(thread.id))
                .map(|s| (s.time.millis(), Part::Suggestion(s))),
        )
        .chain(thread.resolved_at.map(|at| (at.millis(), Part::Resolved)))
        .collect();
    parts.sort_by_key(|(time, _)| *time);
    let mut out: Vec<Moment> = Vec::new();
    let mut last = 0;
    for (_, part) in parts {
        match part {
            Part::Post(post) => {
                if let Some(deleted) = &post.deleted {
                    out.push(Moment::Gone {
                        post: post.id,
                        author: post.author.key,
                        by: Who {
                            key: deleted.by,
                            agent: Author {
                                key: deleted.by,
                                origin: deleted.origin.clone(),
                            }
                            .agent(),
                        },
                        removed: deleted.by_owner,
                        time: deleted.time.millis(),
                    });
                    continue;
                }
                let line = PostLine::of(post, me);
                match out.last_mut() {
                    Some(Moment::Posts(group)) if group.takes(post, last) => {
                        group.posts.push(line);
                    }
                    _ => out.push(Moment::Posts(PostGroup::of(post, line))),
                }
                last = post.time.millis();
            }
            Part::Suggestion(s) if s.state == SuggestionState::Pending => {
                out.push(Moment::Pending(s.id));
            }
            Part::Suggestion(s) => out.push(Moment::Decided {
                id: s.id,
                by: s
                    .decided_by
                    .as_ref()
                    .zip(s.decided_at)
                    .map(|(by, at)| (Who::of(by), at.millis())),
            }),
            Part::Resolved => {
                if let (Some(by), Some(at)) = (&thread.resolved_by, thread.resolved_at) {
                    out.push(Moment::Resolved {
                        resolved: thread.resolved,
                        by: Who::of(by),
                        time: at.millis(),
                    });
                }
            }
        }
    }
    out
}

/// Whose `name` is, as a sentence says it: `your` for [`YOU`],
/// `Ann's` for Ann.
fn possessive(name: &str) -> String {
    if name == YOU {
        "your".to_owned()
    } else {
        format!("{name}'s")
    }
}

/// A deleted post's line: `by` (a name) deleted it, or removed
/// `author`'s (an owner's moderation).
pub fn gone_text(by: &str, author: &str, removed: bool) -> String {
    if removed {
        format!("{by} removed {} post", possessive(author))
    } else {
        format!("{by} deleted a post")
    }
}

/// A decided suggestion's line, `by` (a name) having decided it, and the
/// reason given, if any: `You dismissed “Rename fatal to die”`, `Ann
/// accepted 1 of 2 edits of “…”`; none while it waits.
pub fn decision_text(suggestion: &Suggestion, by: &str) -> Option<(String, Option<String>)> {
    let label = &suggestion.label;
    let all = suggestion.edits.len();
    match &suggestion.state {
        SuggestionState::Pending => None,
        SuggestionState::Accepted(taken) if taken.len() < all => Some((
            format!(
                "{by} accepted {} of {all} edits of \u{201c}{label}\u{201d}",
                taken.len()
            ),
            None,
        )),
        SuggestionState::Accepted(_) => {
            Some((format!("{by} accepted \u{201c}{label}\u{201d}"), None))
        }
        SuggestionState::Dismissed(why) => Some((
            format!("{by} dismissed \u{201c}{label}\u{201d}"),
            (!why.trim().is_empty()).then(|| why.trim().to_owned()),
        )),
        SuggestionState::Superseded(_) => {
            Some((format!("{by} revised \u{201c}{label}\u{201d}"), None))
        }
    }
}

/// A thread's resolving's line, `by` (a name) having resolved it or
/// opened it again.
pub fn resolved_text(by: &str, resolved: bool) -> String {
    if resolved {
        format!("{by} resolved the thread")
    } else {
        format!("{by} reopened the thread")
    }
}

/// Someone a post mentions, as its text may write them: their handles
/// (`Codex`, `Codex/agent`), and whether they are this person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionOf {
    /// What may follow the `@`.
    pub handles: Vec<String>,
    /// Whether it is this person (written `@You`).
    pub me: bool,
}

/// A post's text with its mentions found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marked {
    /// The text, a mention of this person written `@You`.
    pub text: String,
    /// Its mentions' bytes, each with whether it is this person's.
    pub mentions: Vec<(Range<usize>, bool)>,
}

/// `body` as a post shows it: each mention of `people` found (the
/// longest handle where two start at one `@`), this person's written
/// `@You` as the headers name them.
pub fn mark_mentions(body: &str, people: &[MentionOf]) -> Marked {
    let mut text = String::with_capacity(body.len());
    let mut mentions = Vec::new();
    let mut at = 0;
    for (range, me) in mentions_of(body, people) {
        let (Some(before), Some(written)) = (body.get(at..range.start), body.get(range.clone()))
        else {
            continue;
        };
        text.push_str(before);
        let start = text.len();
        if me {
            text.push('@');
            text.push_str(YOU);
        } else {
            text.push_str(written);
        }
        mentions.push((start..text.len(), me));
        at = range.end;
    }
    text.push_str(body.get(at..).unwrap_or_default());
    Marked { text, mentions }
}

/// The mentions of `people` in `body`, in order, apart: each one's bytes
/// (the longest handle where two start at one `@`) and whether it is
/// this person's.
fn mentions_of(body: &str, people: &[MentionOf]) -> Vec<(Range<usize>, bool)> {
    let mut found: Vec<(Range<usize>, bool)> = people
        .iter()
        .flat_map(|who| {
            who.handles
                .iter()
                .flat_map(|handle| mention::ranges(body, handle))
                .map(|range| (range, who.me))
        })
        .collect();
    found.sort_by_key(|(range, _)| (range.start, std::cmp::Reverse(range.end)));
    found.dedup_by_key(|(range, _)| range.start);
    let mut end = 0;
    found.retain(|(range, _)| {
        let apart = range.start >= end;
        end = end.max(range.end);
        apart
    });
    found
}

/// A post's text as shown ([`post_text`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostShown {
    /// Its blocks: a [`markdown::Style::Mark`]`(i)` is mention `i`.
    pub doc: Doc,
    /// Whether each mention is of this person.
    pub me: Vec<bool>,
}

/// `body` as a post shows it: Markdown, each mention of `people` marked
/// (where `mention::ranges` finds one: never in inline or fenced code, so
/// what is lit is who was told), this person's written `@You` as the
/// headers name them.
pub fn post_text(body: &str, people: &[MentionOf]) -> PostShown {
    let found = mentions_of(body, people);
    let marks: Vec<markdown::Mark> = found
        .iter()
        .map(|(range, me)| markdown::Mark {
            range: range.clone(),
            shown: me.then(|| format!("@{YOU}")),
            in_code: true,
        })
        .collect();
    PostShown {
        doc: markdown::parse(body, &marks),
        me: found.into_iter().map(|(_, me)| me).collect(),
    }
}

/// What the `@` completion says of someone after their name: an agent,
/// else their role in the session (if a member), and `online` while they
/// are linked: `agent · online`, `editor`.
pub fn participant_meta(agent: bool, role: Option<Role>, online: bool) -> String {
    let what = if agent {
        Some(Role::Agent.name())
    } else {
        role.map(Role::name)
    };
    let online = online.then_some("online");
    what.into_iter()
        .chain(online)
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

/// Someone a post can mention: a person, or one of their scripts or
/// agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    /// Their identity.
    pub key: PublicKey,
    /// Which of their scripts or agents (`agent`, `script:helper`); none:
    /// the person.
    pub agent: Option<String>,
    /// Their name.
    pub name: String,
}

impl Participant {
    /// What follows the `@` that mentions them: their name (an agent's as
    /// `Name/agent`), spaces as `_`.
    pub fn handle(&self) -> String {
        mention::handle(&self.name, self.agent.as_deref())
    }

    /// The mention naming them.
    pub fn mention(&self) -> Mention {
        Mention {
            key: self.key,
            agent: self.agent.clone(),
        }
    }
}

/// The mention being typed before `cursor` (a byte offset in `text`):
/// the bytes from its `@` (at the start or after a space) to the cursor,
/// and what follows the `@` so far.
pub fn mention_at(text: &str, cursor: usize) -> Option<(Range<usize>, String)> {
    let before = text.get(..cursor)?;
    let at = before.rfind('@')?;
    let query = before.get(at + 1..)?;
    if !query.chars().all(handle_char) {
        return None;
    }
    let opens = before
        .get(..at)
        .is_some_and(|b| b.chars().next_back().is_none_or(char::is_whitespace));
    opens.then(|| (at..cursor, query.to_owned()))
}

/// The participants `query` (what follows an `@`) may mean: those whose
/// handle starts with it, then those holding it, case aside, in the order
/// given; [`OFFERED`] at most.
pub fn completions<'a>(people: &'a [Participant], query: &str) -> Vec<&'a Participant> {
    let query = query.to_lowercase();
    let handles: Vec<String> = people.iter().map(|p| p.handle().to_lowercase()).collect();
    let starting = people
        .iter()
        .zip(&handles)
        .filter(|(_, h)| h.starts_with(&query));
    let holding = people
        .iter()
        .zip(&handles)
        .filter(|(_, h)| !h.starts_with(&query) && h.contains(&query));
    starting
        .chain(holding)
        .map(|(p, _)| p)
        .take(OFFERED)
        .collect()
}

/// `text` with the mention being typed at `range` written as `who`'s
/// (`@handle` and a space), and the cursor after it (a byte offset).
pub fn complete(text: &str, range: Range<usize>, who: &Participant) -> (String, usize) {
    let inserted = format!("@{} ", who.handle());
    let mut out = String::with_capacity(text.len() + inserted.len());
    out.push_str(text.get(..range.start).unwrap_or(text));
    out.push_str(&inserted);
    let cursor = out.len();
    out.push_str(text.get(range.end..).unwrap_or_default());
    (out, cursor)
}

/// The participants `text` mentions (`@handle`, not inside a longer
/// handle), each once, in the order given.
pub fn mentions_in(text: &str, people: &[Participant]) -> Vec<Mention> {
    let mut out: Vec<Mention> = Vec::new();
    for person in people {
        let named = person.mention();
        if !mention::ranges(text, &person.handle()).is_empty() && !out.contains(&named) {
            out.push(named);
        }
    }
    out
}

/// A surface's notification dot (the status bar's Chat and Threads
/// buttons).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    /// Something came not yet seen (the accent).
    Unread,
    /// Someone mentioned this person there (red).
    Mention,
}

/// What this person has not seen of the chat: messages that came while
/// it was not shown, and those mentioning them in the order they came;
/// the chat icon's dot says it ([`Self::dot`]) and a click goes to the
/// newest mention ([`Self::newest`]). The chat's "New" divider stands
/// before the first of those that came since it was last shown
/// ([`Self::new_from`]), there until more come unseen or this person
/// sends a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatUnread {
    /// Messages not seen.
    messages: usize,
    /// The messages mentioning this person not seen, oldest first.
    mentions: Vec<u64>,
    /// Where the divider stands: the first message that came unseen.
    new: Option<u64>,
}

impl ChatUnread {
    /// Message `id` came, mentioning this person or not, while the chat
    /// was `shown` or not: unread unless it was shown.
    pub fn chat(&mut self, id: u64, mentions_me: bool, shown: bool) {
        if shown {
            return;
        }
        if self.messages == 0 {
            self.new = Some(id);
        }
        self.messages += 1;
        if mentions_me && !self.mentions.contains(&id) {
            self.mentions.push(id);
        }
    }

    /// The chat is shown: its messages and mentions seen.
    pub fn seen(&mut self) {
        self.messages = 0;
        self.mentions.clear();
    }

    /// Message `id` was removed (by the owner): not to go to.
    pub fn removed(&mut self, id: u64) {
        self.mentions.retain(|&m| m != id);
    }

    /// This person sent a message: they have read up to it, the divider
    /// gone.
    pub fn sent(&mut self) {
        self.new = None;
    }

    /// The message the divider stands before, if any.
    pub fn new_from(&self) -> Option<u64> {
        self.new
    }

    /// The chat icon's dot: red for a mention not seen, else the accent
    /// for messages not seen; none when all is seen.
    pub fn dot(&self) -> Option<Dot> {
        if !self.mentions.is_empty() {
            Some(Dot::Mention)
        } else if self.messages > 0 {
            Some(Dot::Unread)
        } else {
            None
        }
    }

    /// The newest message mentioning this person not seen: where a click
    /// on the chat icon goes.
    pub fn newest(&self) -> Option<u64> {
        self.mentions.last().copied()
    }
}

/// What this person has not seen of the threads: new threads, and new
/// replies (posts by others) in threads they are part of (opened or
/// posted in), and mentions of them, each in the order it came; seen once
/// the thread shows in the panel. The Threads button's dot says it
/// ([`Self::dot`]) and a click goes to the newest ([`Self::newest`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadsUnread {
    /// Each thread's posts as last told, by thread; none until the
    /// threads were first taken (what was there then is not new).
    known: Option<BTreeMap<OpId, BTreeSet<OpId>>>,
    /// The threads new or with new replies not seen, oldest first.
    news: Vec<OpId>,
    /// The mentions not seen, by thread and post, oldest first.
    mentions: Vec<(OpId, OpId)>,
}

impl ThreadsUnread {
    /// Takes the threads as they are now, those in `talked` with something
    /// new (an `Event::Talked`; none for a reading again), as this person
    /// (`me`), the thread shown in the panel (`open`) seen.
    pub fn take(&mut self, threads: &[Thread], talked: &[OpId], me: PublicKey, open: Option<OpId>) {
        let primed = self.known.is_some();
        let known = self.known.get_or_insert_default();
        let here: BTreeSet<OpId> = threads.iter().map(|t| t.id).collect();
        known.retain(|id, _| here.contains(id));
        self.news.retain(|id| here.contains(id));
        self.mentions.retain(|(id, _)| here.contains(id));
        let mine = |author: &Author| author.key == me && author.agent().is_none();
        for thread in threads {
            let was = known.get(&thread.id);
            let told = primed && talked.contains(&thread.id);
            let new = told
                && match was {
                    None => !mine(&thread.opened_by),
                    Some(was) => {
                        let part =
                            mine(&thread.opened_by) || thread.posts.iter().any(|p| mine(&p.author));
                        part && thread
                            .posts
                            .iter()
                            .any(|p| !was.contains(&p.id) && !mine(&p.author))
                    }
                };
            if new {
                self.news.retain(|&id| id != thread.id);
                self.news.push(thread.id);
            }
            if told || was.is_none() {
                known.insert(thread.id, thread.posts.iter().map(|p| p.id).collect());
            }
        }
        if let Some(open) = open {
            self.seen(open);
        }
    }

    /// Takes `mentioned` (an `Event::Mentioned`): unread unless its thread
    /// is the one shown (`open`), or it mentions one of this identity's
    /// scripts or agents (theirs to answer). Whether it counts.
    pub fn mentioned(&mut self, mentioned: &Mentioned, open: Option<OpId>) -> bool {
        let at = (mentioned.thread, mentioned.post);
        if mentioned.mention.agent.is_some()
            || open == Some(mentioned.thread)
            || self.mentions.contains(&at)
        {
            return false;
        }
        self.mentions.push(at);
        true
    }

    /// Thread `thread` shows in the panel: what is new in it seen.
    pub fn seen(&mut self, thread: OpId) {
        self.news.retain(|&id| id != thread);
        self.mentions.retain(|&(id, _)| id != thread);
    }

    /// Whether `thread` has a mention not seen.
    pub fn has(&self, thread: OpId) -> bool {
        self.mentions.iter().any(|&(id, _)| id == thread)
    }

    /// What `thread` has not seen, as its row's dot says it: a mention
    /// (red), else a new thread or reply (the accent).
    pub fn of(&self, thread: OpId) -> Option<Dot> {
        if self.has(thread) {
            Some(Dot::Mention)
        } else if self.news.contains(&thread) {
            Some(Dot::Unread)
        } else {
            None
        }
    }

    /// The Threads button's dot: red for a mention not seen, else the
    /// accent for a new thread or reply not seen; none when all is seen.
    pub fn dot(&self) -> Option<Dot> {
        if !self.mentions.is_empty() {
            Some(Dot::Mention)
        } else if !self.news.is_empty() {
            Some(Dot::Unread)
        } else {
            None
        }
    }

    /// Where a click on the Threads button goes: the thread of the newest
    /// mention not seen, else the newest thread with news.
    pub fn newest(&self) -> Option<OpId> {
        self.mentions
            .last()
            .map(|&(id, _)| id)
            .or_else(|| self.news.last().copied())
    }
}

/// What an [`EditRow`] says a key showed when it showed nothing (no
/// value, no engine name).
pub const NOTHING: &str = "(none)";

/// How the app names what edits are about, for their rows and titles.
pub struct Names<'a> {
    /// The name the engine gives a key nobody named (`v15`, `sub_1E720`),
    /// or a variable's name as the C shows it, if known.
    pub engine: &'a dyn Fn(&Key) -> Option<String>,
    /// An address as a place: a function's entry by the function's name,
    /// an address inside one as `loop_sum+12`, else the address.
    pub place: &'a dyn Fn(u64) -> String,
}

impl std::fmt::Debug for Names<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Names").finish_non_exhaustive()
    }
}

/// What `key` is about, by name and place rather than address (`names`
/// naming them), and its address if it has one: `Function`, `Global`,
/// `loop_sum` (a variable of it), `Comment at loop_sum+12`, `loop_sum's
/// prototype`, `Type of i in loop_sum`.
pub fn key_place(key: &Key, names: &Names<'_>) -> (String, Option<u64>) {
    let place = names.place;
    match key {
        Key::FunctionName(a) => ("Function".to_owned(), Some(*a)),
        Key::GlobalName(a) => ("Global".to_owned(), Some(*a)),
        Key::VariableName(v) => (place(v.function), Some(v.function)),
        Key::Slot(entry, offset) => (
            format!("{} frame slot {offset:+#x}", place(*entry)),
            Some(*entry),
        ),
        Key::Comment(a) => (format!("Comment at {}", place(*a)), Some(*a)),
        Key::Bookmark(_, a) => (format!("Bookmark at {}", place(*a)), Some(*a)),
        Key::Number(a, v) => (format!("Form of {v:#x} at {}", place(*a)), Some(*a)),
        Key::Type(Typed::Prototype(entry)) => {
            (format!("{}'s prototype", place(*entry)), Some(*entry))
        }
        Key::Type(Typed::Global(a)) => (format!("Type of {}", place(*a)), Some(*a)),
        Key::Type(Typed::Variable(v)) => {
            let name = (names.engine)(&Key::VariableName(v.clone()))
                .unwrap_or_else(|| "a variable".to_owned());
            (
                format!("Type of {name} in {}", place(v.function)),
                Some(v.function),
            )
        }
        Key::Type(Typed::Struct { function, k }) => (
            format!("Struct {k} of {}", place(*function)),
            Some(*function),
        ),
        Key::Definition(name) => (format!("Definition of {name}"), None),
        Key::Item(a) => (format!("Correction at {}", place(*a)), Some(*a)),
        Key::Bounds(a) => (format!("Bounds of {}", place(*a)), Some(*a)),
        Key::Signature(a) => (format!("Signature match of {}", place(*a)), Some(*a)),
        Key::DebugFile => ("Debug file".to_owned(), None),
        Key::Thread(_) => ("Thread".to_owned(), None),
        Key::Post(_) => ("Post".to_owned(), None),
        Key::Suggestion(_) => ("Suggestion".to_owned(), None),
        Key::Finding(_) => ("Finding".to_owned(), None),
        Key::Reviewed(..) => ("Review mark".to_owned(), None),
    }
}

/// A proposed edit as its row shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditRow {
    /// Its number in the suggestion.
    pub n: usize,
    /// What it is about (`Function 1E720`).
    pub what: String,
    /// Where that is, if at an address.
    pub address: Option<u64>,
    /// What its key shows now (the engine's name where nobody named it);
    /// none once it shows the proposal (accepted).
    pub now: Option<String>,
    /// What it proposes.
    pub proposed: String,
    /// Whether the key changed since it was proposed, while the
    /// suggestion waits (once decided, its own acceptance moved it).
    pub moved: bool,
}

/// `value` as a card's row shows it: a text as itself; none for a value
/// that removes (the key's engine name shows instead).
fn row_value(value: &Value) -> Option<String> {
    match value {
        Value::Text(Some(text)) => Some(text.clone()),
        Value::Text(None)
        | Value::Number(None)
        | Value::Item(None)
        | Value::Bounds(None)
        | Value::DebugFile(None)
        | Value::Signature(None) => None,
        Value::Number(Some(_))
        | Value::Item(Some(_))
        | Value::Bounds(Some(_))
        | Value::DebugFile(Some(_))
        | Value::Signature(Some(_))
        | Value::Thread(_)
        | Value::Post(_)
        | Value::Suggestion(_)
        | Value::Finding(_)
        | Value::Reviewed(_) => Some(value_text(value)),
    }
}

/// `suggestion`'s edits as rows, `names` naming what they are about.
pub fn edit_rows(suggestion: &Suggestion, names: &Names<'_>) -> Vec<EditRow> {
    let pending = suggestion.state == SuggestionState::Pending;
    suggestion
        .edits
        .iter()
        .enumerate()
        .map(|(n, edit)| {
            let mut row = edit_row(n, &edit.key, &edit.value, edit.now.as_ref(), names);
            row.moved = edit.moved && pending;
            row
        })
        .collect()
}

/// Edit `n`, writing `value` to `key`, as its row shows it: `now` what
/// the key shows besides (none, or a removal: the engine's name
/// `names` gives, if any, else [`NOTHING`]), unless it is the same; what
/// it is about by name and place ([`key_place`]). A suggestion's proposal
/// against now, a change's value against the one before it.
pub fn edit_row(
    n: usize,
    key: &Key,
    value: &Value,
    now: Option<&Value>,
    names: &Names<'_>,
) -> EditRow {
    let (what, address) = key_place(key, names);
    let proposed = row_value(value).unwrap_or_else(|| "(removed)".to_owned());
    let now = now
        .and_then(row_value)
        .or_else(|| (names.engine)(key))
        .unwrap_or_else(|| NOTHING.to_owned());
    EditRow {
        n,
        what,
        address,
        now: (now != proposed).then_some(now),
        proposed,
        moved: false,
    }
}

/// Which of a suggestion's edits are chosen to accept: all at first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chosen {
    off: BTreeSet<usize>,
}

impl Chosen {
    /// Whether edit `n` is chosen.
    pub fn is_on(&self, n: usize) -> bool {
        !self.off.contains(&n)
    }

    /// Chooses edit `n`, or no longer.
    pub fn toggle(&mut self, n: usize) {
        if !self.off.remove(&n) {
            self.off.insert(n);
        }
    }

    /// The edits chosen of `len`, by number: what Accept Selected takes.
    pub fn chosen(&self, len: usize) -> Vec<usize> {
        (0..len).filter(|&n| self.is_on(n)).collect()
    }
}

/// Whether this person may accept or dismiss suggestions, in a session
/// as `role` (none: not in one, the project their own); else why not.
///
/// # Errors
///
/// A viewer, or a member of another kind, decides nothing.
pub fn may_decide(role: Option<Role>) -> Result<(), &'static str> {
    match role {
        None | Some(Role::Owner | Role::Editor) => Ok(()),
        Some(Role::Viewer) => Err("Viewers see suggestions but cannot accept or dismiss them"),
        Some(Role::Store | Role::Agent) => {
            Err("Only editors and the owner accept or dismiss suggestions")
        }
    }
}

/// What became of a suggestion, as its card says it; `by` names who
/// decided.
pub fn state_text(suggestion: &Suggestion, by: Option<&str>) -> Option<String> {
    let by = by.map(|by| format!(" by {by}")).unwrap_or_default();
    match &suggestion.state {
        SuggestionState::Pending => None,
        SuggestionState::Accepted(taken) => Some(format!(
            "Accepted{by}: {} of {}",
            taken.len(),
            suggestion.edits.len()
        )),
        SuggestionState::Dismissed(why) if why.is_empty() => Some(format!("Dismissed{by}")),
        SuggestionState::Dismissed(why) => Some(format!("Dismissed{by}: {why}")),
        SuggestionState::Superseded(_) => Some(format!("Superseded{by}")),
    }
}

/// An item of evidence as its row shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRow {
    /// What it is (`Lines 4–6 of push_stream`).
    pub what: String,
    /// What it said when quoted (none for its author's own words, which
    /// are [`Self::what`]).
    pub quote: Option<String>,
    /// Where a click goes.
    pub goes: Option<Goes>,
    /// Whether the quote, and what it says now, are C (lines of a
    /// function's C, a call's line).
    pub c: bool,
    /// Asked again: what it says now (`Ok`) if it no longer says the
    /// quote, or why it cannot be asked (`Err`); none: not asked yet, or
    /// the same.
    pub stale: Option<Result<String, String>>,
}

/// `evidence`'s items as rows, marked stale where `rechecked` (asked
/// again, in the same order) says so; `name` names an address.
pub fn evidence_rows(
    evidence: &Evidence,
    rechecked: Option<&[Rechecked]>,
    name: &dyn Fn(u64) -> String,
) -> Vec<EvidenceRow> {
    evidence
        .items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let (what, goes) = match &item.reference {
                EvidenceRef::Lines {
                    function,
                    assume,
                    lines,
                } => {
                    let first = lines.iter().min().copied().unwrap_or_default();
                    let last = lines.iter().max().copied().unwrap_or_default();
                    let which = if first == last {
                        format!("Line {}", first + 1)
                    } else {
                        format!("Lines {}\u{2013}{}", first + 1, last + 1)
                    };
                    (
                        format!("{which} of {}", name(*function)),
                        Some(Goes::Line {
                            function: *function,
                            view: assume.0,
                            line: usize::try_from(first).unwrap_or_default(),
                        }),
                    )
                }
                EvidenceRef::Verification { function, .. } => (
                    format!("Verification of {}", name(*function)),
                    Some(Goes::Address(*function)),
                ),
                EvidenceRef::Why { function, .. } => (
                    format!("Why a variable of {} is as it is", name(*function)),
                    Some(Goes::Address(*function)),
                ),
                EvidenceRef::Xrefs { to } => (
                    format!("References to {}", name(*to)),
                    Some(Goes::Address(*to)),
                ),
                EvidenceRef::String { address } => (
                    format!("The string at {address:X}"),
                    Some(Goes::Address(*address)),
                ),
                EvidenceRef::Call { site } => {
                    (format!("The call at {site:X}"), Some(Goes::Address(*site)))
                }
                EvidenceRef::Text(text) => (text.clone(), None),
                EvidenceRef::Line {
                    function, address, ..
                } => (
                    format!("The line of {} at {address:X}", name(*function)),
                    Some(Goes::Address(*address)),
                ),
            };
            let stale = rechecked
                .and_then(|r| r.get(i))
                .filter(|r| r.stale)
                .map(|r| match &r.now {
                    Ok(now) => Ok(now.trim().to_owned()),
                    Err(why) => Err(why.clone()),
                });
            let c = match item.reference {
                EvidenceRef::Lines { .. } | EvidenceRef::Call { .. } | EvidenceRef::Line { .. } => {
                    true
                }
                EvidenceRef::Verification { .. }
                | EvidenceRef::Why { .. }
                | EvidenceRef::Xrefs { .. }
                | EvidenceRef::String { .. }
                | EvidenceRef::Text(_) => false,
            };
            EvidenceRow {
                what,
                // A text's quote is the text itself, shown once.
                quote: item
                    .quote
                    .as_ref()
                    .filter(|_| !matches!(item.reference, EvidenceRef::Text(_)))
                    .map(|q| q.trim().to_owned()),
                goes,
                c,
                stale,
            }
        })
        .collect()
}

/// A change as the history lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryLine {
    /// Who made it (a script's or agent's name after its person's).
    pub who: String,
    /// What it did: its label, or for an accepted suggestion "accepted
    /// Bob's suggestion: …".
    pub what: String,
}

/// `name`'s `origin` as the history says it: `Ann`, `Ann's script:x`; an
/// agent that signs its own changes (`own`) by its name alone: `Codex`.
fn as_whom(name: &str, origin: &Origin, own: bool) -> String {
    match origin {
        Origin::Agent | Origin::NamedAgent(_) if own => name.to_owned(),
        Origin::Script(_)
        | Origin::Plugin(_)
        | Origin::Agent
        | Origin::NamedAgent(_)
        | Origin::Signature(_) => format!("{name}'s {origin}"),
        Origin::User
        | Origin::Import(_)
        | Origin::Undo(_)
        | Origin::Redo(_)
        | Origin::Accept(_) => name.to_owned(),
    }
}

/// `entry` as the history lists it, `name` naming identities, `agent`
/// telling an agent's own key (its changes are its own: `Codex`, not
/// "Ann's agent"; its label's `Codex: ` said once, as who).
pub fn history_line(
    entry: &HistoryEntry,
    name: &dyn Fn(PublicKey) -> String,
    agent: &dyn Fn(PublicKey) -> bool,
) -> HistoryLine {
    let who = as_whom(&name(entry.author), &entry.origin, agent(entry.author));
    match &entry.suggested_by {
        Some(by) => {
            let by = as_whom(&name(by.key), &by.origin, agent(by.key));
            let label = entry.label.strip_prefix("Accept: ").unwrap_or(&entry.label);
            HistoryLine {
                what: format!("accepted {by}'s suggestion: {label}"),
                who,
            }
        }
        None => HistoryLine {
            what: entry
                .label
                .strip_prefix(&who)
                .and_then(|rest| rest.strip_prefix(": "))
                .filter(|_| entry.origin == Origin::Agent)
                .unwrap_or(&entry.label)
                .to_owned(),
            who,
        },
    }
}

/// Whether a thread at `anchor` quotes C: a C line, a variable, a type;
/// not a listing's line, nor a function's (its listing's or its C's
/// header, which the anchor does not tell apart).
pub fn c_quote(anchor: &Anchor) -> bool {
    match anchor {
        Anchor::Line { .. } | Anchor::Variable(_) | Anchor::Type(_) => true,
        Anchor::Function(_) | Anchor::Instruction(_) | Anchor::Data(_) | Anchor::Suggestion(_) => {
            false
        }
    }
}

/// The text of `line` of a listing or C line kept as a thread's quote:
/// trimmed, at most the engine's quote length in characters.
pub fn quote_of(line: &str) -> String {
    line.trim()
        .chars()
        .take(binbun_session::talk::MAX_QUOTE)
        .collect()
}

#[cfg(test)]
mod tests {
    use binbun::cfg::FunctionId;
    use binbun_semantics::core::Id as _;
    use binbun_session::journal::{ChainId, ChangeId, Hlc};
    use binbun_session::talk::{Deleted, EvidenceItem, Proposal};

    use super::*;
    use crate::cdoc::tests::made;
    use crate::markdown::{Block, Inline, Style};

    fn key(n: u8) -> PublicKey {
        PublicKey([n; 32])
    }

    fn op(seq: u64, index: u16) -> OpId {
        OpId {
            change: ChangeId {
                chain: ChainId([1; 16]),
                seq,
            },
            index,
        }
    }

    fn author(n: u8, origin: Origin) -> Author {
        Author {
            key: key(n),
            origin,
        }
    }

    fn post(seq: u64, who: u8, origin: Origin, minute: u64, body: &str) -> Post {
        Post {
            id: op(seq, 0),
            thread: op(1, 0),
            reply_to: None,
            author: author(who, origin),
            time: Hlc::new(minute * 60_000, 0),
            body: body.to_owned(),
            edited: None,
            deleted: None,
            mentions: Vec::new(),
            evidence: None,
        }
    }

    fn thread(anchor: Anchor, resolved: bool) -> Thread {
        Thread {
            id: op(u64::from(resolved) + 7, 0),
            anchor,
            quote: "if (fd < 0)".to_owned(),
            opened_by: author(1, Origin::User),
            time: Hlc::new(0, 0),
            resolved,
            resolved_by: None,
            resolved_at: None,
            posts: Vec::new(),
            suggestions: Vec::new(),
        }
    }

    /// A thread at an instruction no C line is made from (folded away)
    /// shows on the next statement, as a bookmark there does; one at the
    /// entry on the signature, none at another function's address or past
    /// the last statement.
    #[test]
    fn c_marks_fall_to_the_next_statement_for_folded_instructions() {
        let doc = made(
            Assumptions::NONE,
            &[
                ("int f(void)", &[]),
                ("{", &[]),
                ("    a = 1;", &[0x10]),
                ("    b = 2;", &[0x18, 0x1c]),
                ("    return b;", &[0x24]),
                ("}", &[]),
            ],
        );
        let at = |address: u64, n: u64| Thread {
            id: op(n, 0),
            ..thread(Anchor::Instruction(address), false)
        };
        let threads = [
            at(0x14, 1),
            at(0x1c, 2),
            at(0x10, 3),
            at(0x0, 4),
            at(0x8, 5),
            at(0x50, 6),
            Thread {
                id: op(7, 0),
                ..thread(Anchor::Function(0), true)
            },
        ];
        let inside = |a: u64| a < 0x40 && a != 0x8;
        let marks: Vec<(usize, Vec<u64>)> = c_marks(&threads, &doc, inside)
            .into_iter()
            .map(|(n, mark)| (n, mark.threads.iter().map(|id| id.change.seq).collect()))
            .collect();
        assert_eq!(
            marks,
            [(0, vec![4, 7]), (2, vec![3]), (3, vec![1, 2])],
            "by line, in the order opened"
        );
    }

    #[test]
    fn posts_group_by_author_and_agent_within_five_minutes_and_removals_say_so() {
        let mut removed = post(4, 2, Origin::User, 3, "rude");
        removed.deleted = Some(Deleted {
            by: key(1),
            origin: Origin::User,
            by_owner: true,
            time: Hlc::new(5 * 60_000, 0),
        });
        removed.body.clear();
        let mut deleted = post(5, 2, Origin::User, 4, "");
        deleted.deleted = Some(Deleted {
            by: key(2),
            origin: Origin::User,
            by_owner: false,
            time: Hlc::new(6 * 60_000, 0),
        });
        let mut edited = post(2, 1, Origin::User, 1, "second");
        edited.edited = Some(Hlc::new(90_000, 0));
        let posts = vec![
            post(1, 1, Origin::User, 0, "first"),
            edited,
            // The same identity's agent is someone else.
            post(3, 1, Origin::Agent, 2, "I checked the callers"),
            removed,
            deleted,
            // Past five minutes: a new header.
            post(6, 2, Origin::User, 10, "later"),
        ];
        let groups = group_posts(&posts, key(1));
        let shape: Vec<(u8, Option<&str>, usize)> = groups
            .iter()
            .map(|g| (g.author.0[0], g.agent.as_deref(), g.posts.len()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (1, None, 2),
                (1, Some("agent"), 1),
                (2, None, 2),
                (2, None, 1)
            ]
        );
        let first = &groups[0];
        assert!(first.posts.iter().all(|p| p.mine));
        assert!(first.posts[1].edited && !first.posts[0].edited);
        // The agent's post is not the person's to edit.
        assert!(!groups[1].posts[0].mine);
        let gone = &groups[2].posts;
        assert_eq!(gone[0].text, PostText::Removed);
        assert_eq!(gone[0].text.shown(), "removed by the owner");
        assert_eq!(gone[1].text.shown(), "deleted");
        assert!(gone.iter().all(|p| p.text.gone() && !p.mine));
    }

    #[test]
    fn a_mention_is_offered_written_in_and_found_on_sending() {
        let people = vec![
            Participant {
                key: key(1),
                agent: None,
                name: "Ann Lee".to_owned(),
            },
            Participant {
                key: key(2),
                agent: None,
                name: "Bob".to_owned(),
            },
            Participant {
                key: key(2),
                agent: Some("agent".to_owned()),
                name: "Bob".to_owned(),
            },
            Participant {
                key: key(3),
                agent: None,
                name: "Abigail".to_owned(),
            },
        ];
        // Typing `@b` at the end: Bob first (starts), then his agent; an
        // `@` inside a word is no mention.
        let text = "why size_t here @b";
        let (range, query) = mention_at(text, text.len()).unwrap();
        assert_eq!((range.clone(), query.as_str()), (16..18, "b"));
        assert_eq!(mention_at("mail@bo", 7), None);
        assert_eq!(mention_at("@bob is", 7), None);
        let offered: Vec<String> = completions(&people, &query)
            .iter()
            .map(|p| p.handle())
            .collect();
        // Those starting with it, then Abigail, who holds a `b`.
        assert_eq!(offered, vec!["Bob", "Bob/agent", "Abigail"]);
        let (written, cursor) = complete(text, range, &people[2]);
        assert_eq!(written, "why size_t here @Bob/agent ");
        assert_eq!(cursor, written.len());
        // A name with a space takes `_`; `@Bob` inside `@Bob/agent` is not
        // Bob.
        let sent = "@Ann_Lee and @Bob/agent, see this; not @Bobby";
        assert_eq!(
            mentions_in(sent, &people),
            vec![people[0].mention(), people[2].mention()]
        );
    }

    #[test]
    fn chat_messages_and_mentions_are_unread_until_the_chat_shows() {
        let mut unread = ChatUnread::default();
        assert_eq!(unread.dot(), None);
        // A message while the chat is hidden: the accent dot; one while it
        // is shown is seen.
        unread.chat(1, false, true);
        assert_eq!(unread.dot(), None);
        unread.chat(2, false, false);
        assert_eq!((unread.dot(), unread.newest()), (Some(Dot::Unread), None));
        // Mentions: red, the newest gone to first.
        unread.chat(3, true, false);
        unread.chat(4, true, false);
        assert_eq!(
            (unread.dot(), unread.newest()),
            (Some(Dot::Mention), Some(4))
        );
        // One the owner removed is not gone to; the message stays unread.
        unread.removed(4);
        unread.removed(3);
        assert_eq!((unread.dot(), unread.newest()), (Some(Dot::Unread), None));
        unread.chat(5, true, false);
        unread.seen();
        assert_eq!((unread.dot(), unread.newest()), (None, None));
    }

    #[test]
    fn the_new_divider_stands_where_unseen_messages_began_until_more_come_or_one_sends() {
        let mut unread = ChatUnread::default();
        // Seen as they come: no divider.
        unread.chat(1, false, true);
        assert_eq!(unread.new_from(), None);
        // Two come unseen: before the first, and still once shown.
        unread.chat(2, false, false);
        unread.chat(3, true, false);
        unread.seen();
        assert_eq!(unread.new_from(), Some(2));
        // More while shown leave it; more unseen move it to the first.
        unread.chat(4, false, true);
        assert_eq!(unread.new_from(), Some(2));
        unread.chat(5, false, false);
        unread.chat(6, false, false);
        assert_eq!(unread.new_from(), Some(5));
        // This person writes: read, the divider gone.
        unread.sent();
        assert_eq!(unread.new_from(), None);
    }

    #[test]
    fn thread_news_and_mentions_are_unread_until_the_thread_shows() {
        let mention = |thread: OpId, post: u64, agent: Option<&str>| Mentioned {
            thread,
            post: op(post, 0),
            by: author(2, Origin::User),
            mention: Mention {
                key: key(1),
                agent: agent.map(str::to_owned),
            },
            body: "@Ann look".to_owned(),
        };
        // Ann is key 1; a thread `n` opened by `by` with posts by `posts`.
        let me = key(1);
        let at = |n: u64, by: u8, posts: &[(u64, u8)]| Thread {
            id: op(n, 0),
            opened_by: author(by, Origin::User),
            posts: posts
                .iter()
                .map(|&(seq, who)| post(seq, who, Origin::User, 0, ""))
                .collect(),
            ..thread(Anchor::Function(0), false)
        };
        let (a, b, c) = (op(1, 0), op(2, 0), op(3, 0));
        let mut unread = ThreadsUnread::default();
        // What is there when first taken is not new, even if told.
        unread.take(&[at(1, 2, &[(10, 2)])], &[a], me, None);
        assert_eq!((unread.dot(), unread.newest()), (None, None));
        // A reply in a thread Ann is not part of: nothing; one she
        // posted in, then a reply by Bob: the accent, gone to.
        unread.take(&[at(1, 2, &[(10, 2), (11, 3)])], &[a], me, None);
        assert_eq!(unread.dot(), None);
        unread.take(&[at(1, 2, &[(10, 2), (11, 3), (12, 1)])], &[a], me, None);
        assert_eq!(unread.dot(), None);
        let replied = at(1, 2, &[(10, 2), (11, 3), (12, 1), (13, 2)]);
        unread.take(std::slice::from_ref(&replied), &[a], me, None);
        assert_eq!(
            (unread.dot(), unread.newest()),
            (Some(Dot::Unread), Some(a))
        );
        // A new thread by another: the newest; one of her own is not news;
        // reading again (nothing told) learns of threads silently.
        let all = [replied, at(2, 3, &[(20, 3)]), at(3, 1, &[(30, 1)])];
        unread.take(&all, &[b, c], me, None);
        assert_eq!(unread.newest(), Some(b));
        let mut more = all.to_vec();
        more.push(at(4, 3, &[(40, 3)]));
        unread.take(&more, &[], me, None);
        assert_eq!(unread.newest(), Some(b));
        assert!(unread.mentioned(&mention(a, 10, None), None));
        assert!(unread.mentioned(&mention(a, 11, None), None));
        // Told twice, counted once; the agent's mention is not the dot's;
        // a mention in the thread shown is seen at once.
        assert!(!unread.mentioned(&mention(a, 11, None), None));
        assert!(!unread.mentioned(&mention(b, 12, Some("agent")), None));
        assert!(!unread.mentioned(&mention(b, 13, None), Some(b)));
        assert!(unread.has(a) && !unread.has(b));
        assert_eq!(unread.of(a), Some(Dot::Mention));
        // The mention first, red, though b is newer news.
        assert_eq!(
            (unread.dot(), unread.newest()),
            (Some(Dot::Mention), Some(a))
        );
        // Thread a shown: its reply and mentions seen; b left (accent).
        unread.take(&all, &[], me, Some(a));
        assert!(!unread.has(a));
        assert_eq!((unread.of(a), unread.of(b)), (None, Some(Dot::Unread)));
        assert_eq!(
            (unread.dot(), unread.newest()),
            (Some(Dot::Unread), Some(b))
        );
        // A reply in the thread shown is seen as it comes.
        let shown = at(1, 2, &[(10, 2), (11, 3), (12, 1), (13, 2), (14, 2)]);
        unread.take(&[shown, all[1].clone()], &[a], me, Some(a));
        assert_eq!(unread.newest(), Some(b));
        unread.seen(b);
        assert_eq!((unread.dot(), unread.newest()), (None, None));
    }

    fn suggestion() -> Suggestion {
        let name = |s: &str| Value::Text(Some(s.to_owned()));
        Suggestion {
            id: op(9, 0),
            author: author(2, Origin::Agent),
            time: Hlc::new(0, 0),
            label: "Name the stream helpers".to_owned(),
            edits: vec![
                Proposal {
                    key: Key::FunctionName(0x1e720),
                    value: name("push_stream"),
                    prev: Vec::new(),
                    now: None,
                    moved: false,
                },
                Proposal {
                    key: Key::Comment(0x1e730),
                    value: name("the stream's head"),
                    prev: Vec::new(),
                    now: Some(name("Ann's note")),
                    moved: true,
                },
                Proposal {
                    key: Key::GlobalName(0x40_0000),
                    value: name("g_streams"),
                    prev: Vec::new(),
                    now: None,
                    moved: false,
                },
            ],
            rationale: "Called with a stream each time".to_owned(),
            evidence: Evidence {
                items: vec![
                    EvidenceItem {
                        reference: EvidenceRef::Lines {
                            function: 0x1e720,
                            assume: binbun_session::journal::talk::AssumeSet(Assumptions::ALL),
                            lines: vec![5, 3, 4],
                        },
                        quote: Some("s->next = p;\n".to_owned()),
                    },
                    EvidenceItem {
                        reference: EvidenceRef::Xrefs { to: 0x1e720 },
                        quote: Some("0x1e800 Call".to_owned()),
                    },
                    EvidenceItem {
                        reference: EvidenceRef::Text("Every caller passes a stream".to_owned()),
                        quote: None,
                    },
                ],
            },
            thread: None,
            supersedes: None,
            state: SuggestionState::Pending,
            decided_by: None,
            decided_at: None,
        }
    }

    /// A thread's row: its first post still shown (on one line), who
    /// posted (each once), how many posts are shown, who wrote last.
    #[test]
    fn a_threads_summary_is_its_first_post_its_people_and_its_last_word() {
        let mut gone = post(1, 3, Origin::User, 0, "");
        gone.deleted = Some(Deleted {
            by: key(3),
            origin: Origin::User,
            by_owner: false,
            time: Hlc::new(60_000, 0),
        });
        let t = Thread {
            posts: vec![
                gone,
                post(
                    2,
                    1,
                    Origin::User,
                    1,
                    "Why does this\n  go through checked_add?",
                ),
                post(3, 2, Origin::Agent, 2, "Only loop_sum calls it"),
                post(4, 1, Origin::User, 3, "Thanks"),
                post(5, 2, Origin::User, 9, "ok"),
            ],
            ..thread(Anchor::Instruction(0x10), false)
        };
        let summary = thread_summary(&t);
        assert_eq!(summary.topic, "Why does this go through checked_add?");
        // Key 2's agent and person are one face; the deleting author none.
        assert_eq!(summary.participants, vec![key(1), key(2)]);
        assert_eq!(summary.posts, 4);
        assert_eq!(
            summary.last,
            Some((
                Who {
                    key: key(2),
                    agent: None
                },
                9 * 60_000
            ))
        );
        // No post shown: what it is about is its quote.
        let empty = thread_summary(&thread(Anchor::Instruction(0x10), false));
        assert_eq!((empty.topic.as_str(), empty.posts), ("if (fd < 0)", 0));
        assert_eq!(empty.last, None);
    }

    /// A thread's timeline: posts grouped, a deletion where the post was
    /// (its time the deletion's), the suggestions made in it where they
    /// were made (waiting: a card; decided: by whom and when), the
    /// resolving when it came; each said in a line.
    #[test]
    fn a_threads_timeline_puts_deletions_suggestions_and_resolving_where_they_came() {
        let mut gone = post(3, 1, Origin::User, 2, "");
        gone.deleted = Some(Deleted {
            by: key(1),
            origin: Origin::User,
            by_owner: false,
            time: Hlc::new(30 * 60_000, 0),
        });
        let mut t = Thread {
            posts: vec![
                post(1, 1, Origin::User, 0, "why?"),
                post(2, 1, Origin::User, 1, "and how?"),
                gone,
                post(4, 1, Origin::User, 3, "again"),
                post(5, 2, Origin::Agent, 6, "see the callers"),
                post(6, 1, Origin::User, 20, "thanks"),
            ],
            ..thread(Anchor::Instruction(0x10), false)
        };
        t.resolved = true;
        t.resolved_by = Some(author(2, Origin::User));
        t.resolved_at = Some(Hlc::new(40 * 60_000, 0));
        let made = |seq: u64, minute: u64, state: SuggestionState| Suggestion {
            id: op(seq, 0),
            time: Hlc::new(minute * 60_000, 0),
            thread: Some(t.id),
            decided_by: (state != SuggestionState::Pending).then(|| author(1, Origin::User)),
            decided_at: (state != SuggestionState::Pending).then(|| Hlc::new(25 * 60_000, 0)),
            state,
            ..suggestion()
        };
        let waiting = made(20, 7, SuggestionState::Pending);
        let dismissed = made(
            21,
            10,
            SuggestionState::Dismissed("the name is used".into()),
        );
        let elsewhere = Suggestion {
            thread: None,
            ..made(22, 8, SuggestionState::Pending)
        };
        let moments = timeline(&t, &[dismissed.clone(), waiting.clone(), elsewhere], key(1));
        let shape: Vec<String> = moments
            .iter()
            .map(|m| match m {
                Moment::Posts(g) => format!("posts {} x{}", g.author.0[0], g.posts.len()),
                Moment::Gone { time, removed, .. } => format!("gone {time} {removed}"),
                Moment::Pending(id) => format!("pending {}", id.change.seq),
                Moment::Decided { id, by } => format!(
                    "decided {} {:?}",
                    id.change.seq,
                    by.as_ref().map(|(w, at)| (w.key.0[0], *at))
                ),
                Moment::Resolved { resolved, by, time } => {
                    format!("resolved {resolved} {} {time}", by.key.0[0])
                }
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                "posts 1 x2".to_owned(),
                format!("gone {} false", 30 * 60_000),
                // Parted from the posts before it by the deletion.
                "posts 1 x1".to_owned(),
                "posts 2 x1".to_owned(),
                "pending 20".to_owned(),
                format!("decided 21 Some((1, {}))", 25 * 60_000),
                "posts 1 x1".to_owned(),
                format!("resolved true 2 {}", 40 * 60_000),
            ]
        );
        assert!(matches!(&moments[0], Moment::Posts(g) if g.posts.iter().all(|p| p.mine)));
        // What each line says.
        assert_eq!(gone_text(YOU, YOU, false), "You deleted a post");
        assert_eq!(gone_text("Ann", YOU, true), "Ann removed your post");
        assert_eq!(gone_text(YOU, "Bob", true), "You removed Bob's post");
        assert_eq!(
            decision_text(&dismissed, YOU),
            Some((
                "You dismissed \u{201c}Name the stream helpers\u{201d}".to_owned(),
                Some("the name is used".to_owned())
            ))
        );
        let some = made(23, 11, SuggestionState::Accepted(vec![0, 2]));
        assert_eq!(
            decision_text(&some, "Ann").map(|(line, _)| line),
            Some("Ann accepted 2 of 3 edits of \u{201c}Name the stream helpers\u{201d}".to_owned())
        );
        assert_eq!(decision_text(&waiting, YOU), None);
        assert_eq!(resolved_text("Bob", true), "Bob resolved the thread");
        assert_eq!(resolved_text(YOU, false), "You reopened the thread");
    }

    /// Mentions are marked as written, the longest handle where two
    /// start at one `@`; this person's written `@You`.
    #[test]
    fn a_posts_mentions_are_marked_and_this_persons_reads_you() {
        let people = [
            MentionOf {
                handles: vec!["ketchup".to_owned()],
                me: true,
            },
            MentionOf {
                handles: vec!["Codex/agent".to_owned(), "Codex".to_owned()],
                me: false,
            },
        ];
        let marked = mark_mentions("@ketchup agreed with @Codex, and @Codex/agent too", &people);
        assert_eq!(marked.text, "@You agreed with @Codex, and @Codex/agent too");
        let spans: Vec<(&str, bool)> = marked
            .mentions
            .iter()
            .map(|(range, me)| (&marked.text[range.clone()], *me))
            .collect();
        assert_eq!(
            spans,
            vec![("@You", true), ("@Codex", false), ("@Codex/agent", false)]
        );
        // Not a mention inside a word or a longer handle.
        let plain = mark_mentions("mail@ketchup and @ketchupish", &people);
        assert_eq!(plain.text, "mail@ketchup and @ketchupish");
        assert_eq!(plain.mentions, Vec::<(Range<usize>, bool)>::new());
        // As Markdown: marked in its text but not in code, this person's
        // `@You` wherever it is.
        let post = post_text(
            "@Codex see `a @ketchup b`:\n\n- ask @ketchup\n- `x` @Codex/agent\n\n```\n@ketchup\n```",
            &people,
        );
        let [Block::Text(first), Block::List(list), Block::Code(code)] = post.doc.blocks.as_slice()
        else {
            panic!("blocks: {:?}", post.doc);
        };
        let marked = |inline: &Inline| -> Vec<(String, bool)> {
            inline
                .spans
                .iter()
                .filter_map(|span| {
                    let Style::Mark(n) = span.style else {
                        return None;
                    };
                    Some((
                        inline.text.get(span.range.clone())?.to_owned(),
                        *post.me.get(n)?,
                    ))
                })
                .collect()
        };
        assert_eq!(first.text, "@Codex see a @ketchup b:");
        assert_eq!(marked(first), [("@Codex".to_owned(), false)]);
        assert_eq!(code.body.text, "@ketchup");
        assert_eq!(marked(&code.body), Vec::<(String, bool)>::new());
        let items: Vec<(String, Vec<(String, bool)>)> = list
            .items
            .iter()
            .filter_map(|item| {
                let Block::Text(inline) = item.blocks.first()? else {
                    return None;
                };
                Some((inline.text.clone(), marked(inline)))
            })
            .collect();
        assert_eq!(
            items,
            [
                ("ask @You".to_owned(), vec![("@You".to_owned(), true)]),
                (
                    "x @Codex/agent".to_owned(),
                    vec![("@Codex/agent".to_owned(), false)]
                ),
            ]
        );
        // The completion's meta: an agent, a member's role, online.
        assert_eq!(participant_meta(true, None, true), "agent \u{b7} online");
        assert_eq!(participant_meta(false, Some(Role::Editor), false), "editor");
        assert_eq!(participant_meta(false, None, false), "");
    }

    #[test]
    fn a_suggestions_rows_say_now_against_proposed_and_only_the_chosen_are_taken() {
        let s = suggestion();
        let engine =
            |key: &Key| matches!(key, Key::FunctionName(_)).then(|| "sub_1E720".to_owned());
        let place = |address: u64| match address {
            0x1e720 => "push_stream".to_owned(),
            0x1e730 => "push_stream+10".to_owned(),
            _ => format!("{address:X}"),
        };
        let names = Names {
            engine: &engine,
            place: &place,
        };
        let rows = edit_rows(&s, &names);
        let what: Vec<&str> = rows.iter().map(|r| r.what.as_str()).collect();
        assert_eq!(
            what,
            vec!["Function", "Comment at push_stream+10", "Global"]
        );
        let shown: Vec<(Option<&str>, &str, bool)> = rows
            .iter()
            .map(|r| (r.now.as_deref(), r.proposed.as_str(), r.moved))
            .collect();
        assert_eq!(
            shown,
            vec![
                (Some("sub_1E720"), "push_stream", false),
                (Some("Ann's note"), "the stream's head", true),
                (Some("(none)"), "g_streams", false),
            ]
        );
        // Accepted: the edit taken shows its value alone, nothing moved.
        let mut taken = s.clone();
        taken.state = SuggestionState::Accepted(vec![0]);
        taken.edits[0].now = Some(taken.edits[0].value.clone());
        taken.edits[0].moved = true;
        let rows_taken = edit_rows(&taken, &names);
        assert_eq!(rows_taken[0].now, None);
        assert!(rows_taken.iter().all(|r| !r.moved));
        assert_eq!(rows[0].address, Some(0x1e720));
        let mut chosen = Chosen::default();
        assert_eq!(chosen.chosen(rows.len()), vec![0, 1, 2]);
        chosen.toggle(1);
        assert!(!chosen.is_on(1));
        assert_eq!(chosen.chosen(rows.len()), vec![0, 2]);
        chosen.toggle(0);
        chosen.toggle(2);
        // None chosen: nothing to accept (the engine would take all).
        assert_eq!(chosen.chosen(rows.len()), Vec::<usize>::new());
        chosen.toggle(1);
        assert_eq!(chosen.chosen(rows.len()), vec![1]);
        // Viewers see but do not decide; alone, the project is one's own.
        assert!(may_decide(None).is_ok());
        assert!(may_decide(Some(Role::Editor)).is_ok());
        assert!(may_decide(Some(Role::Viewer)).is_err());
        let mut accepted = s.clone();
        accepted.state = SuggestionState::Accepted(vec![0, 2]);
        assert_eq!(
            state_text(&accepted, Some("Ann")).as_deref(),
            Some("Accepted by Ann: 2 of 3")
        );
        assert_eq!(state_text(&s, None), None);
    }

    #[test]
    fn evidence_goes_where_it_cites_and_stale_items_say_what_they_say_now() {
        let s = suggestion();
        let name = |a: u64| format!("f_{a:X}");
        let fresh = evidence_rows(&s.evidence, None, &name);
        assert_eq!(fresh[0].what, "Lines 4\u{2013}6 of f_1E720");
        assert_eq!(
            fresh[0].goes,
            Some(Goes::Line {
                function: 0x1e720,
                view: Assumptions::ALL,
                line: 3
            })
        );
        assert_eq!(fresh[1].goes, Some(Goes::Address(0x1e720)));
        assert_eq!(fresh[2].goes, None);
        assert!(fresh.iter().all(|r| r.stale.is_none()));
        let rechecked: Vec<Rechecked> = s
            .evidence
            .items
            .iter()
            .zip([
                (Ok("s->next = q;\n".to_owned()), true),
                (Ok("0x1e800 Call".to_owned()), false),
                (Ok("Every caller passes a stream".to_owned()), false),
            ])
            .map(|(item, (now, stale))| Rechecked {
                item: item.clone(),
                now,
                stale,
            })
            .collect();
        let rows = evidence_rows(&s.evidence, Some(&rechecked), &name);
        assert_eq!(rows[0].stale, Some(Ok("s->next = q;".to_owned())));
        assert_eq!(rows[0].quote.as_deref(), Some("s->next = p;"));
        assert_eq!(rows[1].stale, None);
        // C lines are C; references are not.
        assert!(rows[0].c && !rows[1].c);
    }

    #[test]
    fn a_thread_shows_where_it_is_or_its_quote_when_detached_and_marks_its_lines() {
        let name = |a: u64| format!("f_{a:X}");
        let line = thread(
            Anchor::Line {
                function: 0x100,
                assume: binbun_session::journal::talk::AssumeSet(Assumptions::ALL),
                address: 0x108,
            },
            false,
        );
        let here = Located::Line {
            function: FunctionId::from_raw(3),
            assume: Assumptions::ALL,
            line: Some(4),
        };
        let shown = anchor_shown(&line, &here, &name);
        assert_eq!(shown.text, "f_100 \u{b7} line 5");
        assert!(!shown.detached);
        assert_eq!(
            shown.goes,
            Some(Goes::Line {
                function: 0x100,
                view: Assumptions::ALL,
                line: 4
            })
        );
        let gone = anchor_shown(&line, &Located::Detached, &name);
        assert_eq!(
            gone,
            AnchorShown {
                text: "if (fd < 0)".to_owned(),
                detached: true,
                goes: None
            }
        );
        // The listing marks the line's instruction.
        let resolved = thread(Anchor::Instruction(0x108), true);
        let other = thread(Anchor::Data(0x2000), true);
        let marks = listing_marks(&[line, resolved, other]);
        assert_eq!(marks[&0x108].threads, [op(7, 0), op(8, 0)]);
        assert_eq!(marks[&0x2000].threads, [op(8, 0)]);
    }

    fn finding_on(thread: OpId, n: u64, status: binbun_session::talk::FindingStatus) -> Finding {
        Finding {
            id: op(n, 1),
            thread,
            author: author(3, Origin::User),
            time: Hlc::new(0, 0),
            kind: binbun_session::talk::FindingKind::Claim,
            title: "claim".to_owned(),
            severity: None,
            status,
            status_by: None,
            evidence: Evidence::default(),
            activity: Vec::new(),
        }
    }

    /// A line with a finding and a thread shows both: the more urgent as
    /// the mark, the other as its dot (the thread no longer hidden behind
    /// the finding); the card lists the findings, then the threads.
    #[test]
    fn a_lines_mark_shows_the_more_urgent_of_its_finding_and_thread_and_dots_the_other() {
        use binbun_session::talk::FindingStatus as S;
        let at = |n: u64, resolved: bool| Thread {
            id: op(n, 0),
            ..thread(Anchor::Instruction(0x10), resolved)
        };
        let threads = [at(1, false), at(2, false), at(3, true)];
        let findings = [
            finding_on(op(1, 0), 11, S::Confirmed),
            finding_on(op(4, 0), 14, S::Open),
        ];
        let mark = |ids: &[u64], unread: &[u64]| {
            let mark = Mark {
                threads: ids.iter().map(|&n| op(n, 0)).collect(),
            };
            line_mark(&mark, &threads, &findings, |t| {
                unread.contains(&t.change.seq)
            })
        };
        // A confirmed finding and an open thread: the thread, the
        // finding's dot.
        let both = mark(&[1, 2], &[]).expect("marked");
        assert_eq!(both.glyph, Glyph::Thread(Bubble::Read));
        assert_eq!(both.dot, Some(Glyph::Finding(Tone::Confirmed)));
        assert_eq!(
            both.items,
            [
                (
                    LineItem::Finding(op(11, 1)),
                    Glyph::Finding(Tone::Confirmed)
                ),
                (LineItem::Thread(op(2, 0)), Glyph::Thread(Bubble::Read)),
            ]
        );
        assert_eq!(both.first(), Some(LineItem::Thread(op(2, 0))));
        assert_eq!(both.thread(), Some(op(2, 0)));
        // An open finding comes before a thread seen, after one unread.
        let open = mark(&[2, 4], &[]).expect("marked");
        assert_eq!(open.glyph, Glyph::Finding(Tone::Open));
        assert_eq!(open.dot, Some(Glyph::Thread(Bubble::Read)));
        assert_eq!(open.first(), Some(LineItem::Finding(op(14, 1))));
        let unread = mark(&[2, 4], &[2]).expect("marked");
        assert_eq!(unread.glyph, Glyph::Thread(Bubble::Unread));
        assert_eq!(unread.dot, Some(Glyph::Finding(Tone::Open)));
        // Among threads, the open one first though opened later; a
        // resolved one alone muted, without a dot.
        let threads_only = mark(&[3, 2], &[]).expect("marked");
        assert_eq!(threads_only.glyph, Glyph::Thread(Bubble::Read));
        assert_eq!(threads_only.dot, None);
        assert_eq!(threads_only.items[0].0, LineItem::Thread(op(2, 0)));
        assert_eq!(
            mark(&[3], &[]).map(|m| m.glyph),
            Some(Glyph::Thread(Bubble::Resolved))
        );
        // A finding alone: no thread for Reply.
        let alone = mark(&[4], &[]).expect("marked");
        assert_eq!((alone.dot, alone.thread()), (None, None));
        assert_eq!(mark(&[9], &[]), None, "no thread known");
    }

    #[test]
    fn the_cursor_lines_hint_counts_posts_names_the_last_word_and_the_findings() {
        use binbun_session::talk::FindingStatus as S;
        let mut early = Thread {
            id: op(1, 0),
            ..thread(Anchor::Instruction(0x10), false)
        };
        early.posts = vec![
            post(10, 1, Origin::User, 1, "why"),
            post(11, 2, Origin::User, 30, "because"),
        ];
        let mut late = Thread {
            id: op(2, 0),
            ..thread(Anchor::Instruction(0x10), false)
        };
        late.posts = vec![post(12, 3, Origin::User, 20, "and")];
        late.posts.push(Post {
            deleted: Some(Deleted {
                by: key(3),
                origin: Origin::User,
                by_owner: false,
                time: Hlc::new(0, 0),
            }),
            ..post(13, 3, Origin::User, 40, "gone")
        });
        let threads = [early, late];
        let findings = [finding_on(op(5, 0), 15, S::Open)];
        let mark = Mark {
            threads: vec![op(1, 0), op(2, 0), op(5, 0)],
        };
        let lined = line_mark(&mark, &threads, &findings, |_| false).expect("marked");
        let hint = line_hint(&lined, &threads);
        let name = |k: PublicKey| format!("p{}", k.0[0]);
        let clock = |ms: u64| format!("m{}", ms / 60_000);
        // The deleted post neither counts nor is the last word.
        assert_eq!(hint.text(name, clock), "3 \u{b7} p2, m30 \u{b7} 1 finding");
        let none = Mark {
            threads: vec![op(5, 0)],
        };
        let found = line_mark(&none, &threads, &findings, |_| false).expect("marked");
        let hint = line_hint(&found, &threads);
        assert_eq!(
            (hint.threads, hint.text(name, clock).as_str()),
            (0, "1 finding")
        );
    }

    #[test]
    fn a_threads_card_line_says_its_posts_the_last_word_its_suggestions_and_resolving() {
        let mut t = thread(Anchor::Instruction(0x10), false);
        t.posts = vec![post(10, 1, Origin::User, 1, "why")];
        let name = |k: PublicKey| format!("p{}", k.0[0]);
        let clock = |ms: u64| format!("m{}", ms / 60_000);
        assert_eq!(card_meta(&t, name, clock), "1 post \u{b7} last p1 m1");
        t.posts.push(post(11, 2, Origin::User, 5, "because"));
        t.suggestions = vec![op(20, 0)];
        t.resolved = true;
        assert_eq!(
            card_meta(&t, name, clock),
            "2 posts \u{b7} last p2 m5 \u{b7} 1 suggestion \u{b7} resolved"
        );
    }

    #[test]
    fn history_says_who_accepted_whose_suggestion() {
        let name = |k: PublicKey| {
            match k.0[0] {
                1 => "Ann",
                3 => "Codex",
                _ => "Bob",
            }
            .to_owned()
        };
        // Key 3 is an agent's own (its install signs for it).
        let agent = |k: PublicKey| k == key(3);
        let by_whom =
            |author: PublicKey, origin: Origin, by: Option<Author>, label: &str| HistoryEntry {
                id: op(1, 0).change,
                author,
                origin,
                label: label.to_owned(),
                time: Hlc::new(0, 0),
                edits: 1,
                program: 1,
                mine: true,
                suggested_by: by,
            };
        let entry =
            |origin: Origin, by: Option<Author>, label: &str| by_whom(key(1), origin, by, label);
        let accepted = entry(
            Origin::Accept(op(9, 0)),
            Some(author(2, Origin::Agent)),
            "Accept: Name the stream helpers",
        );
        assert_eq!(
            history_line(&accepted, &name, &agent),
            HistoryLine {
                who: "Ann".to_owned(),
                what: "accepted Bob's agent's suggestion: Name the stream helpers".to_owned(),
            }
        );
        let renamed = entry(Origin::Script("helper".to_owned()), None, "Rename");
        let line = history_line(&renamed, &name, &agent);
        assert_eq!(
            (line.who.as_str(), line.what.as_str()),
            ("Ann's script:helper", "Rename")
        );
        // An agent's own change is its own, by its name; so is its
        // suggestion accepted.
        let codex = by_whom(key(3), Origin::Agent, None, "Codex: Rename helpers of main");
        assert_eq!(
            history_line(&codex, &name, &agent),
            HistoryLine {
                who: "Codex".to_owned(),
                what: "Rename helpers of main".to_owned(),
            }
        );
        let taken = entry(
            Origin::Accept(op(9, 0)),
            Some(author(3, Origin::Agent)),
            "Accept: Name the stream helpers",
        );
        assert_eq!(
            history_line(&taken, &name, &agent).what,
            "accepted Codex's suggestion: Name the stream helpers"
        );
        assert_eq!(quote_of("   x = 1;   "), "x = 1;");
    }
}

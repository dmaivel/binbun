//! Conversation in the window: the threads panel in the right dock,
//! threads and findings in the code, a thread started on the cursor's
//! line, the mentions' badge.
//!
//! - **In the code**: the mark column of the C and the listing, a line's
//!   mark the more urgent of its threads and findings (a thread's bubble:
//!   the accent while unread, muted once seen, the placeholder's resolved;
//!   a finding's status icon), a dot in the other's colour where it has
//!   both; the cursor line's hint at its end (`8 · Claude, 20:08 · 1
//!   finding`). Pointed at, the mark opens its hover card: a block per
//!   item (a finding's status, title and line; a thread's first post, who
//!   is in it and its line), Reply (`R`) and Open Thread; a click on the
//!   mark opens what it shows.
//! - **Starting a thread** (Start Thread, `Ctrl+K C`, the code's context
//!   menu): on the cursor's line of the listing, the graph or the C,
//!   anchored as the engine anchors (a listing line by its instruction or
//!   data item, a C line by the first instruction it was made from), the
//!   line's text kept as its quote: a popover under the line (kept lit)
//!   with the box for its first post; Enter makes the thread with it and
//!   opens it in the panel, Escape leaves it.
//! - **The threads panel** (`Ctrl+K D`): the function's threads or all
//!   (a segmented control with their counts, `+` starting one on the
//!   cursor's line), in sections: the suggestions waiting for you, the
//!   open threads, the resolved ones (folded), the detached ones by their
//!   quotes (findings' threads are the Review's: opening one opens its
//!   finding). A thread's row: what it is about (its first post, bold
//!   while unread), who is in it, where, how many posts, who wrote last
//!   and when; a dot for what is unread (red for a mention).
//! - **A thread**: where it is (a click goes there), the line it is about,
//!   its timeline: posts grouped by author as the chat groups messages
//!   (their mentions marked, this person's as `@You`; what a post cites
//!   folded to a line), a deleted post as a line, the suggestions made in
//!   it where they were made (waiting: the card; decided: who did what
//!   when, and why), its resolving; the reply box pinned under it (Enter
//!   sends, Shift+Enter breaks the line; `@` offers the participants in a
//!   menu over it), each post's menu (Edit and Delete one's own; the
//!   owner's Remove on anyone's), Resolve and Reopen.
//! - **A suggestion's card**: who (an agent marked), what, why; each
//!   proposed edit with a checkbox, what its key shows now against the
//!   proposal and whether it moved since; the evidence, folded (a click
//!   goes to what it cites), asked again as it unfolds and marked where it
//!   no longer says what was quoted; Accept (the edits chosen, one undo
//!   step) and Dismiss with a reason. Viewers see it, the buttons off, why
//!   in their tooltips. One made in no thread opens on its own.
//! - **Unread**: the status bar's threads button's dot, the accent for
//!   new threads and replies in threads one is part of, red for a mention;
//!   a click opens the newest mention's thread, else the newest unread
//!   one. A thread's are seen once it shows in the panel.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use binbun_gui_view::collab::{avatar_rgb, local_clock, local_full, shown_name};
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::findings::{self, status_shown};
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::{LineKind, Role as TokenRole};
use binbun_gui_view::session::Session;
use binbun_gui_view::talk::{
    AnchorShown, Bubble, Chosen, Dot, EvidenceRow, Glyph, Goes, LineItem, LineMark, Mark,
    MentionOf, Moment, Names, Participant, PostGroup, PostLine, ThreadsUnread, YOU, anchor_shown,
    c_marks, card_meta, complete, completions, decision_text, edit_rows, evidence_rows, gone_text,
    line_hint, line_mark, mark_mentions, may_decide, mention_at, mentions_in, participant_meta,
    quote_of, resolved_text, state_text, thread_summary, timeline,
};
use binbun_gui_view::{FunctionId, View};
use binbun_session::journal::{Key, OpId, PublicKey};
use binbun_session::talk::{
    Anchor, Evidence, Finding, Mention, Mentioned, Say, Suggestion, SuggestionState, Talked, Thread,
};
use binbun_session::{Located, Rechecked};
use gpui_kit::assets::IconName;
use gpui_kit::base::{TextSelection, Textarea};
use gpui_kit::component::input::{Input, InputEvent, InputState, TextareaState};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, ClickEvent, ClipboardItem, Context, Div, ElementId, Entity, Focusable,
    FontWeight, HighlightStyle, Hsla, KeyDownEvent, Keystroke, MouseButton, MouseDownEvent, Pixels,
    Point, SharedString, Stateful, StyledText, Subscription, Task, Window, anchored, deferred, div,
    point, px,
};
use jiff::tz::TimeZone;

use crate::collab_net::default_name;
use crate::context_menu::OwnItem;
use crate::findings_view::status_of;
use crate::icons::icon;
use crate::right_dock::Panel;
use crate::selectable_text::SelectableText;
use crate::start_page::unix_now;
use crate::theme::{hsla, solid, with_alpha};
use crate::ui::avatar;
use crate::ui::breakpoint::COLUMN as DEBUG_COLUMN;
use crate::ui::button::Kind;
use crate::ui::code_mark::COLUMN;
use crate::ui::popover::Dismiss;
use crate::ui::scale::{
    AVATAR_GAP, CODE_CARD, GROUP_GAP, ICON_GAP, ICON_SMALL, INSET, RADIUS, ROW_INSIDE, ROW_OUTSIDE,
    SMALL, SMALL_LINE, STACK_GAP, UNDER_TITLE, face, space,
};
use crate::ui::status::{Dot as StatusDot, Status};
use crate::ui::tag::Tone;
use crate::workspace::{ICON, ICON_BUTTON, TOOLBAR_PAD, TabKind, Workspace, f};

/// The right dock's width while the threads or the review are in it.
pub const DOCK_WIDTH: f32 = 380.0;

/// The alpha of the accent's wash under a mention of this person (in the
/// threads and the chat).
pub(crate) const MENTION_WASH: u8 = 0x30;

/// The width of a popover in the code: a mark's hover card, Start
/// Thread's.
const CODE_POPOVER: f32 = 372.0;

/// How long the pointer may be off a mark and its hover card before the
/// card closes (time to cross from one to the other).
const CARD_GRACE: Duration = Duration::from_millis(250);

/// A thread being started: where, its quote, its title, the popover's
/// place.
#[derive(Clone, Debug)]
pub struct Composing {
    /// What it is about.
    pub anchor: Anchor,
    /// The line's text.
    pub quote: String,
    /// Where, as its title says it.
    pub title: String,
    /// The pane it was started in.
    pub pane: PaneId,
    /// Its line there (the listing's or the C's, from 0), the popover
    /// under it; none in the graph (the popover at the pane's top).
    pub row: Option<u64>,
    /// Why making it was refused.
    pub error: Option<String>,
}

/// A mark's hover card in the code: its line's items.
#[derive(Clone, Debug)]
pub(crate) struct MarkCard {
    /// The mark's pane and line.
    at: (PaneId, usize),
    /// What the line is about.
    mark: LineMark,
    /// The mark's row: its top left in the window, and its height.
    row: (Point<Pixels>, f32),
}

/// The `@` completion open under a message box (the threads' reply box,
/// the chat's).
#[derive(Clone, Debug)]
pub(crate) struct Completion {
    /// The bytes of the mention being typed.
    range: std::ops::Range<usize>,
    /// Who it may mean.
    offered: Vec<Participant>,
    /// The one Enter or Tab takes.
    selected: usize,
}

impl Completion {
    /// The completion offered for the mention typed before byte `cursor`
    /// of `text`, among `people`, if any.
    pub(crate) fn offer(text: &str, cursor: usize, people: &[Participant]) -> Option<Self> {
        mention_at(text, cursor).and_then(|(range, query)| {
            let offered: Vec<Participant> =
                completions(people, &query).into_iter().cloned().collect();
            (!offered.is_empty()).then_some(Self {
                range,
                offered,
                selected: 0,
            })
        })
    }

    /// Key `key` (unmodified) while `completion` is open over `input`: Up
    /// and Down move, Enter and Tab write the one chosen in, Escape
    /// closes. Whether it took the key.
    pub(crate) fn key(
        completion: &mut Option<Self>,
        key: &str,
        input: &Entity<TextareaState>,
        window: &mut Window,
        cx: &mut App,
    ) -> bool {
        let Some(open) = completion else {
            return false;
        };
        let len = open.offered.len();
        match key {
            "up" => open.selected = (open.selected + len - 1) % len.max(1),
            "down" => open.selected = (open.selected + 1) % len.max(1),
            "escape" => *completion = None,
            "enter" | "tab" => {
                let Some(who) = open.offered.get(open.selected).cloned() else {
                    return false;
                };
                let range = open.range.clone();
                *completion = None;
                let text = input.read(cx).value().to_string();
                let (written, cursor) = complete(&text, range, &who);
                input.update(cx, |s, cx| {
                    s.set_value(written, window, cx);
                    s.set_selected_range(cursor..cursor, cx);
                });
            }
            _ => return false,
        }
        true
    }

    /// Row `i` of `completion`, open over `input`, pressed: written in as
    /// Enter writes the one selected.
    pub(crate) fn pick(
        completion: &mut Option<Self>,
        i: usize,
        input: &Entity<TextareaState>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(open) = completion {
            open.selected = i;
        }
        Self::key(completion, "enter", input, window, cx);
    }
}

/// What a press on row `i` of an `@` completion does: its message box's
/// [`Completion::pick`].
pub(crate) type Pick = fn(&mut Workspace, usize, &mut Window, &mut Context<Workspace>);

/// The `@` button of a message box: an `@` typed at its cursor (after a
/// space), which offers the participants.
pub(crate) fn type_mention(input: &Entity<TextareaState>, window: &mut Window, cx: &mut App) {
    input.update(cx, |s, cx| {
        let spaced = s
            .value()
            .get(..s.cursor())
            .and_then(|before| before.chars().next_back())
            .is_some_and(|c| !c.is_whitespace());
        s.insert(if spaced { " @" } else { "@" }, window, cx);
        s.focus(window, cx);
    });
}

/// The conversation's state of the window.
#[derive(Default)]
pub struct ThreadsUi {
    /// Every thread, as of the last event.
    pub all: Vec<Thread>,
    /// Every suggestion, as of the last event.
    pub suggestions: Vec<Suggestion>,
    /// What is not seen of the threads (the threads button's dot).
    pub unread: ThreadsUnread,
    /// The thread open in the panel.
    pub open: Option<OpId>,
    /// The suggestion whose card is open on its own (one made in no
    /// thread).
    pub card: Option<OpId>,
    /// All threads, else the function's at the cursor.
    pub every: bool,
    /// Whether the list's Resolved section is unfolded.
    resolved_open: bool,
    /// A thread being started.
    pub composing: Option<Composing>,
    /// The reply box.
    reply: Option<Entity<TextareaState>>,
    /// A post being edited, and its box.
    editing: Option<(OpId, Entity<TextareaState>)>,
    /// The suggestion whose dismissal's reason is asked, and its box.
    reason: Option<(OpId, Entity<InputState>)>,
    completion: Option<Completion>,
    /// Start Thread's box, and its `@` completion.
    start: Option<Entity<TextareaState>>,
    start_completion: Option<Completion>,
    /// A mark's hover card, open.
    mark_card: Option<MarkCard>,
    /// The mark the pointer is on (its pane and line), and whether it is
    /// on the hover card.
    pointed: Option<(PaneId, usize)>,
    on_card: bool,
    /// The hover card opening or closing, after its delay.
    mark_task: Option<Task<()>>,
    /// The evidence unfolded, by the suggestion or post citing it.
    unfolded: HashSet<OpId>,
    /// Each card's evidence asked again, by suggestion.
    pub rechecked: HashMap<OpId, Arc<[Rechecked]>>,
    /// Each card's edits chosen.
    chosen: HashMap<OpId, Chosen>,
    subs: Vec<Subscription>,
    /// Why the last write was refused.
    pub error: Option<String>,
}

impl std::fmt::Debug for ThreadsUi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadsUi")
            .field("open", &self.open)
            .field("card", &self.card)
            .finish_non_exhaustive()
    }
}

/// Where a click on an anchor goes, through the C of a function kept.
fn line_address(session: &Session, entry: u64, view: View, line: usize) -> Option<u64> {
    let id: FunctionId = session.database()?.function_at(entry)?;
    session
        .document(id, view)?
        .lines
        .get(line)?
        .addresses
        .first()
        .copied()
}

impl Workspace {
    /// The conversation commands; whether `command` was one.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "three of the registry's commands; `run` the rest"
    )]
    pub fn talk_command(
        &mut self,
        command: Command,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        match command {
            Command::Threads => self.toggle_panel(Panel::Threads),
            Command::Review => self.toggle_panel(Panel::Review),
            Command::StartThread => self.start_thread(window, cx),
            _ => return false,
        }
        cx.notify();
        true
    }

    /// The thread shown in the panel, else the thread of the finding the
    /// Review shows, if any.
    fn thread_shown(&self) -> Option<OpId> {
        self.panel_shown(Panel::Threads)
            .then_some(self.threads.open)
            .flatten()
            .or_else(|| self.finding_thread_shown())
    }

    /// The threads, suggestions and the review's changes taken again from
    /// the session (its functions too: the binary may be analysed anew).
    pub fn refresh_talk(&mut self) {
        self.take_talk(&[]);
        self.review.facts.clear();
        self.review_history();
    }

    /// Conversation came: taken again, what is new in `talked`'s threads
    /// unread.
    pub fn on_talked(&mut self, talked: &Talked) {
        self.take_talk(&talked.threads);
    }

    /// The threads, suggestions and findings taken again from the session,
    /// `talked` the threads with something new.
    fn take_talk(&mut self, talked: &[OpId]) {
        self.take_findings();
        let Some(session) = &self.session else {
            self.threads.all.clear();
            self.threads.suggestions.clear();
            self.threads.unread = ThreadsUnread::default();
            return;
        };
        self.threads.all = session.threads();
        self.threads.suggestions = session.suggestions();
        let me = session.identity();
        let open = self.thread_shown();
        self.threads
            .unread
            .take(&self.threads.all, talked, me, open);
    }

    /// A post mentions this person: unread until its thread shows (at
    /// once, if it is the one shown); said in the status bar.
    pub fn on_mentioned(&mut self, mentioned: &Mentioned) {
        let open = self.thread_shown();
        if self.threads.unread.mentioned(mentioned, open) {
            let who = self.talk_name(mentioned.by.key);
            self.collab.notice = Some((format!("{who} mentioned you"), Instant::now()));
        }
    }

    /// Whether the threads panel's reply or edit box has the focus.
    fn typing_talk(&self, window: &Window, cx: &Context<Self>) -> bool {
        let focused =
            |input: &Entity<TextareaState>| input.read(cx).focus_handle(cx).is_focused(window);
        self.threads.reply.as_ref().is_some_and(focused) || self.editing_post(window, cx)
    }

    /// Whether a post's edit box (the threads panel's, a finding's) has
    /// the focus.
    pub(crate) fn editing_post(&self, window: &Window, cx: &Context<Self>) -> bool {
        self.threads
            .editing
            .as_ref()
            .is_some_and(|(_, input)| input.read(cx).focus_handle(cx).is_focused(window))
    }

    /// Who `key` is, as the conversation names them: this person by the
    /// name they share as (else You), the others as the session does.
    pub fn talk_name(&self, key: PublicKey) -> String {
        let me = self.session.as_ref().map(Session::identity);
        if me == Some(key) {
            let name = self.collab.my_name();
            return if name.is_empty() { "You" } else { name }.to_owned();
        }
        self.person_name(key)
    }

    /// Who `key` is in a thread's headers and lines: [`YOU`] for this
    /// person (as a mention of them reads), the others by
    /// [`Self::talk_name`].
    pub(crate) fn header_name(&self, key: PublicKey) -> String {
        if self.session.as_ref().map(Session::identity) == Some(key) {
            YOU.to_owned()
        } else {
            self.talk_name(key)
        }
    }

    /// How a post's text may write the mentions `mentions`: each by its
    /// handle (an agent's with and without its `/agent`), this person by
    /// the name they share as and the one they would.
    fn mentioned(&self, mentions: &[Mention]) -> Vec<MentionOf> {
        let me = self.session.as_ref().map(Session::identity);
        mentions
            .iter()
            .map(|mention| {
                let mine = Some(mention.key) == me && mention.agent.is_none();
                let names = if mine {
                    let shared = self.collab.my_name();
                    let default = default_name();
                    if shared.is_empty() || shared == default {
                        vec![default]
                    } else {
                        vec![default, shared.to_owned()]
                    }
                } else {
                    vec![self.talk_name(mention.key)]
                };
                let mut handles = Vec::new();
                for name in names {
                    let mut who = Participant {
                        key: mention.key,
                        agent: mention.agent.clone(),
                        name,
                    };
                    handles.push(who.handle());
                    if who.agent.take().is_some() {
                        handles.push(who.handle());
                    }
                }
                MentionOf { handles, me: mine }
            })
            .collect()
    }

    /// What an address is called: a function by the name it shows, an
    /// address past a function's entry by that name and its offset
    /// (`main+58`), else where it is as cross-references say it.
    pub fn place_name(&self, address: u64) -> String {
        let (Some(listing), Some(session)) = (&self.listing, &self.session) else {
            return format!("{address:X}");
        };
        let entry = listing.function_of(address).map(|(_, entry)| entry);
        // The function by the name it shows now (renamed since: the new
        // one), an address inside it by its offset there.
        if let Some(entry) = entry
            && let Some(offset) = address.checked_sub(entry)
            && let Some(name) = listing.shown_name(entry, session.overlay())
        {
            return match offset {
                0 => name.to_owned(),
                offset => format!("{name}+{offset:X}"),
            };
        }
        listing.describe(address)
    }

    /// Who can be mentioned: the others in the session, and every person,
    /// script or agent who wrote here (oneself as the person aside).
    pub(crate) fn participants(&self) -> Vec<Participant> {
        let me = self.session.as_ref().map(Session::identity);
        let mut out: Vec<Participant> = self
            .collab
            .people()
            .iter()
            .map(|person| Participant {
                key: person.key,
                agent: None,
                name: person.name.clone(),
            })
            .collect();
        let authors = self
            .threads
            .all
            .iter()
            .flat_map(|t| t.posts.iter().map(|p| &p.author))
            .chain(self.threads.suggestions.iter().map(|s| &s.author));
        for author in authors {
            let agent = author.agent();
            if Some(author.key) == me && agent.is_none() {
                continue;
            }
            let found = out.iter().any(|p| p.key == author.key && p.agent == agent);
            if !found {
                out.push(Participant {
                    key: author.key,
                    agent,
                    name: self.talk_name(author.key),
                });
            }
        }
        out
    }

    // ---- starting a thread ----

    /// Whether a thread can start on the focused pane's cursor line.
    pub fn threadable(&self) -> bool {
        self.thread_place().is_some()
    }

    /// The focused pane's cursor line as a thread's anchor, its quote and
    /// title: a listing's (or its graph's) item, a C line by its first
    /// instruction (a line made from none: the function).
    fn thread_place(&self) -> Option<Composing> {
        let id = self.layout.focused();
        let state = self.panes.get(&id)?;
        let session = self.session.as_ref()?;
        let listing = self.listing.as_ref()?;
        match self.layout.active(id)? {
            TabKind::Listing if !state.hex.on && !state.calls.on => {
                let n = if state.graph.on {
                    listing.line_of(self.cursor_address(id)?)
                } else {
                    state.listing.cursor
                };
                let line = listing.line(n)?;
                let address = line.address;
                // An item's line by its address; a header or label line at
                // a function's entry, the function.
                let entry = listing
                    .function_of(address)
                    .is_some_and(|(_, e)| e == address);
                let anchor = if line.kind == LineKind::Data {
                    Anchor::Data(address)
                } else if line.kind != LineKind::Instruction && entry {
                    Anchor::Function(address)
                } else {
                    Anchor::Instruction(address)
                };
                let db = session.database()?;
                let rendered = listing.render(db, n, session.overlay());
                let text: String = rendered
                    .tokens
                    .iter()
                    .filter(|t| t.role != TokenRole::Prefix)
                    .map(|t| t.text.as_str())
                    .collect();
                Some(Composing {
                    title: format!("{} \u{b7} {address:X}", self.place_name(address)),
                    quote: quote_of(&text),
                    anchor,
                    pane: id,
                    row: (!state.graph.on).then_some(n),
                    error: None,
                })
            }
            kind @ TabKind::C { view, .. } if !state.ir.on => {
                let document = self.document(kind)?;
                let n = document.comment_owner(state.c.line);
                let line = document.lines.get(n)?;
                let anchor = match line.addresses.first() {
                    Some(&address) => Anchor::Line {
                        function: document.entry,
                        reading: *view == View::Reading,
                        address,
                    },
                    None => Anchor::Function(document.entry),
                };
                Some(Composing {
                    title: format!("{} \u{b7} line {}", self.place_name(document.entry), n + 1),
                    quote: quote_of(document.line_text(n)),
                    anchor,
                    pane: id,
                    row: Some(n as u64),
                    error: None,
                })
            }
            TabKind::Listing
            | TabKind::C { .. }
            | TabKind::Settings
            | TabKind::Console
            | TabKind::Terminal(_)
            | TabKind::Strings
            | TabKind::Xrefs { .. }
            | TabKind::Struct(_)
            | TabKind::Found(_)
            | TabKind::Folder(_) => None,
        }
    }

    /// Start Thread: the popover under the cursor's line, its box for the
    /// first post empty and focused.
    fn start_thread(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(place) = self.thread_place() else {
            return;
        };
        self.threads.composing = Some(place);
        self.close_mark_card();
        let input = self.start_box(window, cx);
        input.update(cx, |s, cx| {
            s.set_value("", window, cx);
            s.focus(window, cx);
        });
        self.threads.start_completion = None;
    }

    /// The line of pane `id` a thread is being started on, if one is: kept
    /// lit under its popover.
    pub(crate) fn starting_row(&self, id: PaneId) -> Option<u64> {
        self.threads
            .composing
            .as_ref()
            .filter(|c| c.pane == id)
            .and_then(|c| c.row)
    }

    /// Start Thread's popover closed, the keys back in its pane.
    fn cancel_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(new) = self.threads.composing.take()
            && let Some(state) = self.panes.get(&new.pane)
        {
            window.focus(&state.focus, cx);
        }
        self.threads.start_completion = None;
        cx.notify();
    }

    /// Start Thread's box (Enter starts the thread, Shift+Enter breaks the
    /// line, `@` completes a participant), made once with its key
    /// interception.
    fn start_box(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<TextareaState> {
        if let Some(input) = &self.threads.start {
            return input.clone();
        }
        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(1, 8)
                .submit_on_enter(true)
                .placeholder("What about this line?")
        });
        let changes =
            cx.subscribe_in(
                &input,
                window,
                |this, input, e: &InputEvent, window, cx| match e {
                    InputEvent::Change => {
                        let (text, cursor) = {
                            let state = input.read(cx);
                            (state.value().to_string(), state.cursor())
                        };
                        this.threads.start_completion =
                            Completion::offer(&text, cursor, &this.participants());
                        cx.notify();
                    }
                    InputEvent::PressEnter { shift: true, .. }
                    | InputEvent::Focus
                    | InputEvent::Blur => {}
                    InputEvent::PressEnter { .. } => this.send_start(window, cx),
                },
            );
        let this = cx.weak_entity();
        let handle = window.window_handle();
        let field = input.clone();
        let keys = cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != handle
                || event.keystroke.modifiers.modified()
                || !field.read(cx).focus_handle(cx).is_focused(window)
            {
                return;
            }
            let taken = this
                .update(cx, |this, cx| {
                    let taken = Completion::key(
                        &mut this.threads.start_completion,
                        &event.keystroke.key,
                        &field,
                        window,
                        cx,
                    );
                    if taken {
                        cx.notify();
                    }
                    taken
                })
                .unwrap_or(false);
            if taken {
                cx.stop_propagation();
            }
        });
        self.threads.subs.push(changes);
        self.threads.subs.push(keys);
        self.threads.start = Some(input.clone());
        input
    }

    /// Enter in Start Thread's box: the thread made with this first post
    /// (the mentions it names taken) and opened in the panel, the keys
    /// back in the code; else why not, in the popover.
    fn send_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(input), Some(new)) = (self.threads.start.clone(), &self.threads.composing) else {
            return;
        };
        let body = input.read(cx).value().trim().to_owned();
        if body.is_empty() {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let say = Say {
            mentions: mentions_in(&body, &self.participants()),
            body,
            ..Say::default()
        };
        let posted = session
            .open_thread(new.anchor.clone(), &new.quote)
            .and_then(|thread| session.post(thread, say).map(|_| thread));
        match posted {
            Ok(thread) => {
                input.update(cx, |s, cx| s.set_value("", window, cx));
                self.cancel_start(window, cx);
                self.refresh_talk();
                self.show_thread(thread);
            }
            Err(why) => {
                if let Some(new) = &mut self.threads.composing {
                    new.error = Some(why);
                }
            }
        }
        cx.notify();
    }

    /// Opens thread `id` in the panel: what is new in it seen, the reply box
    /// focused; a finding's thread opens the finding in the Review.
    pub fn open_thread(&mut self, id: OpId, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(finding) = self.finding_of_thread(id).map(|f| f.id) {
            self.open_finding(finding, window, cx);
            return;
        }
        self.show_thread(id);
        self.focus_reply(window, cx);
        cx.notify();
    }

    /// Shows thread `id` in the panel, what is new in it seen, the keys
    /// left where they are.
    fn show_thread(&mut self, id: OpId) {
        self.open_panel(Panel::Threads);
        self.threads.open = Some(id);
        self.threads.card = None;
        self.threads.editing = None;
        self.threads.unread.seen(id);
    }

    /// Opens suggestion `id`'s card on its own.
    fn open_card(&mut self, id: OpId) {
        self.threads.card = Some(id);
        self.threads.open = None;
        self.threads.reason = None;
    }

    /// A pending suggestion of the list opened: in the thread it was made
    /// in (its card there), else on its own.
    fn open_suggestion(&mut self, s: &Suggestion, window: &mut Window, cx: &mut Context<Self>) {
        match s.thread {
            Some(thread) if self.threads.all.iter().any(|t| t.id == thread) => {
                self.open_thread(thread, window, cx);
            }
            _ => self.open_card(s.id),
        }
    }

    /// The evidence of suggestion or post `id` folded or unfolded; a
    /// suggestion's asked again as it unfolds.
    fn unfold(&mut self, id: OpId) {
        if self.threads.unfolded.remove(&id) {
            return;
        }
        self.threads.unfolded.insert(id);
        if let Some(session) = &self.session
            && self.threads.suggestions.iter().any(|s| s.id == id)
        {
            self.threads.rechecked.remove(&id);
            session.recheck(id);
        }
    }

    /// The reply box, made once, empty and focused.
    fn focus_reply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = self.reply_box(window, cx);
        input.update(cx, |s, cx| {
            s.set_value("", window, cx);
            s.focus(window, cx);
        });
        self.threads.completion = None;
    }

    /// The reply box (Enter sends, Shift+Enter breaks the line, `@`
    /// completes a participant), made once with its key interception.
    pub(crate) fn reply_box(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TextareaState> {
        if let Some(input) = &self.threads.reply {
            return input.clone();
        }
        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(1, 8)
                .submit_on_enter(true)
                .placeholder("Reply")
        });
        let changes =
            cx.subscribe_in(
                &input,
                window,
                |this, input, e: &InputEvent, window, cx| match e {
                    InputEvent::Change => {
                        let (text, cursor) = {
                            let state = input.read(cx);
                            (state.value().to_string(), state.cursor())
                        };
                        this.typed_reply(&text, cursor);
                        cx.notify();
                    }
                    InputEvent::PressEnter { shift: true, .. }
                    | InputEvent::Focus
                    | InputEvent::Blur => {}
                    InputEvent::PressEnter { .. } => this.send_reply(window, cx),
                },
            );
        let this = cx.weak_entity();
        let handle = window.window_handle();
        let keys = cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != handle {
                return;
            }
            let taken = this
                .update(cx, |this, cx| {
                    this.completion_key(&event.keystroke, window, cx)
                })
                .unwrap_or(false);
            if taken {
                cx.stop_propagation();
            }
        });
        self.threads.subs.push(changes);
        self.threads.subs.push(keys);
        self.threads.reply = Some(input.clone());
        input
    }

    /// The reply box reads `text`, its cursor at byte `cursor`: the `@`
    /// completion offered for the mention typed there, if any.
    fn typed_reply(&mut self, text: &str, cursor: usize) {
        self.threads.completion = Completion::offer(text, cursor, &self.participants());
    }

    /// A key while the `@` completion is open over the focused reply box:
    /// Up and Down move, Enter and Tab take, Escape closes. Whether it
    /// took the key.
    fn completion_key(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if keystroke.modifiers.modified() || !self.typing_talk(window, cx) {
            return false;
        }
        let Some(input) = self.threads.reply.clone() else {
            return false;
        };
        let taken = Completion::key(
            &mut self.threads.completion,
            &keystroke.key,
            &input,
            window,
            cx,
        );
        if taken {
            cx.notify();
        }
        taken
    }

    /// Enter in the reply box: the post added to the thread open, the
    /// mentions it names taken.
    fn send_reply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(input) = self.threads.reply.clone() else {
            return;
        };
        let Some(thread) = self.threads.open else {
            return;
        };
        let body = input.read(cx).value().trim().to_owned();
        if body.is_empty() {
            return;
        }
        let mentions = mentions_in(&body, &self.participants());
        let Some(session) = &self.session else {
            return;
        };
        let say = Say {
            body,
            mentions,
            ..Say::default()
        };
        match session.post(thread, say) {
            Ok(_) => {
                self.threads.error = None;
                input.update(cx, |s, cx| s.set_value("", window, cx));
                self.refresh_talk();
            }
            Err(why) => self.threads.error = Some(why),
        }
        cx.notify();
    }

    /// Edits post `post` in place: its box focused, Enter saves it,
    /// Escape leaves it.
    fn edit_post(&mut self, post: OpId, body: String, window: &mut Window, cx: &mut Context<Self>) {
        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(1, 8)
                .submit_on_enter(true)
                .default_value(body)
        });
        let sub = cx.subscribe_in(
            &input,
            window,
            move |this, input, e: &InputEvent, _, cx| match e {
                InputEvent::PressEnter { shift: false, .. } => {
                    let body = input.read(cx).value().trim().to_owned();
                    let edited = this.session.as_ref().map(|s| s.edit_post(post, &body));
                    if let Some(Err(why)) = edited {
                        this.threads.error = Some(why);
                    }
                    this.threads.editing = None;
                    this.refresh_talk();
                    cx.notify();
                }
                InputEvent::Blur => {
                    this.threads.editing = None;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } | InputEvent::Change | InputEvent::Focus => {}
            },
        );
        input.update(cx, |s, cx| s.focus(window, cx));
        self.threads.subs.push(sub);
        self.threads.editing = Some((post, input));
        cx.notify();
    }

    /// Deletes post `post` (one's own; anyone's as the owner).
    fn delete_post(&mut self, post: OpId) {
        if let Some(Err(why)) = self.session.as_ref().map(|s| s.delete_post(post)) {
            self.threads.error = Some(why);
        }
        self.refresh_talk();
    }

    /// A right click on post `post` (`whole` as shown): Copy (its text
    /// selected, else all of it), Edit and Delete one's own, the owner's
    /// Remove on another's.
    fn post_menu(
        &mut self,
        post: OpId,
        mine: bool,
        whole: &str,
        e: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // The selection as it is now: the press on the menu clears it
        // before the item runs.
        let selected = TextSelection::selected_text(window, cx);
        let copied = if selected.is_empty() {
            whole.to_owned()
        } else {
            selected
        };
        let mut items = vec![OwnItem::new("Copy", move |_, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()));
        })];
        if mine {
            let body = self
                .threads
                .all
                .iter()
                .flat_map(|t| &t.posts)
                .find(|p| p.id == post)
                .map(|p| p.body.clone())
                .unwrap_or_default();
            items.push(OwnItem::new("Edit", move |this, window, cx| {
                this.edit_post(post, body.clone(), window, cx);
            }));
            items.push(OwnItem::new("Delete", move |this, _, _| {
                this.delete_post(post);
            }));
        } else if self.collab.owner() {
            items.push(OwnItem::new("Remove", move |this, _, _| {
                this.delete_post(post);
            }));
        }
        self.open_own_menu(e.position, items, window, cx);
    }

    /// Goes where `goes` says: an address, or a C line (its first
    /// instruction, the focused C pane on that line if it shows the
    /// function).
    pub(crate) fn talk_go(&mut self, goes: Goes, cx: &mut Context<Self>) {
        match goes {
            Goes::Address(address) => self.jump(address, cx),
            Goes::Line {
                function,
                view,
                line,
            } => {
                let address = self
                    .session
                    .as_ref()
                    .and_then(|s| line_address(s, function, view, line))
                    .unwrap_or(function);
                self.jump(address, cx);
                let id = self.layout.focused();
                let shows = self.layout.active(id).cloned().is_some_and(|kind| {
                    matches!(kind, TabKind::C { view: v, .. } if v == view)
                        && self.document(&kind).is_some_and(|d| d.entry == function)
                });
                if shows && let Some(state) = self.panes.get_mut(&id) {
                    state.c.line = line;
                    self.moved(id);
                }
            }
        }
        cx.notify();
    }

    // ---- drawing ----

    /// A muted line of the panel.
    pub(crate) fn quiet(&self, text: impl Into<SharedString>) -> Div {
        div()
            .text_color(hsla(self.theme.text_muted))
            .child(text.into())
    }

    /// The user's time zone, and now in Unix milliseconds.
    pub(crate) fn talk_clock(&self) -> (TimeZone, u64) {
        let zone = self.collab.zone.clone().unwrap_or_else(TimeZone::system);
        (zone, unix_now().saturating_mul(1000))
    }

    /// `time` as a line says it (`20:08`, `yesterday`), its full time in
    /// its tooltip.
    fn clock(&self, id: impl Into<ElementId>, time: u64) -> Stateful<Div> {
        let (zone, now) = self.talk_clock();
        let full = local_full(time, &zone);
        div()
            .id(id)
            .flex_none()
            .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
            .child(local_clock(time, now, &zone))
    }

    /// A post group's header: the author's avatar, name ([`YOU`] for this
    /// person), an agent's bot glyph (its name in the tooltip), the time;
    /// `edited` if its first post is.
    fn post_header(
        &self,
        i: usize,
        key: PublicKey,
        agent: Option<&str>,
        time: u64,
        edited: bool,
    ) -> Div {
        let theme = self.theme;
        let ui = self.ui();
        let avatar = self.face(key, &self.talk_name(key));
        let agent = agent.map(|agent| {
            let tip = SharedString::from(agent.to_owned());
            div()
                .id(("post-agent", i))
                .flex()
                .flex_none()
                .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                .child(icon(
                    IconName::Bot,
                    ui.z(ICON_SMALL),
                    hsla(theme.text_muted),
                ))
        });
        div()
            .flex()
            .items_center()
            .gap(ui.z(AVATAR_GAP))
            .min_w_0()
            .child(ui.avatar(&avatar, face::POST).flex_none())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S4))
                    .min_w_0()
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.header_name(key)),
                    )
                    .children(agent)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(ui.z(space::S4))
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(theme.text_placeholder))
                            .child(self.clock(("post-time", i), time))
                            .when(edited, |d| d.child(ui.meta_dot()).child("edited")),
                    ),
            )
    }

    /// A panel's toolbar over its content (its tab has its title).
    pub(crate) fn dock_toolbar(&self) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(6.0))
            .h(self.bar(TOOLBAR_PAD))
            .px(self.z(10.0))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
    }

    /// The threads panel: its toolbar (the scope and `+` over the list,
    /// where a thread is and Resolve over it) over what it shows, the
    /// reply box pinned under a thread open.
    pub(crate) fn render_threads(
        &self,
        reply: &Entity<TextareaState>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let open = self
            .threads
            .open
            .and_then(|id| self.threads.all.iter().find(|t| t.id == id));
        let focused = reply.read(cx).focus_handle(cx).is_focused(window);
        let listing = self.threads.card.is_none() && open.is_none();
        let (toolbar, body) = if let Some(id) = self.threads.card {
            (
                self.detail_toolbar("card-back", "Suggestion".to_owned(), None, cx),
                self.render_card(id, cx),
            )
        } else if let Some(thread) = open {
            (
                self.thread_toolbar(thread, cx),
                self.render_thread(thread, cx),
            )
        } else {
            (self.list_toolbar(cx), self.render_thread_list(cx))
        };
        let input = open.is_some().then(|| {
            self.reply_composer(reply, focused, cx)
                .when(self.right_dock.lowest(Panel::Threads), |d| {
                    d.rounded_b(self.island_corner())
                })
        });
        div()
            .id("threads")
            .size_full()
            .flex()
            .flex_col()
            .child(toolbar)
            .child(
                div()
                    .id("threads-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    // The list insets its own rows.
                    .when(!listing, |d| d.p(self.z(INSET)))
                    .child(body),
            )
            .children(self.threads.error.clone().map(|e| {
                div()
                    .px(self.z(INSET))
                    .text_color(hsla(theme.error))
                    .child(e)
            }))
            .children(input)
            .into_any_element()
    }

    /// The list's toolbar: the scope (this function's threads or all,
    /// each counted) and `+`, Start Thread on the cursor's line.
    fn list_toolbar(&self, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let every = self.threads.every;
        let here = self.listed(false).len();
        let all = self.listed(true).len();
        let threadable = self.threadable();
        let scope = ui
            .segmented_tall([
                ui.segment("talk-scope-function", "This function", Some(here), !every)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.threads.every = false;
                        cx.notify();
                    })),
                ui.segment("talk-scope-all", "All", Some(all), every)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.threads.every = true;
                        cx.notify();
                    })),
            ])
            .flex_1();
        let start = ui
            .icon_button("talk-start", IconName::Plus)
            .enabled(threadable)
            .keeps_focus()
            .build()
            .tooltip(self.key_tooltip("Start Thread on This Line", Command::StartThread))
            .when(threadable, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.run(Command::StartThread, window, cx);
                }))
            });
        self.threads_toolbar().child(scope).child(start)
    }

    /// A detail's toolbar: back to the list (`back` its id), `title` (a
    /// click on it going to `goes`, if anywhere).
    fn detail_toolbar(
        &self,
        back: &'static str,
        title: String,
        goes: Option<Goes>,
        cx: &mut Context<Self>,
    ) -> Div {
        let ui = self.ui();
        let back = ui
            .icon_button(back, IconName::ChevronLeft)
            .build()
            .tooltip(ui.tooltip("Back to the Threads", None))
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.threads.open = None;
                this.threads.card = None;
                this.threads.editing = None;
                this.threads.reason = None;
                cx.notify();
            }));
        let title = div()
            .id("thread-anchor")
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .font_weight(FontWeight::SEMIBOLD)
            .when_some(goes, |d, goes| {
                d.cursor_pointer()
                    .hover(Styled::underline)
                    .tooltip(ui.tooltip("Go to the Line", None))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.talk_go(goes, cx);
                    }))
            })
            .child(title);
        self.threads_toolbar().child(back).child(title)
    }

    /// The threads panel's toolbar: its controls (the icon button's
    /// height) 6 from its edges and from each other, its height theirs and
    /// the inset above and below.
    fn threads_toolbar(&self) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S6))
            .p(self.z(space::S6))
            .border_b_1()
            .border_color(hsla(self.theme.border_variant))
    }

    /// An open thread's toolbar: where it is (a click goes there), a
    /// detached one tagged, Resolve or Reopen.
    fn thread_toolbar(&self, thread: &Thread, cx: &mut Context<Self>) -> Div {
        let anchor = self.anchor_of(thread);
        let id = thread.id;
        let resolved = thread.resolved;
        let title = if anchor.detached {
            "Detached".to_owned()
        } else {
            anchor.text.clone()
        };
        let resolve = self
            .ui()
            .button("thread-resolve", Kind::Ghost)
            .icon(if resolved {
                IconName::RotateCw
            } else {
                IconName::Check
            })
            .label(if resolved { "Reopen" } else { "Resolve" })
            .tall()
            .build()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(Err(why)) = this
                    .session
                    .as_ref()
                    .map(|s| s.resolve_thread(id, !resolved))
                {
                    this.threads.error = Some(why);
                }
                this.refresh_talk();
                cx.notify();
            }));
        self.detail_toolbar("thread-back", title, anchor.goes, cx)
            .when(anchor.detached, |d| {
                d.child(self.ui().tag("detached", Tone::Neutral))
            })
            .child(resolve)
    }

    /// The reply box pinned under the panel: `@` and send, the completion
    /// over it.
    fn reply_composer(
        &self,
        reply: &Entity<TextareaState>,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let ui = self.ui();
        let typed = !reply.read(cx).value().trim().is_empty();
        let send = ui
            .icon_button("reply-send", IconName::SendHorizontal)
            .enabled(typed)
            .lit(typed)
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip("Send", Some("Enter".to_owned())))
            .when(typed, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.send_reply(window, cx);
                }))
            });
        let mention = ui
            .icon_button("reply-mention", IconName::AtSign)
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip("Mention Someone", Some("@".to_owned())))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                if let Some(input) = this.threads.reply.clone() {
                    type_mention(&input, window, cx);
                }
            }));
        let completion = self
            .threads
            .completion
            .as_ref()
            .map(|c| self.render_completion(c, Self::pick_reply, cx));
        ui.composer(reply)
            .focused(focused)
            .completion(completion)
            .tool(mention)
            .send(send, "\u{23ce} send")
            .build()
    }

    /// Row `i` of the reply box's completion pressed.
    fn pick_reply(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.threads.reply.clone() {
            Completion::pick(&mut self.threads.completion, i, &input, window, cx);
            cx.notify();
        }
    }

    /// The `@` completion's menu: [`Self::completion_rows`] over the box.
    pub(crate) fn render_completion(
        &self,
        completion: &Completion,
        pick: Pick,
        cx: &mut Context<Self>,
    ) -> Div {
        self.ui()
            .completion_menu(self.completion_rows(completion, pick, cx))
    }

    /// The `@` completion's rows: who it may mean (avatar, name, what they
    /// are), the one Enter takes selected; a press on one takes it
    /// (`pick`, its message box's).
    fn completion_rows(
        &self,
        completion: &Completion,
        pick: Pick,
        cx: &mut Context<Self>,
    ) -> Vec<Stateful<Div>> {
        let ui = self.ui();
        completion
            .offered
            .iter()
            .enumerate()
            .map(|(i, who)| {
                let avatar = self.face(who.key, &who.name);
                let role = self
                    .collab
                    .people()
                    .iter()
                    .find(|p| p.key == who.key)
                    .and_then(|p| p.role);
                let online = self.collab.people().iter().any(|p| p.key == who.key);
                let agent = who.agent.is_some() || self.is_agent(who.key);
                ui.completion_row(
                    ("completion", i),
                    ui.avatar(&avatar, face::POST),
                    who.name.clone(),
                    participant_meta(agent, role, online),
                    i == completion.selected,
                )
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    pick(this, i, window, cx);
                }))
            })
            .collect()
    }

    /// The threads `every` (else the function's at the cursor) the list
    /// shows: not findings' (the Review's) nor suggestions' own.
    fn listed(&self, every: bool) -> Vec<Thread> {
        let scoped: Vec<Thread> = if every {
            self.threads.all.clone()
        } else {
            self.current_address()
                .and_then(|a| self.listing.as_ref()?.function_of(a))
                .and_then(|(_, entry)| self.session.as_ref().map(|s| s.threads_of(entry)))
                .unwrap_or_default()
        };
        scoped
            .into_iter()
            .filter(|t| {
                !matches!(t.anchor, Anchor::Suggestion(_)) && self.finding_of_thread(t.id).is_none()
            })
            .collect()
    }

    /// A line's text as a thread keeps it, in the code font.
    pub(crate) fn code_quote(&self, quote: &str) -> Div {
        let theme = self.theme;
        div()
            .px(self.z(6.0))
            .py(self.z(2.0))
            .rounded(self.z(4.0))
            .bg(hsla(theme.editor))
            .font_family(self.settings.code_font.clone())
            .text_color(hsla(theme.editor_foreground))
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .child(quote.to_owned())
    }

    /// A thread's line as a card: its number (a C line's, if it is one)
    /// and its text in the code font.
    fn quote_card(&self, quote: &str, line: Option<usize>) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        ui.card().child(
            div()
                .flex()
                .gap(ui.z(space::S8))
                .px(ui.z(space::S8))
                .py(ui.z(space::S4))
                .font_family(self.settings.code_font.clone())
                .text_size(ui.z(CODE_CARD))
                .children(line.map(|n| {
                    div()
                        .flex_none()
                        .text_color(hsla(theme.text_placeholder))
                        .child(n.to_string())
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_color(hsla(theme.editor_foreground))
                        .child(quote.to_owned()),
                ),
        )
    }

    /// Where `thread` is now, as its title shows it: an instruction by
    /// the C line printing it where its function's C is at hand (as
    /// evidence names lines).
    pub(crate) fn anchor_of(&self, thread: &Thread) -> AnchorShown {
        let located = self
            .session
            .as_ref()
            .map_or(Located::Detached, |s| s.locate(&thread.anchor));
        let unplaced = match located {
            Located::Address(address) => Some(address),
            // A C line's anchor whose line the engine did not print yet.
            Located::Line { line: None, .. } => thread.anchor.address(),
            Located::Line { .. }
            | Located::Function(_)
            | Located::Type(_)
            | Located::Suggestion(_)
            | Located::Detached => None,
        };
        if let Some(address) = unplaced
            && let Some(shown) = self.c_line_of(thread, address)
        {
            return shown;
        }
        anchor_shown(thread, &located, &|address| self.place_name(address))
    }

    /// `thread`, at `address`, by the C line its gutter mark is on, if its
    /// function's C was printed (for a pane): `loop_sum \u{b7} line 14`, a
    /// click going there.
    fn c_line_of(&self, thread: &Thread, address: u64) -> Option<AnchorShown> {
        let session = self.session.as_ref()?;
        let listing = self.listing.as_ref()?;
        let (function, entry) = listing.function_of(address)?;
        let id = session.database()?.function_at(entry)?;
        let inside = |a: u64| listing.function_of(a).is_some_and(|(f, _)| f == function);
        [View::Reading, View::Exact].into_iter().find_map(|view| {
            let document = session.document(id, view)?;
            let marks = c_marks(std::slice::from_ref(thread), document, inside);
            let line = *marks.keys().next()?;
            Some(AnchorShown {
                text: format!("{} \u{b7} line {}", self.place_name(entry), line + 1),
                detached: false,
                goes: Some(Goes::Line {
                    function: entry,
                    view,
                    line,
                }),
            })
        })
    }

    /// The panel's list, in sections: the suggestions waiting for this
    /// person (in the scope's threads; all of them in All), the open
    /// threads, the resolved ones (folded), the detached ones by their
    /// quotes; what to do when there is none.
    fn render_thread_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let every = self.threads.every;
        let listed = self.listed(every);
        let ids: HashSet<OpId> = listed.iter().map(|t| t.id).collect();
        let waiting: Vec<&Suggestion> = self
            .threads
            .suggestions
            .iter()
            .filter(|s| {
                s.state == SuggestionState::Pending
                    && (every || s.thread.is_some_and(|t| ids.contains(&t)))
            })
            .collect();
        let (mut open, mut resolved, mut detached) = (Vec::new(), Vec::new(), Vec::new());
        for thread in listed {
            let anchor = self.anchor_of(&thread);
            if anchor.detached {
                detached.push((thread, anchor));
            } else if thread.resolved {
                resolved.push((thread, anchor));
            } else {
                open.push((thread, anchor));
            }
        }
        let mut list = div()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .pb(self.z(space::S8));
        if waiting.is_empty() && open.is_empty() && resolved.is_empty() && detached.is_empty() {
            return list.child(self.empty_list(every, cx)).into_any_element();
        }
        if !waiting.is_empty() {
            list = list.child(
                ui.section_header("Waiting for you")
                    .count(waiting.len())
                    .in_list()
                    .build(),
            );
            list = list.child(
                ui.rows(
                    waiting
                        .into_iter()
                        .enumerate()
                        .map(|(i, s)| self.suggestion_row(i, s, cx)),
                ),
            );
        }
        list = self.thread_section(list, "Open", "thread-row", &open, cx);
        if !resolved.is_empty() {
            let unfolded = self.threads.resolved_open;
            list = list.child(
                div()
                    .id("talk-resolved")
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.threads.resolved_open = !this.threads.resolved_open;
                        cx.notify();
                    }))
                    .child(
                        ui.section_header("Resolved")
                            .count(resolved.len())
                            .folds(unfolded)
                            .in_list()
                            .build(),
                    ),
            );
            if unfolded {
                list = list.child(
                    ui.rows(
                        resolved
                            .iter()
                            .enumerate()
                            .map(|(i, (t, a))| self.thread_row(("resolved-row", i), t, a, cx)),
                    ),
                );
            }
        }
        self.thread_section(list, "Detached", "detached-row", &detached, cx)
            .into_any_element()
    }

    /// `list` with a section `title` of `threads` (their rows' ids `row`
    /// and their place), if there are any.
    fn thread_section(
        &self,
        list: Div,
        title: &'static str,
        row: &'static str,
        threads: &[(Thread, AnchorShown)],
        cx: &mut Context<Self>,
    ) -> Div {
        if threads.is_empty() {
            return list;
        }
        let header = self
            .ui()
            .section_header(title)
            .count(threads.len())
            .in_list()
            .build();
        list.child(header).child(
            self.ui().rows(
                threads
                    .iter()
                    .enumerate()
                    .map(|(i, (t, a))| self.thread_row((row, i), t, a, cx)),
            ),
        )
    }

    /// What the list says with nothing in it (in the function, or at
    /// all), and Start Thread if a thread can start on the cursor's line.
    fn empty_list(&self, every: bool, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let start = self.threadable().then(|| {
            ui.button("talk-empty-start", Kind::Secondary)
                .icon(IconName::Plus)
                .label("Start Thread")
                .build()
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.run(Command::StartThread, window, cx);
                }))
                .into_any_element()
        });
        let sentence = if every {
            "No threads yet"
        } else {
            "No threads in this function"
        };
        ui.empty_state(IconName::MessageSquareText, sentence, start)
    }

    /// A suggestion waiting, as the list shows it: what it does, tagged;
    /// who, how many edits, where (its thread's place), when. A click
    /// opens it where it was made (its thread), else on its own.
    fn suggestion_row(&self, i: usize, s: &Suggestion, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let key = s.author.key;
        let avatar = self.face(key, &self.talk_name(key));
        let edits = s.edits.len();
        let place = s
            .thread
            .and_then(|id| self.threads.all.iter().find(|t| t.id == id))
            .map(|t| self.anchor_of(t).text);
        let meta = div()
            .overflow_hidden()
            .child(ui.avatar(&avatar, face::META))
            .child(div().flex_none().child(self.header_name(key)))
            .child(ui.meta_dot())
            .child(div().flex_none().child(format!(
                "{edits} {}",
                if edits == 1 { "edit" } else { "edits" }
            )))
            .children(place.map(|place| {
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S4))
                    .min_w_0()
                    .child(ui.meta_dot())
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(place),
                    )
            }))
            .child(ui.meta_dot())
            .child(
                self.clock("time", s.time.millis())
                    .text_color(hsla(theme.text_placeholder)),
            );
        let opened = s.clone();
        ui.list_row(("suggestion-row", i))
            .leading(icon(
                IconName::WandSparkles,
                ui.z(ICON),
                hsla(theme.text_muted),
            ))
            .title(s.label.clone())
            .end(ui.tag("Suggested", Tone::Of(Status::Open)))
            .meta(meta)
            .build_with(|summary| {
                summary.cursor_pointer().on_click(cx.listener(
                    move |this, _: &ClickEvent, window, cx| {
                        this.open_suggestion(&opened, window, cx);
                        cx.notify();
                    },
                ))
            })
    }

    /// A thread as the list shows it: what it is about (bold while
    /// unread), who is in it, where (a detached one by its quote), how
    /// many posts, who wrote last and when; a dot for what is unread (red
    /// for a mention). A click opens it.
    fn thread_row(
        &self,
        id: (&'static str, usize),
        thread: &Thread,
        anchor: &AnchorShown,
        cx: &mut Context<Self>,
    ) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let open = thread.id;
        let summary = thread_summary(thread);
        let unread = self.threads.unread.of(thread.id);
        // A mention of this person reads `@You`, as in the thread.
        let mentions = thread
            .posts
            .iter()
            .find(|p| p.deleted.is_none())
            .map_or(&[][..], |p| p.mentions.as_slice());
        let topic = mark_mentions(&summary.topic, &self.mentioned(mentions)).text;
        let faces: Vec<_> = summary
            .participants
            .iter()
            .map(|&key| self.face(key, &self.talk_name(key)))
            .collect();
        let place = if anchor.detached {
            div()
                .font_family(self.settings.code_font.clone())
                .child(format!("\u{201c}{}\u{201d}", thread.quote.trim()))
        } else {
            div().child(anchor.text.clone())
        };
        let posts = summary.posts;
        let meta = div()
            .overflow_hidden()
            .when(!faces.is_empty(), |d| {
                d.child(ui.facepile(&faces, face::META, theme.panel))
            })
            .child(
                place
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis(),
            )
            .child(ui.meta_dot())
            .child(div().flex_none().child(format!(
                "{posts} {}",
                if posts == 1 { "post" } else { "posts" }
            )))
            .children(summary.last.map(|(who, time)| {
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(ui.z(space::S4))
                    .child(ui.meta_dot())
                    .child(self.header_name(who.key))
                    .child(
                        self.clock("time", time)
                            .text_color(hsla(theme.text_placeholder)),
                    )
            }));
        let glyph = if anchor.detached {
            IconName::MessageSquareDashed
        } else {
            IconName::MessageSquareText
        };
        ui.list_row(id)
            .leading(icon(glyph, ui.z(ICON), hsla(theme.text_muted)))
            .title(
                div()
                    .overflow_hidden()
                    .text_ellipsis()
                    .when(unread.is_some(), |d| d.font_weight(FontWeight::SEMIBOLD))
                    .child(topic),
            )
            .muted(thread.resolved)
            .meta(meta)
            .when_some(unread, |row, dot| {
                row.end(ui.dot(
                    match dot {
                        Dot::Mention => StatusDot::Mention,
                        Dot::Unread => StatusDot::Unread,
                    },
                    None,
                ))
            })
            .build_with(|lines| {
                lines.cursor_pointer().on_click(cx.listener(
                    move |this, _: &ClickEvent, window, cx| {
                        this.open_thread(open, window, cx);
                    },
                ))
            })
    }

    /// A thread open: the line it is about, who is in it, its timeline
    /// (posts grouped by author, deletions, the suggestions made in it,
    /// its resolving).
    fn render_thread(&self, thread: &Thread, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let me = self.session.as_ref().map(Session::identity);
        let line = match self.anchor_of(thread).goes {
            Some(Goes::Line { line, .. }) => Some(line + 1),
            Some(Goes::Address(_)) | None => None,
        };
        let summary = thread_summary(thread);
        let faces: Vec<_> = summary
            .participants
            .iter()
            .map(|&key| self.face(key, &self.talk_name(key)))
            .collect();
        let posts = summary.posts;
        let about = div()
            .id("thread-about")
            .flex()
            .items_center()
            .gap(ui.z(space::S4))
            .text_size(ui.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .when(!faces.is_empty(), |d| {
                d.child(
                    ui.facepile(&faces, face::META, theme.panel)
                        .mr(ui.z(space::S2)),
                )
            })
            .child(format!(
                "{posts} {}",
                if posts == 1 { "post" } else { "posts" }
            ))
            .child(ui.meta_dot())
            .child("started")
            .child(
                self.clock("started", thread.time.millis())
                    .text_color(hsla(theme.text_placeholder)),
            );
        let moments = me
            .map(|me| timeline(thread, &self.threads.suggestions, me))
            .unwrap_or_default();
        div()
            .flex()
            .flex_col()
            .gap(ui.z(GROUP_GAP))
            // An agent's thread may have no quote.
            .when(!thread.quote.trim().is_empty(), |d| {
                d.child(self.quote_card(&thread.quote, line))
            })
            .child(about)
            .children(
                moments
                    .iter()
                    .enumerate()
                    .map(|(i, moment)| self.render_moment(i, moment, cx)),
            )
            .into_any_element()
    }

    /// Moment `i` of a thread's timeline: an author's posts, a line for
    /// what happened (a post deleted, a suggestion decided, the thread
    /// resolved), a waiting suggestion's card.
    fn render_moment(&self, i: usize, moment: &Moment, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let suggestion = |id: &OpId| self.threads.suggestions.iter().find(|s| s.id == *id);
        match moment {
            Moment::Posts(group) => self.render_group(i, group, cx),
            Moment::Gone {
                author,
                by,
                removed,
                time,
                ..
            } => {
                let text = gone_text(
                    &self.header_name(by.key),
                    &self.header_name(*author),
                    *removed,
                );
                self.event_line(
                    ("gone", i),
                    ui.status_icon(Status::Closed, ICON_SMALL),
                    text,
                    Some(*time),
                    None,
                )
                .into_any_element()
            }
            Moment::Pending(id) => suggestion(id).map_or_else(
                || div().into_any_element(),
                |s| self.suggestion_card(i, s, cx).into_any_element(),
            ),
            Moment::Decided { id, by } => {
                let Some(s) = suggestion(id) else {
                    return div().into_any_element();
                };
                let who = by.as_ref().map_or(s.author.key, |(who, _)| who.key);
                let Some((text, reason)) = decision_text(s, &self.header_name(who)) else {
                    return div().into_any_element();
                };
                let status = match s.state {
                    SuggestionState::Accepted(_) => Status::Success,
                    SuggestionState::Pending
                    | SuggestionState::Dismissed(_)
                    | SuggestionState::Superseded(_) => Status::Closed,
                };
                let id = *id;
                self.event_line(
                    ("decided", i),
                    ui.status_icon(status, ICON_SMALL),
                    text,
                    by.as_ref().map(|(_, time)| *time),
                    reason,
                )
                .cursor_pointer()
                .hover(|s| s.text_color(hsla(self.theme.text)))
                .tooltip(ui.tooltip("Open the Suggestion", None))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.open_card(id);
                    cx.notify();
                }))
                .into_any_element()
            }
            Moment::Resolved { resolved, by, time } => self
                .event_line(
                    ("resolved", i),
                    ui.status_icon(
                        if *resolved {
                            Status::Success
                        } else {
                            Status::Open
                        },
                        ICON_SMALL,
                    ),
                    resolved_text(&self.header_name(by.key), *resolved),
                    Some(*time),
                    None,
                )
                .into_any_element(),
        }
    }

    /// A line of a thread's timeline: `glyph` under the posts' avatars,
    /// `text` and when (`time`), the `reason` given under it.
    fn event_line(
        &self,
        id: (&'static str, usize),
        glyph: impl IntoElement,
        text: String,
        time: Option<u64>,
        reason: Option<String>,
    ) -> Stateful<Div> {
        let ui = self.ui();
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .items_start()
            .gap(ui.z(AVATAR_GAP))
            .text_size(ui.z(SMALL))
            .line_height(ui.z(SMALL_LINE))
            .text_color(hsla(theme.text_muted))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_center()
                    .w(ui.z(face::POST))
                    .h(ui.z(SMALL_LINE))
                    .child(glyph),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x(ui.z(space::S4))
                            .child(text)
                            .children(time.map(|time| {
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(ui.z(space::S4))
                                    .child(ui.meta_dot())
                                    .child(
                                        self.clock("time", time)
                                            .text_color(hsla(theme.text_placeholder)),
                                    )
                            })),
                    )
                    .children(reason.map(|reason| {
                        div()
                            .text_color(hsla(theme.text))
                            .child(format!("\u{201c}{reason}\u{201d}"))
                    })),
            )
    }

    /// An author's posts under their header (avatar, name, time), their
    /// text under the name; each post's menu on a right click; the one
    /// being edited as its box.
    pub(crate) fn render_group(
        &self,
        i: usize,
        group: &PostGroup,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let first_edited = group.posts.first().is_some_and(|p| p.edited);
        div()
            .id(("post-group", i))
            .flex()
            .flex_col()
            .gap(ui.z(STACK_GAP))
            .child(self.post_header(
                i,
                group.author,
                group.agent.as_deref(),
                group.time,
                first_edited,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(ui.z(STACK_GAP))
                    .pl(ui.z(face::POST + AVATAR_GAP))
                    .children(
                        group
                            .posts
                            .iter()
                            .enumerate()
                            .map(|(j, line)| self.post_body(i, j, line, j > 0, cx)),
                    ),
            )
            .into_any_element()
    }

    /// Group `i`'s posts without their header (a finding's comments): their
    /// text selectable, each post's menu on a right click, the one being
    /// edited as its box.
    pub(crate) fn render_posts(
        &self,
        i: usize,
        group: &PostGroup,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        group
            .posts
            .iter()
            .enumerate()
            .map(|(j, line)| self.post_body(i, j, line, true, cx))
            .collect()
    }

    /// Post `j` of group `i`: its text selectable, its mentions marked
    /// (this person's as `@You` on the accent's wash), `edited` under it
    /// if `edited_mark` and it was, what it cites folded to a line; its
    /// menu on a right click; the box it is edited in, while it is.
    fn post_body(
        &self,
        i: usize,
        j: usize,
        line: &PostLine,
        edited_mark: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        if let Some((editing, input)) = &self.threads.editing
            && *editing == line.id
        {
            return div()
                .px(ui.z(space::S6))
                .rounded(ui.z(RADIUS))
                .bg(hsla(solid(theme.editor)))
                .border_1()
                .border_color(hsla(theme.border_focused))
                .child(Textarea::new(input))
                .into_any_element();
        }
        let n = i * 1000 + j;
        if line.text.gone() {
            return div()
                .italic()
                .text_color(hsla(theme.text_muted))
                .child(line.text.shown().to_owned())
                .into_any_element();
        }
        let post = line.id;
        let mine = line.mine;
        let marked = mark_mentions(line.text.shown(), &self.mentioned(&line.mentions));
        let highlights: Vec<_> = marked
            .mentions
            .iter()
            .map(|(range, me)| {
                (
                    range.clone(),
                    HighlightStyle {
                        color: Some(hsla(theme.text_accent)),
                        font_weight: Some(FontWeight::SEMIBOLD),
                        background_color: me.then(|| hsla(with_alpha(theme.accent, MENTION_WASH))),
                        ..HighlightStyle::default()
                    },
                )
            })
            .collect();
        let whole = marked.text.clone();
        let shown = SharedString::from(marked.text);
        // The text wraps, selected as the chat's is.
        let text = SelectableText::new(
            ("post-text", n),
            shown.clone(),
            StyledText::new(shown).with_highlights(highlights),
            hsla(theme.selection),
            |text| text,
        );
        div()
            .id(("post", n))
            .flex()
            .flex_col()
            .items_start()
            .gap(ui.z(STACK_GAP))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    this.post_menu(post, mine, &whole, e, window, cx);
                }),
            )
            .child(div().w_full().child(text))
            .when(edited_mark && line.edited, |d| {
                d.child(
                    div()
                        .text_size(ui.z(SMALL))
                        .text_color(hsla(theme.text_placeholder))
                        .child("edited"),
                )
            })
            .when(line.evidence > 0, |d| d.child(self.post_evidence(post, cx)))
            .into_any_element()
    }

    /// What post `post` cites: a line (its first item, or how many), a
    /// click unfolding the items.
    fn post_evidence(&self, post: OpId, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let Some(evidence) = self
            .threads
            .all
            .iter()
            .flat_map(|t| &t.posts)
            .find(|p| p.id == post)
            .and_then(|p| p.evidence.clone())
        else {
            return div();
        };
        let rows = evidence_rows(&evidence, None, &|a| self.place_name(a));
        let label = match rows.as_slice() {
            [only] => only.what.clone(),
            rows => format!("{} items of evidence", rows.len()),
        };
        let open = self.threads.unfolded.contains(&post);
        div()
            .flex()
            .flex_col()
            .items_start()
            .w_full()
            .gap(ui.z(space::S6))
            .child(
                ui.reference("post-evidence", IconName::Link, label, open)
                    .tooltip(ui.tooltip(if open { "Fold" } else { "Show the Evidence" }, None))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.unfold(post);
                        cx.notify();
                    })),
            )
            .when(open, |d| {
                d.child(
                    self.evidence_list(&evidence, None, false, None, cx)
                        .w_full(),
                )
            })
    }

    /// Suggestion `id`'s card on its own: one made in no thread, or a
    /// decided one opened from its line.
    fn render_card(&self, id: OpId, cx: &mut Context<Self>) -> AnyElement {
        match self.threads.suggestions.iter().find(|s| s.id == id) {
            Some(s) => self.suggestion_card(0, s, cx).into_any_element(),
            None => self.quiet("No such suggestion").into_any_element(),
        }
    }

    /// Suggestion `s`'s card (moment `i` of its thread): what it does, who
    /// suggested it and when, how many edits, what became of it once
    /// decided, why; each edit (a checkbox while it waits); its evidence,
    /// folded; Dismiss… and Accept while it waits.
    fn suggestion_card(&self, i: usize, s: &Suggestion, cx: &mut Context<Self>) -> Stateful<Div> {
        let ui = self.ui();
        let theme = self.theme;
        let key = s.author.key;
        let avatar = self.face(key, &self.talk_name(key));
        let edits = s.edits.len();
        let decided = s.decided_by.as_ref().map(|a| self.header_name(a.key));
        let state = state_text(s, decided.as_deref());
        let head = div()
            .flex()
            .flex_col()
            .gap(ui.z(STACK_GAP))
            .px(ui.z(space::S10))
            .py(ui.z(space::S8))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(ICON_GAP))
                    .child(icon(
                        IconName::WandSparkles,
                        ui.z(ICON),
                        hsla(theme.text_muted),
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(s.label.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x(ui.z(space::S4))
                    .pl(ui.z(UNDER_TITLE))
                    .text_size(ui.z(SMALL))
                    .text_color(hsla(theme.text_muted))
                    .child(ui.avatar(&avatar, face::META))
                    .child(format!("{} suggested", self.header_name(key)))
                    .child(ui.meta_dot())
                    .child(
                        self.clock("time", s.time.millis())
                            .text_color(hsla(theme.text_placeholder)),
                    )
                    .child(ui.meta_dot())
                    .child(format!(
                        "{edits} {}",
                        if edits == 1 { "edit" } else { "edits" }
                    )),
            )
            .children(state.map(|state| {
                div()
                    .pl(ui.z(UNDER_TITLE))
                    .text_size(ui.z(SMALL))
                    .text_color(hsla(theme.text_muted))
                    .child(state)
            }))
            .when(!s.rationale.is_empty(), |d| {
                d.child(div().pt(ui.z(space::S4)).child(s.rationale.clone()))
            });
        let unfolded = self.threads.unfolded.contains(&s.id);
        let evidence = unfolded.then(|| {
            let rechecked = self.threads.rechecked.get(&s.id).map(AsRef::as_ref);
            let asking = rechecked.is_none() && !s.evidence.items.is_empty();
            div()
                .px(ui.z(space::S10))
                .py(ui.z(space::S8))
                .child(self.evidence_list(&s.evidence, rechecked, asking, None, cx))
        });
        ui.card()
            .id(("suggestion-card", i))
            .child(head)
            .children(self.card_edits(s, cx))
            .children(evidence)
            .children(self.card_footer(s, unfolded, cx))
    }

    /// A card's proposed edits, each a row: a checkbox while it waits,
    /// what (a click goes there), moved since marked, now struck before
    /// the proposal in the code font.
    fn card_edits(&self, s: &Suggestion, cx: &mut Context<Self>) -> Vec<Div> {
        let ui = self.ui();
        let theme = self.theme;
        let engine = |key: &Key| self.engine_name(key);
        let place = |address: u64| self.place_name(address);
        let rows = edit_rows(
            s,
            &Names {
                engine: &engine,
                place: &place,
            },
        );
        let chosen = self.threads.chosen.get(&s.id).cloned().unwrap_or_default();
        let pending = s.state == SuggestionState::Pending;
        let id = s.id;
        rows.into_iter()
            .map(|row| {
                let n = row.n;
                let address = row.address;
                let what = div()
                    .id(("edit-what", n))
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S6))
                    .min_w_0()
                    .text_color(hsla(theme.text_muted))
                    .when(address.is_some(), |d| {
                        d.cursor_pointer()
                            .hover(Styled::underline)
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                if let Some(address) = address {
                                    this.talk_go(Goes::Address(address), cx);
                                }
                            }))
                    })
                    .child(row.what.clone())
                    .when(row.moved, |d| {
                        d.child(ui.tag("moved since", Tone::Of(Status::Warning)))
                    });
                let values = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x(ui.z(space::S6))
                    .font_family(self.settings.code_font.clone())
                    .text_size(ui.z(CODE_CARD))
                    .when_some(row.now, |d, now| {
                        d.child(
                            div()
                                .text_color(hsla(theme.text_placeholder))
                                .line_through()
                                .child(now),
                        )
                        .child(
                            div()
                                .text_color(hsla(theme.text_placeholder))
                                .child("\u{2192}"),
                        )
                    })
                    .child(div().text_color(hsla(theme.text)).child(row.proposed));
                div()
                    .flex()
                    .items_start()
                    .gap(ui.z(ICON_GAP))
                    .px(ui.z(space::S10))
                    .py(ui.z(space::S6))
                    .when(pending, |d| {
                        d.child(ui.checkbox(("edit-chosen", n), chosen.is_on(n)).on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.threads.chosen.entry(id).or_default().toggle(n);
                                cx.notify();
                            }),
                        ))
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap(ui.z(STACK_GAP))
                            .child(what)
                            .child(values),
                    )
            })
            .collect()
    }

    /// Evidence (a card's, a finding's): each item a hairline card of what
    /// it cites (a click goes there) over its quote in the code font (on
    /// the quote's own fill, no rule between), stale
    /// ones marked with what `rechecked` says now; a spinner by its title
    /// while `asking` it again, `recheck` (a button) at the title's right.
    pub(crate) fn evidence_list(
        &self,
        evidence: &Evidence,
        rechecked: Option<&[Rechecked]>,
        asking: bool,
        recheck: Option<Stateful<Div>>,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = self.theme;
        let rows: Vec<EvidenceRow> = evidence_rows(evidence, rechecked, &|a| self.place_name(a));
        div()
            .flex()
            .flex_col()
            .gap(self.z(6.0))
            .when(!rows.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(self.z(6.0))
                        .child(self.ui().section_header("Evidence").build())
                        .when(asking, |d| {
                            d.child(icon(
                                IconName::LoaderCircle,
                                self.z(12.0),
                                hsla(theme.text_muted),
                            ))
                        })
                        .children(recheck.map(Styled::ml_auto)),
                )
            })
            .children(rows.into_iter().enumerate().map(|(i, row)| {
                let goes = row.goes;
                let stale = row.stale.is_some();
                div()
                    .flex()
                    .flex_col()
                    .rounded(self.z(6.0))
                    .border_1()
                    .border_color(hsla(if stale {
                        theme.warning
                    } else {
                        theme.border_variant
                    }))
                    .overflow_hidden()
                    .child(
                        div()
                            .id(("evidence", i))
                            .flex()
                            .items_center()
                            .gap(self.z(6.0))
                            .px(self.z(8.0))
                            .py(self.z(4.0))
                            .when(goes.is_some(), |d| {
                                d.cursor_pointer()
                                    .hover(|s| s.text_color(hsla(theme.accent)))
                            })
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                if let Some(goes) = goes {
                                    this.talk_go(goes, cx);
                                }
                            }))
                            .child(div().flex_1().min_w_0().child(row.what.clone()))
                            .when(stale, |d| {
                                d.child(self.ui().tag("stale", Tone::Of(Status::Warning)))
                            }),
                    )
                    .children(row.quote.clone().map(|q| {
                        self.code_quote(&q)
                            .rounded(self.z(0.0))
                            .px(self.z(8.0))
                            .py(self.z(4.0))
                    }))
                    .children(row.stale.map(|now| {
                        div()
                            .flex()
                            .gap(self.z(4.0))
                            .px(self.z(8.0))
                            .py(self.z(4.0))
                            .child(self.quiet("now"))
                            .child(
                                self.code_quote(&now)
                                    .flex_1()
                                    .text_color(hsla(theme.warning)),
                            )
                    }))
            }))
    }

    /// A card's footer: its evidence's fold (if it has any); while it
    /// waits, the reason asked for its dismissal, Dismiss… and Accept
    /// (the edits chosen), off with why in the tooltip for those who may
    /// not decide.
    fn card_footer(&self, s: &Suggestion, unfolded: bool, cx: &mut Context<Self>) -> Option<Div> {
        let ui = self.ui();
        let theme = self.theme;
        let id = s.id;
        let items = s.evidence.items.len();
        let pending = s.state == SuggestionState::Pending;
        if items == 0 && !pending {
            return None;
        }
        let fold = (items > 0).then(|| {
            ui.button("card-evidence", Kind::Ghost)
                .icon(if unfolded {
                    IconName::ChevronDown
                } else {
                    IconName::ChevronRight
                })
                .label(format!(
                    "{items} {} of evidence",
                    if items == 1 { "item" } else { "items" }
                ))
                .tall()
                .build()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.unfold(id);
                    cx.notify();
                }))
        });
        let asking = self
            .threads
            .reason
            .as_ref()
            .filter(|(of, _)| *of == id)
            .map(|(_, input)| input.clone());
        let reason = asking.filter(|_| pending).map(|input| {
            div()
                .px(ui.z(space::S6))
                .rounded(ui.z(RADIUS))
                .bg(hsla(solid(theme.editor)))
                .border_1()
                .border_color(hsla(theme.border_focused))
                .child(Input::new(&input).appearance(false))
        });
        Some(
            div()
                .flex()
                .flex_col()
                .gap(ui.z(space::S6))
                // Its controls 6 from the card's edges.
                .p(ui.z(space::S6))
                .children(reason)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(ui.z(space::S6))
                        .children(fold)
                        .child(div().flex_1())
                        .when(pending, |d| d.children(self.decision_buttons(s, cx))),
                ),
        )
    }

    /// Dismiss… (its reason asked first) and Accept N; off with why in
    /// the tooltip for those who may not decide.
    fn decision_buttons(&self, s: &Suggestion, cx: &mut Context<Self>) -> [Stateful<Div>; 2] {
        let ui = self.ui();
        let id = s.id;
        let chosen = self
            .threads
            .chosen
            .get(&id)
            .cloned()
            .unwrap_or_default()
            .chosen(s.edits.len());
        let allowed = may_decide(self.collab.role()).err();
        let none = chosen.is_empty().then_some("Choose at least one edit");
        let accept_why = allowed.or(none);
        let dismiss_why = allowed;
        let tip = |why: Option<&'static str>, b: Stateful<Div>| match why {
            Some(why) => b.tooltip(move |window, cx| Tooltip::new(why).build(window, cx)),
            None => b,
        };
        let accept = tip(
            accept_why,
            ui.button("card-accept", Kind::Primary)
                .icon(IconName::Check)
                .label(if chosen.is_empty() {
                    "Accept".to_owned()
                } else {
                    format!("Accept {}", chosen.len())
                })
                .enabled(accept_why.is_none())
                .build(),
        )
        .when(accept_why.is_none(), |d| {
            d.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                let done = this.session.as_mut().map(|s| s.accept(id, &chosen));
                match done {
                    Some(Err(why)) => this.threads.error = Some(why),
                    Some(Ok(())) => {
                        this.threads.error = None;
                        this.ensure_documents();
                    }
                    None => {}
                }
                this.refresh_talk();
                cx.notify();
            }))
        });
        let asking = self
            .threads
            .reason
            .as_ref()
            .is_some_and(|(of, _)| *of == id);
        let dismiss = tip(
            dismiss_why,
            ui.button("card-dismiss", Kind::Secondary)
                .label(if asking { "Dismiss" } else { "Dismiss\u{2026}" })
                .enabled(dismiss_why.is_none())
                .build(),
        )
        .when(dismiss_why.is_none(), |d| {
            d.on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.dismiss_card(id, window, cx);
            }))
        });
        [dismiss, accept]
    }

    /// Dismiss: the reason asked first (Enter or a second Dismiss
    /// dismisses).
    fn dismiss_card(&mut self, id: OpId, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((of, input)) = self.threads.reason.take()
            && of == id
        {
            let reason = input.read(cx).value().trim().to_owned();
            if let Some(Err(why)) = self.session.as_ref().map(|s| s.dismiss(id, &reason)) {
                self.threads.error = Some(why);
            }
            self.refresh_talk();
            cx.notify();
            return;
        }
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("Why"));
        let sub = cx.subscribe_in(
            &input,
            window,
            move |this, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    this.dismiss_card(id, window, cx);
                }
            },
        );
        input.update(cx, |s, cx| s.focus(window, cx));
        self.threads.subs.push(sub);
        self.threads.reason = Some((id, input));
        cx.notify();
    }

    // ---- marks ----

    /// What a line's `mark` (its threads, findings' among them) shows, if
    /// any of them is known.
    pub(crate) fn line_mark_of(&self, mark: &Mark) -> Option<LineMark> {
        line_mark(
            mark,
            &self.threads.all,
            &self.review.findings.all,
            |thread| self.threads.unread.has(thread),
        )
    }

    /// `glyph`'s icon and colour: a thread's bubble by its state, a
    /// finding's status.
    fn glyph_look(&self, glyph: Glyph) -> (IconName, u32) {
        let theme = self.theme;
        match glyph {
            Glyph::Thread(bubble) => (
                IconName::MessageSquareText,
                match bubble {
                    Bubble::Unread => theme.accent,
                    Bubble::Read => theme.text_muted,
                    Bubble::Resolved => theme.text_placeholder,
                },
            ),
            Glyph::Finding(tone) => {
                let status = status_of(tone);
                (status.icon(), status.color(theme))
            }
        }
    }

    /// Opens `item`: a finding in the Review, a thread in the panel.
    fn open_item(&mut self, item: LineItem, window: &mut Window, cx: &mut Context<Self>) {
        match item {
            LineItem::Finding(id) => self.open_finding(id, window, cx),
            LineItem::Thread(id) => self.open_thread(id, window, cx),
        }
    }

    /// The mark of line `line` of pane `pane`, the mark column's: what
    /// `mark` shows, the whole column's width and its `row`'s height
    /// (its top left in the window) to point at. Pointed at, it opens its
    /// hover card under the row; a click opens what it shows.
    pub(crate) fn code_mark(
        &self,
        (pane, line): (PaneId, usize),
        mark: LineMark,
        row: (Point<Pixels>, f32),
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let (glyph, color) = self.glyph_look(mark.glyph);
        let dot = mark.dot.map(|glyph| self.glyph_look(glyph).1);
        let first = mark.first();
        let drawn = ui.code_mark(glyph, color, dot, self.theme.editor);
        div()
            .id(("code-mark", line))
            .absolute()
            .left(ui.z(DEBUG_COLUMN))
            .top_0()
            .w(ui.z(COLUMN))
            .h(px(row.1))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .on_hover(cx.listener(move |this, hovered: &bool, window, cx| {
                this.hover_mark((pane, line), *hovered, mark.clone(), row, window, cx);
            }))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.close_mark_card();
                if let Some(first) = first {
                    this.open_item(first, window, cx);
                }
            }))
            .child(drawn)
            .into_any_element()
    }

    /// The pointer on (or off) the mark `at`: its hover card opens after
    /// the peek's delay (not while a thread is being started), or closes
    /// once the pointer is on neither it nor the card.
    fn hover_mark(
        &mut self,
        at: (PaneId, usize),
        hovered: bool,
        mark: LineMark,
        row: (Point<Pixels>, f32),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !hovered {
            if self.threads.pointed == Some(at) {
                self.threads.pointed = None;
            }
            self.leave_mark(window, cx);
            return;
        }
        self.threads.pointed = Some(at);
        if self.threads.mark_card.as_ref().is_some_and(|c| c.at == at) {
            self.threads.mark_task = None;
            return;
        }
        let delay = Duration::from_millis(u64::from(self.settings.peek_delay_ms));
        self.threads.mark_task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |this, cx| {
                this.threads.mark_task = None;
                if this.threads.pointed == Some(at) && this.threads.composing.is_none() {
                    this.threads.mark_card = Some(MarkCard { at, mark, row });
                    this.threads.on_card = false;
                    cx.notify();
                }
            });
        }));
    }

    /// The pointer left a mark or its hover card: the card closes after
    /// a grace, unless the pointer is back on either; a card not open yet
    /// does not open.
    fn leave_mark(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.threads.mark_card.is_none() {
            self.threads.mark_task = None;
            return;
        }
        self.threads.mark_task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(CARD_GRACE).await;
            let _ = this.update(cx, |this, cx| {
                this.threads.mark_task = None;
                let back = this.threads.on_card
                    || this
                        .threads
                        .mark_card
                        .as_ref()
                        .is_some_and(|c| this.threads.pointed == Some(c.at));
                if !back {
                    this.close_mark_card();
                    cx.notify();
                }
            });
        }));
    }

    /// The mark's hover card closed.
    pub(crate) fn close_mark_card(&mut self) {
        self.threads.mark_card = None;
        self.threads.on_card = false;
        self.threads.mark_task = None;
    }

    /// `R` while a mark's hover card is open over the code that has the
    /// keys: Reply, its thread open in the panel and the reply box
    /// focused. Whether it took the key.
    pub fn mark_card_keys(
        &mut self,
        e: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(thread) = self
            .threads
            .mark_card
            .as_ref()
            .and_then(|c| c.mark.thread())
        else {
            return false;
        };
        let code = self
            .panes
            .get(&self.layout.focused())
            .is_some_and(|s| s.focus.is_focused(window));
        if !code || e.keystroke.key != "r" || e.keystroke.modifiers.modified() {
            return false;
        }
        self.close_mark_card();
        self.open_thread(thread, window, cx);
        true
    }

    /// The open mark's hover card, under its row (over it where there is
    /// no room below): a block per item (a click opens it), then Reply
    /// (`R`) and Open Thread for its first thread, Open Finding on a line
    /// with none. It never has a tooltip over it: it says what a tooltip
    /// would.
    pub(crate) fn render_mark_card(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let card = self.threads.mark_card.as_ref()?;
        let ui = self.ui();
        let theme = self.theme;
        let blocks: Vec<AnyElement> = card
            .mark
            .items
            .iter()
            .filter_map(|(item, glyph)| {
                let content = match item {
                    LineItem::Finding(id) => {
                        let finding = self.review.findings.all.iter().find(|f| f.id == *id)?;
                        self.card_finding(finding)
                    }
                    LineItem::Thread(id) => {
                        let thread = self.threads.all.iter().find(|t| t.id == *id)?;
                        self.card_thread(thread, *glyph)
                    }
                };
                Some((content, *item))
            })
            .enumerate()
            .map(|(i, (content, item))| {
                // A row of the card: its own fill under the pointer, 4
                // from the next.
                div()
                    .id(("mark-card-item", i))
                    .px(ui.z(ROW_INSIDE))
                    .py(ui.z(space::S6))
                    .rounded(ui.z(RADIUS))
                    .cursor_pointer()
                    .hover(|s| s.bg(hsla(theme.element_hover)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.close_mark_card();
                        this.open_item(item, window, cx);
                    }))
                    .child(content)
                    .into_any_element()
            })
            .collect();
        if blocks.is_empty() {
            return None;
        }
        let footer = self.mark_card_footer(&card.mark, cx);
        let (top, row_h) = card.row;
        let popover = ui
            .popover()
            .id("mark-card")
            .w(ui.z(CODE_POPOVER))
            .on_hover(cx.listener(|this, hovered: &bool, window, cx| {
                this.threads.on_card = *hovered;
                if !*hovered {
                    this.leave_mark(window, cx);
                }
            }))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(ui.z(ROW_OUTSIDE))
                    .p(ui.z(ROW_OUTSIDE))
                    .children(blocks)
                    // Apart by space, not a rule; Reply 8 from the card's
                    // edges it faces.
                    .child(
                        div()
                            .pt(ui.z(space::S8))
                            .px(ui.z(ROW_OUTSIDE))
                            .pb(ui.z(ROW_OUTSIDE))
                            .child(footer),
                    ),
            );
        Some(self.under_row(top, row_h, popover.into_any_element()))
    }

    /// A hover card's footer: Reply (`R`) and Open Thread for `mark`'s
    /// first thread, Open Finding on a line with none.
    fn mark_card_footer(&self, mark: &LineMark, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        if let Some(thread) = mark.thread() {
            let reply = ui
                .button("mark-card-reply", Kind::Secondary)
                .icon(IconName::Reply)
                .label("Reply")
                .keeps_focus()
                .build()
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.close_mark_card();
                    this.open_thread(thread, window, cx);
                }));
            let open = ui
                .link("mark-card-open", "Open thread \u{203a}")
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.close_mark_card();
                    this.show_thread(thread);
                    cx.notify();
                }));
            div()
                .flex()
                .items_center()
                .gap(ui.z(space::S6))
                .child(reply)
                .child(ui.key_label("R"))
                .child(div().flex_1())
                .child(open)
        } else {
            let first = mark.first();
            div().flex().justify_end().child(
                ui.link("mark-card-open", "Open finding \u{203a}")
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.close_mark_card();
                        if let Some(first) = first {
                            this.open_item(first, window, cx);
                        }
                    })),
            )
        }
    }

    /// `popover` under a row of the code (`top` its top left in the window,
    /// `row_h` its height), 4 apart; over it, as far, where there is no
    /// room below.
    pub(crate) fn under_row(
        &self,
        top: Point<Pixels>,
        row_h: f32,
        popover: AnyElement,
    ) -> AnyElement {
        let gap = self.z(space::S4);
        // The anchor switches to the bottom where the window ends: the row
        // and the gap above the popover, the gap alone below it.
        deferred(
            anchored()
                .position(top)
                .child(div().pt(px(row_h) + gap).pb(gap).child(popover)),
        )
        .with_priority(1)
        .into_any_element()
    }

    /// A finding's block in a hover card: its status and title, its line
    /// (kind, status and by whom, who filed it and when).
    fn card_finding(&self, finding: &Finding) -> Div {
        let ui = self.ui();
        let (zone, now) = self.talk_clock();
        let status = status_of(status_shown(&finding.status).tone);
        let meta = findings::card_meta(
            finding,
            |key| self.header_name(key),
            |time| local_clock(time, now, &zone),
        );
        div()
            .flex()
            .flex_col()
            .gap(ui.z(STACK_GAP))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(ICON_GAP))
                    .child(ui.status_icon(status, ICON).flex_none())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(shown_name(&finding.title)),
                    ),
            )
            .child(self.card_meta_line(meta).pl(ui.z(UNDER_TITLE)))
    }

    /// A thread's block in a hover card: its bubble, who wrote its first
    /// post and when, the post (three lines at most), who is in it and its
    /// line (posts, the last word, suggestions).
    fn card_thread(&self, thread: &Thread, glyph: Glyph) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let (zone, now) = self.talk_clock();
        let (bubble, color) = self.glyph_look(glyph);
        let first = thread.posts.iter().find(|p| p.deleted.is_none());
        let faces: Vec<_> = thread_summary(thread)
            .participants
            .iter()
            .map(|&key| self.face(key, &self.talk_name(key)))
            .collect();
        let header = div()
            .flex()
            .items_center()
            .gap(ui.z(ICON_GAP))
            .child(icon(bubble, ui.z(ICON), hsla(color)))
            .children(first.map(|post| {
                let key = post.author.key;
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .gap(ui.z(AVATAR_GAP))
                    .min_w_0()
                    .child(
                        ui.avatar(&self.face(key, &self.talk_name(key)), face::POST)
                            .flex_none(),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.header_name(key)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(theme.text_placeholder))
                            .child(local_clock(post.time.millis(), now, &zone)),
                    )
            }));
        let text = first.map_or_else(
            || thread.quote.trim().to_owned(),
            |post| mark_mentions(&post.body, &self.mentioned(&post.mentions)).text,
        );
        let meta = card_meta(
            thread,
            |key| self.header_name(key),
            |time| local_clock(time, now, &zone),
        );
        div()
            .flex()
            .flex_col()
            .gap(ui.z(STACK_GAP))
            .child(header)
            .child(div().pl(ui.z(UNDER_TITLE)).line_clamp(3).child(text))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S6))
                    .pl(ui.z(UNDER_TITLE))
                    .min_w_0()
                    .when(!faces.is_empty(), |d| {
                        d.child(ui.facepile(&faces, face::META, theme.elevated))
                    })
                    .child(self.card_meta_line(meta)),
            )
    }

    /// A hover card's small line: muted, on one line.
    fn card_meta_line(&self, text: String) -> Div {
        let ui = self.ui();
        div()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .text_size(ui.z(SMALL))
            .line_height(ui.z(SMALL_LINE))
            .text_color(hsla(self.theme.text_muted))
            .child(text)
    }

    /// The cursor line's hint at its end, in the UI's small type and the
    /// muted text: a bubble if it has threads of its own, their posts,
    /// the last word and its time, how many findings.
    pub(crate) fn mark_hint(&self, mark: &LineMark) -> Div {
        let ui = self.ui();
        let muted = hsla(self.theme.text_muted);
        let (zone, now) = self.talk_clock();
        let hint = line_hint(mark, &self.threads.all);
        let text = hint.text(
            |key| self.header_name(key),
            |time| local_clock(time, now, &zone),
        );
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(ui.z(space::S4))
            .ml(ui.z(space::S16))
            .font_family(self.settings.ui_font.clone())
            .text_size(ui.z(SMALL))
            .text_color(muted)
            .when(hint.threads > 0, |d| {
                d.child(icon(IconName::MessageSquareText, ui.z(ICON_SMALL), muted))
            })
            .child(text)
    }

    /// Start Thread's popover, under the line the thread is being started
    /// on: where (`New thread on loop_sum · line 12`), the box for its
    /// first post with `@` and its keys, who it may mention under it while
    /// `@` offers them, why it was refused. Escape or a press outside it
    /// leaves it.
    pub(crate) fn render_start_popover(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let new = self.threads.composing.as_ref()?;
        let input = self.threads.start.as_ref()?;
        let (top, row_h) = self.start_place(new)?;
        let ui = self.ui();
        let theme = self.theme;
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        let typed = !input.read(cx).value().trim().is_empty();
        let send = ui
            .icon_button("start-send", IconName::SendHorizontal)
            .enabled(typed)
            .lit(typed)
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip("Start Thread", Some("Enter".to_owned())))
            .when(typed, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.send_start(window, cx);
                }))
            });
        let mention = ui
            .icon_button("start-mention", IconName::AtSign)
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip("Mention Someone", Some("@".to_owned())))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                if let Some(input) = this.threads.start.clone() {
                    type_mention(&input, window, cx);
                }
            }));
        let composer = ui
            .composer(input)
            .focused(focused)
            .in_place()
            .tool(mention)
            .send(send, "Esc cancel \u{b7} \u{23ce} start thread")
            .build();
        // Who `@` offers, in the popover under the box: a menu over it
        // would fall outside the popover.
        let offered = self
            .threads
            .start_completion
            .as_ref()
            .map(|c| self.completion_rows(c, Self::pick_start, cx));
        let weak = cx.entity().downgrade();
        let popover = ui
            .popover()
            .id("start-thread")
            .w(ui.z(CODE_POPOVER))
            .dismissed_by(move |window, cx| {
                let _ = weak.update(cx, |this, cx| this.cancel_start(window, cx));
            })
            .child(ui.popover_header(format!("New thread on {}", new.title)))
            .child(
                // A control in it: the same air on every side.
                ui.popover_section(true)
                    .p(ui.z(INSET))
                    .child(composer)
                    .children(new.error.clone().map(|why| {
                        div()
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(theme.error))
                            .child(why)
                    })),
            )
            .children(offered.map(|rows| {
                // A menu's rows, flush, under the box's section.
                div()
                    .flex()
                    .flex_col()
                    .px(ui.z(space::S4))
                    .pb(ui.z(space::S4))
                    .children(rows)
            }));
        Some(self.under_row(top, row_h, popover.into_any_element()))
    }

    /// Row `i` of Start Thread's completion pressed.
    fn pick_start(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.threads.start.clone() {
            Completion::pick(&mut self.threads.start_completion, i, &input, window, cx);
            cx.notify();
        }
    }

    /// Where Start Thread's popover goes: under its line, at the text's
    /// left edge (its row's top left in the window, and its height); in
    /// the graph, at the pane's top left.
    fn start_place(&self, new: &Composing) -> Option<(Point<Pixels>, f32)> {
        let state = self.panes.get(&new.pane)?;
        let b = state.bounds.get();
        let inset = self.z(INSET);
        let Some(row) = new.row else {
            return Some((point(b.origin.x + inset, b.origin.y + inset), 0.0));
        };
        let (left, row_h, anchor) = match self.layout.active(new.pane)? {
            kind @ TabKind::C { .. } => {
                let document = self.document(kind)?;
                (
                    self.c_text_left(new.pane, document),
                    self.row(self.settings.c_line_height),
                    state.c.scroll.anchor,
                )
            }
            TabKind::Listing => (
                self.listing_left(),
                self.row(self.settings.listing_line_height),
                state.listing.scroll.anchor,
            ),
            TabKind::Settings
            | TabKind::Console
            | TabKind::Terminal(_)
            | TabKind::Strings
            | TabKind::Xrefs { .. }
            | TabKind::Struct(_)
            | TabKind::Found(_)
            | TabKind::Folder(_) => return None,
        };
        // Kept in the pane while its line is scrolled out of it.
        let y = (f(row) - f(anchor.line)) * row_h - anchor.offset;
        let y = y.clamp(0.0, (f32::from(b.size.height) - row_h).max(0.0));
        Some((point(b.origin.x + px(left), b.origin.y + px(y)), row_h))
    }

    /// The status bar's threads button (left, beside the session), the
    /// threads' notification place: the dot as the chat icon's (the accent
    /// for new threads and replies unread, red for a mention unread). A
    /// click opens the newest mention's thread, else the newest unread
    /// one, else shows or hides the panel (as Ctrl+K D).
    pub fn threads_status(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        self.session.as_ref()?;
        let theme = self.theme;
        let on = self.panel_shown(Panel::Threads);
        let title = commands::lookup(Command::Threads).map_or("", |i| i.title);
        Some(
            div()
                .id("threads-toggle")
                .relative()
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(self.z(ICON_BUTTON))
                .rounded(self.z(4.0))
                .when(on, |d| d.bg(hsla(theme.element_selected)))
                .hover(|s| s.bg(hsla(theme.element_hover)))
                .tooltip(self.key_tooltip(title, Command::Threads))
                .on_mouse_down(MouseButton::Left, |_, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                })
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    match this.threads.unread.newest() {
                        Some(thread) => this.open_thread(thread, window, cx),
                        None => this.run(Command::Threads, window, cx),
                    }
                }))
                .child(icon(
                    IconName::MessageSquareText,
                    self.z(ICON),
                    hsla(if on { theme.text } else { theme.text_muted }),
                ))
                .children(
                    self.threads
                        .unread
                        .dot()
                        .map(|dot| self.notification_dot(dot)),
                )
                .into_any_element(),
        )
    }

    /// The colour of `key`'s avatar on this theme.
    pub fn person_color(&self, key: PublicKey) -> Hsla {
        let name = self.talk_name(key);
        avatar::color(&self.collab.colours.avatar(key, &name), self.theme.dark)
    }

    /// The colour of `key`'s avatar on this theme, as `0xRRGGBBAA`.
    pub fn person_rgba(&self, key: PublicKey) -> u32 {
        let name = self.talk_name(key);
        let slot = self.collab.colours.avatar(key, &name).slot;
        (avatar_rgb(slot, self.theme.dark) << 8) | 0xff
    }
}

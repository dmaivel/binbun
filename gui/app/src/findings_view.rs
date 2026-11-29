//! The review panel's findings: what people and agents filed about the
//! program, for a person to review (its other side is the changes).
//!
//! - **The list**: the open findings, this person's or all; of a kind or
//!   any; in the function at the cursor or anywhere; newest first. A row:
//!   its status's icon in its tone and its title, over its kind (a
//!   vulnerability's severity in its color), where it is, who filed it (a
//!   small avatar, an agent named), how long ago. Open | Mine | All say
//!   how many each shows. J/K or Down/Up move the row selected while the
//!   panel has the focus (not a text field); Enter or a click opens it.
//! - **A finding open** (Escape or the back button goes back to the list,
//!   its row kept selected): its title (its author retitles it in place);
//!   its properties in two columns: its status with why, and Confirm,
//!   Reject… and Close… (each asking why, Close offering Reported, Fixed,
//!   Done), Reopen; its kind and a vulnerability's severity (menus for its
//!   author); where it is (a click goes there); who filed it and who set
//!   its status. Then its body; its evidence as cards with Recheck; its
//!   activity as a timeline; its comments as cards and the reply box (`@`
//!   offers the participants).
//! - **Marks**: a gutter mark of a finding's thread is the finding's, in
//!   its status's tone; a click opens it here.
//!
//! A refused write is said under the panel, as the threads say theirs.

use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

use binbun_gui_view::collab::{local_full, shown_name};
use binbun_gui_view::findings::{
    self, CLOSE_PICKS, KINDS, Mark, Move, SEVERITIES, Shown, Tone, activity_mark, activity_text,
    ago, kind_text, mark_tip, moves, severity_text, status_shown,
};
use binbun_gui_view::session::Session;
use binbun_gui_view::talk::{PostGroup, group_posts, mentions_in};
use binbun_session::journal::{OpId, PublicKey};
use binbun_session::talk::{
    Author, Finding, FindingKind, FindingOp, FindingStatus, Say, Severity, Thread,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputEvent, InputState, TextareaState};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, Div, ElementId, Entity, FocusHandle, Focusable, FontWeight,
    HighlightStyle, KeyDownEvent, Keystroke, MouseButton, ScrollHandle, Stateful, StyledText,
    Subscription, Window, div, px,
};

use crate::context_menu::Run as MenuRun;
use crate::icons::icon;
use crate::review_view::{CONTROL, FACE, META};
use crate::right_dock::Panel;
use crate::theme::hsla;
use crate::threads_view::Completion;
use crate::workspace::{ICON, Workspace};

/// Which side the review panel shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Side {
    /// The findings.
    #[default]
    Findings,
    /// The changes.
    Changes,
}

/// A reason being asked for a move (Reject, Close).
struct Asking {
    /// Of which finding.
    finding: OpId,
    /// The move.
    verdict: Move,
    /// Its box.
    input: Entity<InputState>,
}

/// The findings' side of the review panel.
#[derive(Default)]
pub struct FindingsUi {
    /// Every finding, in the order filed, as of the last event.
    pub all: Vec<Finding>,
    /// Open, Mine or All.
    shown: Shown,
    /// Of this kind only, if one.
    kind: Option<FindingKind>,
    /// In the function at the cursor only, else anywhere.
    function: bool,
    /// The row selected.
    selected: Option<OpId>,
    /// The finding open.
    open: Option<OpId>,
    /// A reason being asked.
    asking: Option<Asking>,
    /// The title being edited: of which finding, its box.
    title: Option<(OpId, Entity<InputState>)>,
    /// The reply box of the finding open.
    reply: Option<Entity<TextareaState>>,
    /// The `@` completion open under the reply box.
    completion: Option<Completion>,
    /// The findings whose evidence was asked again.
    asked: HashSet<OpId>,
    /// The list's scroll (a row moved to is scrolled into view).
    scroll: ScrollHandle,
    /// The panel's focus (its keys).
    focus: Option<FocusHandle>,
    /// The boxes' subscriptions.
    subs: Vec<Subscription>,
}

impl std::fmt::Debug for FindingsUi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingsUi")
            .field("selected", &self.selected)
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

/// A menu's choice: what it runs.
fn run(f: impl Fn(&mut Workspace) + 'static) -> MenuRun {
    Rc::new(move |this: &mut Workspace, _: &mut Window, _: &mut Context<Workspace>| f(this))
}

impl Workspace {
    /// The findings taken again from the session (on talk, as the panel
    /// opens; the gutters' marks read them too).
    pub fn take_findings(&mut self) {
        self.review.findings.all = self
            .session
            .as_ref()
            .map(Session::findings)
            .unwrap_or_default();
    }

    /// The finding whose thread is `thread`, if one is.
    pub(crate) fn finding_of_thread(&self, thread: OpId) -> Option<&Finding> {
        self.review.findings.all.iter().find(|f| f.thread == thread)
    }

    /// The finding open, if any.
    fn finding_open(&self) -> Option<&Finding> {
        let open = self.review.findings.open?;
        self.review.findings.all.iter().find(|f| f.id == open)
    }

    /// The thread of the finding the review panel shows open, if it shows.
    pub(crate) fn finding_thread_shown(&self) -> Option<OpId> {
        if !self.panel_shown(Panel::Review) || self.review.side != Side::Findings {
            return None;
        }
        self.finding_open().map(|f| f.thread)
    }

    /// The panel's focus handle, made once.
    pub(crate) fn findings_focus(&mut self, cx: &mut Context<Self>) -> FocusHandle {
        self.review
            .findings
            .focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone()
    }

    /// The focus back on the panel (its keys), off a box.
    fn focus_findings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let focus = self.findings_focus(cx);
        window.focus(&focus, cx);
    }

    /// Opens finding `id` in the review panel: its row selected, what is
    /// new in its thread seen, the panel focused.
    pub fn open_finding(&mut self, id: OpId, window: &mut Window, cx: &mut Context<Self>) {
        self.review.side = Side::Findings;
        self.open_panel(Panel::Review);
        let findings = &mut self.review.findings;
        findings.open = Some(id);
        findings.selected = Some(id);
        findings.asking = None;
        findings.title = None;
        findings.completion = None;
        if let Some(reply) = findings.reply.clone() {
            reply.update(cx, |s, cx| s.set_value("", window, cx));
        }
        if let Some(thread) = self.finding_thread_shown() {
            self.threads.unread.seen(thread);
        }
        self.focus_findings(window, cx);
        cx.notify();
    }

    /// Back to the list, the row kept selected and in view.
    fn finding_back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let findings = &mut self.review.findings;
        findings.open = None;
        findings.asking = None;
        findings.title = None;
        findings.completion = None;
        let rows = self.finding_ids();
        let at = self
            .review
            .findings
            .selected
            .and_then(|selected| rows.iter().position(|row| *row == selected));
        if let Some(at) = at {
            self.review.findings.scroll.scroll_to_item(at);
        }
        self.focus_findings(window, cx);
        cx.notify();
    }

    /// The findings the list shows, newest first.
    fn finding_rows(&self) -> Vec<&Finding> {
        let Some(session) = &self.session else {
            return Vec::new();
        };
        let f = &self.review.findings;
        let within = self.finding_within(session);
        findings::listed(&f.all, f.shown, f.kind, within.as_ref(), session.identity())
    }

    /// The threads of the function at the cursor while the list keeps to
    /// it (none: anywhere).
    fn finding_within(&self, session: &Session) -> Option<BTreeSet<OpId>> {
        self.review.findings.function.then(|| {
            self.current_address()
                .and_then(|a| self.listing.as_ref()?.function_of(a))
                .map(|(_, entry)| session.threads_of(entry).iter().map(|t| t.id).collect())
                .unwrap_or_default()
        })
    }

    /// How many findings Open, Mine and All show, of the kind and where
    /// the list keeps to.
    fn finding_tally(&self) -> findings::Tally {
        let Some(session) = &self.session else {
            return findings::Tally::default();
        };
        let f = &self.review.findings;
        let within = self.finding_within(session);
        findings::tally(&f.all, f.kind, within.as_ref(), session.identity())
    }

    /// The ids of the rows the list shows.
    fn finding_ids(&self) -> Vec<OpId> {
        self.finding_rows().iter().map(|f| f.id).collect()
    }

    /// One row `down` (else up) in the list, scrolled into view.
    fn finding_step(&mut self, down: bool) {
        let rows = self.finding_ids();
        let next = findings::step(&rows, self.review.findings.selected, down);
        self.review.findings.selected = next;
        if let Some(at) = next.and_then(|next| rows.iter().position(|row| *row == next)) {
            self.review.findings.scroll.scroll_to_item(at);
        }
    }

    /// Whether one of the panel's boxes has the focus (a reason, a title,
    /// the reply, a comment being edited).
    fn finding_field_focused(&self, window: &Window, cx: &Context<Self>) -> bool {
        let f = &self.review.findings;
        let focused = |handle: FocusHandle| handle.is_focused(window);
        f.asking
            .as_ref()
            .is_some_and(|a| focused(a.input.read(cx).focus_handle(cx)))
            || f.title
                .as_ref()
                .is_some_and(|(_, input)| focused(input.read(cx).focus_handle(cx)))
            || f.reply
                .as_ref()
                .is_some_and(|input| focused(input.read(cx).focus_handle(cx)))
            || self.editing_post(window, cx)
    }

    /// The panel's keys: J/K and Down/Up move the row selected and Enter
    /// opens it while the panel has the focus; Escape leaves a box (a
    /// reason or a title given up), else goes back to the list. Whether it
    /// took the key.
    fn findings_key(
        &mut self,
        e: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if e.keystroke.modifiers.modified() {
            return false;
        }
        let panel = self
            .review
            .findings
            .focus
            .as_ref()
            .is_some_and(|focus| focus.is_focused(window));
        let open = self.review.findings.open.is_some();
        if e.keystroke.key == "escape" {
            if panel && open {
                self.finding_back(window, cx);
                return true;
            }
            if !self.finding_field_focused(window, cx) || self.review.findings.completion.is_some()
            {
                return false;
            }
            let f = &self.review.findings;
            let focused = |input: Option<&Entity<InputState>>| {
                input.is_some_and(|input| input.read(cx).focus_handle(cx).is_focused(window))
            };
            let reason = focused(f.asking.as_ref().map(|a| &a.input));
            let title = focused(f.title.as_ref().map(|(_, input)| input));
            if reason {
                self.review.findings.asking = None;
            }
            if title {
                self.review.findings.title = None;
            }
            self.focus_findings(window, cx);
            cx.notify();
            return true;
        }
        if !panel || open {
            return false;
        }
        match e.keystroke.key.as_str() {
            "j" | "down" => self.finding_step(true),
            "k" | "up" => self.finding_step(false),
            "enter" => {
                let selected = self.review.findings.selected;
                match selected.filter(|id| self.finding_ids().contains(id)) {
                    Some(id) => self.open_finding(id, window, cx),
                    None => return false,
                }
            }
            _ => return false,
        }
        cx.notify();
        true
    }

    /// A write's outcome: a refusal said under the panel; the findings
    /// taken again.
    fn finding_written(&mut self, done: Option<Result<(), String>>) {
        match done {
            Some(Ok(())) => self.threads.error = None,
            Some(Err(why)) => self.threads.error = Some(why),
            None => {}
        }
        self.take_findings();
    }

    /// Sets finding `id`'s status.
    fn set_finding_status(&mut self, id: OpId, status: FindingStatus) {
        let done = self
            .session
            .as_ref()
            .map(|s| s.set_finding_status(id, status));
        self.finding_written(done);
    }

    /// Changes finding `id` by `op` (a title, kind or severity).
    fn change_finding(&mut self, id: OpId, op: FindingOp) {
        let done = self.session.as_ref().map(|s| s.change_finding(id, op));
        self.finding_written(done);
    }

    /// A move's button: Confirm and Reopen at once, Reject and Close
    /// asking why first (pressed again: asked no more).
    fn move_finding(
        &mut self,
        id: OpId,
        verdict: Move,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !verdict.asks() {
            self.review.findings.asking = None;
            self.set_finding_status(id, verdict.status(""));
            cx.notify();
            return;
        }
        let asked = self
            .review
            .findings
            .asking
            .as_ref()
            .is_some_and(|a| a.finding == id && a.verdict == verdict);
        if asked {
            self.review.findings.asking = None;
            self.focus_findings(window, cx);
            cx.notify();
            return;
        }
        let placeholder = match verdict {
            Move::Close => "How: reported, fixed, done",
            Move::Reject | Move::Confirm | Move::Reopen => "Why it is wrong",
        };
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        let sub = cx.subscribe_in(
            &input,
            window,
            |this, input, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => {
                    let reason = input.read(cx).value().to_string();
                    this.give_reason(&reason, window, cx);
                }
                InputEvent::Change => cx.notify(),
                InputEvent::Focus | InputEvent::Blur => {}
            },
        );
        input.update(cx, |s, cx| s.focus(window, cx));
        self.review.findings.subs.push(sub);
        self.review.findings.asking = Some(Asking {
            finding: id,
            verdict,
            input,
        });
        cx.notify();
    }

    /// The reason asked given (none typed: still asked).
    fn give_reason(&mut self, reason: &str, window: &mut Window, cx: &mut Context<Self>) {
        if reason.trim().is_empty() {
            return;
        }
        let Some(asking) = self.review.findings.asking.take() else {
            return;
        };
        self.set_finding_status(asking.finding, asking.verdict.status(reason));
        self.focus_findings(window, cx);
        cx.notify();
    }

    /// Retitles finding `id` in place: its box focused with the title
    /// selected, Enter saves it, Escape (or going back to the list) gives
    /// it up. A blur does not: the box loses its focus path for a frame as
    /// it is first drawn.
    fn edit_finding_title(
        &mut self,
        id: OpId,
        title: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let len = title.len();
        let input = cx.new(|cx| InputState::new(window, cx).default_value(title.clone()));
        let sub = cx.subscribe_in(
            &input,
            window,
            move |this, input, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => {
                    let now = input.read(cx).value().trim().to_owned();
                    this.review.findings.title = None;
                    if now != title {
                        this.change_finding(id, FindingOp::Title(now));
                    }
                    this.focus_findings(window, cx);
                    cx.notify();
                }
                InputEvent::Change | InputEvent::Focus | InputEvent::Blur => {}
            },
        );
        input.update(cx, |s, cx| {
            s.set_selected_range(0..len, cx);
            s.focus(window, cx);
        });
        self.review.findings.subs.push(sub);
        self.review.findings.title = Some((id, input));
        cx.notify();
    }

    /// Asks finding `id`'s evidence again.
    fn recheck_finding(&mut self, id: OpId) {
        self.threads.rechecked.remove(&id);
        self.review.findings.asked.insert(id);
        if let Some(session) = &self.session {
            session.recheck_finding(id);
        }
    }

    /// The reply box of the finding open (Enter posts in its thread,
    /// Shift+Enter breaks the line, `@` completes a participant), made
    /// once with its key interception.
    pub(crate) fn finding_reply_box(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TextareaState> {
        if let Some(input) = &self.review.findings.reply {
            return input.clone();
        }
        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(1, 8)
                .submit_on_enter(true)
                .placeholder("Comment")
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
                        this.review.findings.completion =
                            Completion::offer(&text, cursor, &this.participants());
                        cx.notify();
                    }
                    InputEvent::PressEnter { shift: true, .. }
                    | InputEvent::Focus
                    | InputEvent::Blur => {}
                    InputEvent::PressEnter { .. } => this.send_comment(window, cx),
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
                    this.finding_completion_key(&event.keystroke, window, cx)
                })
                .unwrap_or(false);
            if taken {
                cx.stop_propagation();
            }
        });
        self.review.findings.subs.push(changes);
        self.review.findings.subs.push(keys);
        self.review.findings.reply = Some(input.clone());
        input
    }

    /// A key while the `@` completion is open over the focused reply box:
    /// Up and Down move, Enter and Tab take, Escape closes. Whether it
    /// took the key.
    fn finding_completion_key(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(input) = self.review.findings.reply.clone() else {
            return false;
        };
        if keystroke.modifiers.modified() || !input.read(cx).focus_handle(cx).is_focused(window) {
            return false;
        }
        let taken = Completion::key(
            &mut self.review.findings.completion,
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

    /// Enter in the reply box: the comment posted in the finding's
    /// thread, the mentions it names taken.
    fn send_comment(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(input) = self.review.findings.reply.clone() else {
            return;
        };
        let body = input.read(cx).value().trim().to_owned();
        let Some(thread) = self.finding_open().map(|f| f.thread) else {
            return;
        };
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
                self.review.findings.completion = None;
                input.update(cx, |s, cx| s.set_value("", window, cx));
                self.refresh_talk();
            }
            Err(why) => self.threads.error = Some(why),
        }
        cx.notify();
    }

    // ---- drawing ----

    /// The color of a status's `tone`.
    fn tone_color(&self, tone: Tone) -> u32 {
        match tone {
            Tone::Open => self.theme.accent,
            Tone::Confirmed => self.theme.success,
            Tone::Rejected => self.theme.error,
            Tone::Closed => self.theme.text_muted,
        }
    }

    /// The icon of a status's `tone`.
    const fn tone_icon(tone: Tone) -> IconName {
        match tone {
            Tone::Open => IconName::CircleDot,
            Tone::Confirmed => IconName::CircleCheck,
            Tone::Rejected => IconName::CircleX,
            Tone::Closed => IconName::CircleMinus,
        }
    }

    /// The icon of a status's `tone` in its color, `size` square.
    fn tone_mark(&self, tone: Tone, size: f32) -> gpui_kit::Svg {
        icon(
            Self::tone_icon(tone),
            self.z(size),
            hsla(self.tone_color(tone)),
        )
    }

    /// `agent`, the script or agent that acted for `key`, kept unless
    /// `key` is an agent's own (its name says it already).
    fn acted_for(&self, key: PublicKey, agent: Option<String>) -> Option<String> {
        agent.filter(|_| !self.is_agent(key))
    }

    /// `author` as the conversation names them (an agent acting for a
    /// person after their name).
    fn author_name(&self, author: &Author) -> String {
        let name = self.talk_name(author.key);
        match self.acted_for(author.key, author.agent()) {
            Some(agent) => format!("{name} \u{2022} {agent}"),
            None => name,
        }
    }

    /// The findings' side: `switch` over the filters and the list, or the
    /// finding open; the last write's error; the reply box under a finding.
    pub(crate) fn render_findings(
        &self,
        switch: Div,
        focus: &FocusHandle,
        reply: &Entity<TextareaState>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let open = self.finding_open();
        let header = open.is_none().then(|| self.findings_header(cx));
        let body: Vec<AnyElement> = match open {
            Some(finding) => vec![self.render_finding(finding, cx)],
            None => self.finding_list(focus.is_focused(window), cx),
        };
        let listing = open.is_none();
        let input = open.map(|_| self.finding_composer(reply, cx));
        div()
            .id("review")
            // A press in the panel gives it the keys (gpui focuses what
            // tracks a focus as it is pressed; a box pressed keeps them).
            .track_focus(focus)
            .size_full()
            .flex()
            .flex_col()
            .capture_key_down(cx.listener(|this, e: &KeyDownEvent, window, cx| {
                if this.findings_key(e, window, cx) {
                    cx.stop_propagation();
                }
            }))
            .child(switch)
            .children(header)
            .child(
                div()
                    .id("findings-body")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.review.findings.scroll)
                    .when(listing, |d| d.p(self.z(4.0)))
                    .when(!listing, |d| d.px(self.z(12.0)).py(self.z(10.0)))
                    .children(body),
            )
            .children(self.review_error())
            .children(input)
            .into_any_element()
    }

    /// The list's filters: Open | Mine | All with their counts; the kind,
    /// Function | All.
    fn findings_header(&self, cx: &mut Context<Self>) -> Div {
        let f = &self.review.findings;
        let mut kinds: Vec<(String, bool, MenuRun)> = vec![(
            "Any".to_owned(),
            f.kind.is_none(),
            run(|this| this.review.findings.kind = None),
        )];
        kinds.extend(KINDS.iter().map(|&kind| {
            (
                kind_text(kind).to_owned(),
                f.kind == Some(kind),
                run(move |this| this.review.findings.kind = Some(kind)),
            )
        }));
        let label = f.kind.map_or("Any kind", kind_text);
        let kind = self.dock_menu("findings-kind", label, kinds, cx);
        let shown = f.shown;
        let tally = self.finding_tally();
        let view = |id: &'static str, label: &str, to: Shown| {
            self.segment(id, label, Some(tally.of(to)), shown == to)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review.findings.shown = to;
                    cx.notify();
                }))
        };
        let function = f.function;
        let scope = |id: &'static str, label: &str, to: bool| {
            self.segment(id, label, None, function == to)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review.findings.function = to;
                    cx.notify();
                }))
        };
        self.review_filter_bar()
            .child(
                self.segment_bar([
                    view("findings-open", "Open", Shown::Open),
                    view("findings-mine", "Mine", Shown::Mine),
                    view("findings-all", "All", Shown::All),
                ])
                .w_full(),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(self.z(4.0))
                    .child(kind)
                    .child(
                        self.segment_bar([
                            scope("findings-function", "Function", true),
                            scope("findings-anywhere", "Anywhere", false),
                        ])
                        .ml_auto(),
                    ),
            )
    }

    /// The list's rows (the one selected lit, edged while the panel has
    /// the keys), or why there are none.
    fn finding_list(&self, focused: bool, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let rows = self.finding_rows();
        if rows.is_empty() {
            let f = &self.review.findings;
            let filtered = f.shown != Shown::All || f.kind.is_some() || f.function;
            let why = if f.all.is_empty() {
                "No findings yet"
            } else if filtered {
                "No findings match the filters"
            } else {
                "No findings"
            };
            return vec![
                self.quiet(why)
                    .px(self.z(6.0))
                    .py(self.z(12.0))
                    .into_any_element(),
            ];
        }
        let selected = self.review.findings.selected;
        rows.iter()
            .enumerate()
            .map(|(i, finding)| {
                self.finding_row(i, finding, selected == Some(finding.id), focused, cx)
            })
            .collect()
    }

    /// A finding's kind, and a vulnerability's severity in its color, as
    /// a row's second line says them.
    fn kind_words(&self, finding: &Finding) -> Div {
        let severity = finding
            .severity
            .filter(|_| finding.kind == FindingKind::Vulnerability);
        div()
            .flex()
            .flex_none()
            .gap(self.z(4.0))
            .child(kind_text(finding.kind))
            .children(severity.map(|severity| {
                div()
                    .text_color(hsla(self.severity_color(severity)))
                    .child(severity_text(severity))
            }))
    }

    /// The color of a severity's tag: the error's for the worst.
    fn severity_color(&self, severity: Severity) -> u32 {
        match severity {
            Severity::Critical | Severity::High => self.theme.error,
            Severity::Medium => self.theme.text,
            Severity::Low | Severity::Info => self.theme.text_muted,
        }
    }

    /// Who `author` is as a second line says it: a small avatar, their
    /// name, `•` and the agent that acted for them if one did.
    fn author_words(&self, author: &Author) -> Div {
        let name = self.talk_name(author.key);
        let face = self.face(author.key, &name);
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(4.0))
            .child(self.avatar_circle(&face, FACE))
            .child(name)
            .children(self.acted_for(author.key, author.agent()).map(|agent| {
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(4.0))
                    .child(self.meta_dot())
                    .child(icon(
                        IconName::Bot,
                        self.z(12.0),
                        hsla(self.theme.text_muted),
                    ))
                    .child(agent)
            }))
    }

    /// How long ago `time` (Unix milliseconds) was (`3h ago`), its full
    /// time in the tooltip.
    fn finding_time(&self, id: impl Into<ElementId>, time: u64) -> Stateful<Div> {
        let (zone, now) = self.talk_clock();
        let full = local_full(time, &zone);
        div()
            .id(id)
            .flex_none()
            .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
            .child(ago(time, now))
    }

    /// The thread of `finding`, if taken.
    fn thread_of(&self, finding: &Finding) -> Option<&Thread> {
        self.threads.all.iter().find(|t| t.id == finding.thread)
    }

    /// A row of the list: its status's icon and its title over its kind,
    /// where, who and when; lit when selected, edged while the panel has
    /// the keys. A click opens it.
    fn finding_row(
        &self,
        i: usize,
        finding: &Finding,
        selected: bool,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let id = finding.id;
        let status = status_shown(&finding.status);
        let place = self.thread_of(finding).map(|t| self.anchor_of(t).text);
        let tip = match &status.reason {
            Some(reason) => format!("{}: {reason}", status.text),
            None => status.text.to_owned(),
        };
        let title = div()
            .flex()
            .items_center()
            .gap(self.z(6.0))
            .child(
                div()
                    .id(("finding-status", i))
                    .flex_none()
                    .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                    .child(self.tone_mark(status.tone, ICON)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .when(status.tone == Tone::Closed, |d| {
                        d.text_color(hsla(theme.text_muted))
                    })
                    .child(shown_name(&finding.title)),
            );
        let by = div()
            .flex()
            .items_center()
            .gap(self.z(4.0))
            .pl(self.z(ICON + 6.0))
            .min_w_0()
            .whitespace_nowrap()
            .text_size(self.z(META))
            .text_color(hsla(theme.text_muted))
            .child(self.kind_words(finding))
            .children(place.into_iter().flat_map(|place| {
                [
                    self.meta_dot(),
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .child(place),
                ]
            }))
            .child(self.meta_dot())
            .child(self.author_words(&finding.author))
            .child(self.meta_dot())
            .child(self.finding_time(("finding-age", i), finding.time.millis()));
        div()
            .id(("finding-row", i))
            .flex()
            .flex_none()
            .flex_col()
            .gap(self.z(2.0))
            .px(self.z(6.0))
            .py(self.z(5.0))
            .rounded(self.z(4.0))
            .border_1()
            .border_color(hsla(if selected && focused {
                theme.border_focused
            } else {
                0
            }))
            .when(selected, |d| d.bg(hsla(theme.element_selected)))
            .when(!selected, |d| d.hover(|d| d.bg(hsla(theme.element_hover))))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.open_finding(id, window, cx);
            }))
            .child(title)
            .child(by)
            .into_any_element()
    }

    /// The finding open: its title over its properties (and the reason
    /// asked), its body, its evidence, its activity, its comments.
    fn render_finding(&self, finding: &Finding, cx: &mut Context<Self>) -> AnyElement {
        let mine = self
            .session
            .as_ref()
            .is_some_and(|s| s.identity() == finding.author.key);
        let thread = self.thread_of(finding);
        let me = self.session.as_ref().map(Session::identity);
        // The first post is the body; the posts after it its comments.
        let (body, comments) = thread
            .and_then(|t| t.posts.split_first())
            .zip(me)
            .map(|((first, rest), me)| {
                (
                    group_posts(std::slice::from_ref(first), me),
                    group_posts(rest, me),
                )
            })
            .unwrap_or_default();
        let body = body
            .iter()
            .flat_map(|group| self.render_posts(0, group, cx))
            .collect::<Vec<_>>();
        let asking = self
            .review
            .findings
            .asking
            .as_ref()
            .filter(|a| a.finding == finding.id);
        div()
            .flex()
            .flex_col()
            .gap(self.z(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(self.z(12.0))
                    .child(self.finding_title(finding, mine, cx))
                    .child(self.finding_properties(finding, mine, thread, cx))
                    .children(asking.map(|a| self.finding_reason(a, cx))),
            )
            .when(!body.is_empty(), |d| {
                d.child(div().flex().flex_col().gap(self.z(6.0)).children(body))
            })
            .when(!finding.evidence.items.is_empty(), |d| {
                d.child(self.finding_evidence(finding, cx))
            })
            .children(self.finding_activity(finding))
            .when(!comments.is_empty(), |d| {
                d.child(self.finding_comments(&comments, cx))
            })
            .into_any_element()
    }

    /// The comments under a finding: each an author's posts as a hairline
    /// card, its author, the agent they acted with and when atop.
    fn finding_comments(&self, comments: &[PostGroup], cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let cards = comments.iter().enumerate().map(|(k, group)| {
            let i = k + 1;
            let name = self.talk_name(group.author);
            let face = self.face(group.author, &name);
            let agent = self.acted_for(group.author, group.agent.clone());
            div()
                .flex()
                .flex_col()
                .gap(self.z(4.0))
                .px(self.z(10.0))
                .py(self.z(8.0))
                .rounded(self.z(6.0))
                .border_1()
                .border_color(hsla(theme.border_variant))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(self.z(4.0))
                        .text_size(self.z(META))
                        .text_color(hsla(theme.text_muted))
                        .child(self.avatar_circle(&face, FACE))
                        .child(div().text_color(hsla(theme.text)).child(name))
                        .children(agent.map(|agent| {
                            div()
                                .flex()
                                .items_center()
                                .gap(self.z(4.0))
                                .child("with")
                                .child(icon(IconName::Bot, self.z(12.0), hsla(theme.text_muted)))
                                .child(div().text_color(hsla(theme.text)).child(agent))
                        }))
                        .child(self.finding_time(("comment-time", i), group.time).ml_auto()),
                )
                .children(self.render_posts(i, group, cx))
        });
        let posts: usize = comments.iter().map(|group| group.posts.len()).sum();
        div()
            .flex()
            .flex_col()
            .gap(self.z(6.0))
            .child(
                div()
                    .flex()
                    .gap(self.z(4.0))
                    .child(self.review_section("Comments"))
                    .child(self.quiet(posts.to_string()).text_size(self.z(META))),
            )
            .children(cards)
    }

    /// The way back to the list over the title, large (its author's box
    /// while retitling; a click on it retitles).
    fn finding_title(&self, finding: &Finding, mine: bool, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let back = self
            .quiet_button(
                "finding-back",
                IconName::ChevronLeft,
                "Findings",
                false,
                true,
            )
            .ml(self.z(-6.0))
            .tooltip(|window, cx| Tooltip::new("Back to the findings (Escape)").build(window, cx))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.finding_back(window, cx);
            }));
        let editing = self
            .review
            .findings
            .title
            .as_ref()
            .filter(|(id, _)| *id == finding.id);
        let title = if let Some((_, input)) = editing {
            div()
                .w_full()
                .px(self.z(6.0))
                .rounded(self.z(4.0))
                .bg(hsla(theme.editor))
                .border_1()
                .border_color(hsla(theme.border_focused))
                .child(Input::new(input).appearance(false))
                .into_any_element()
        } else {
            let id = finding.id;
            let now = finding.title.clone();
            div()
                .id("finding-title")
                .w_full()
                .text_size(self.z(16.0))
                .line_height(self.z(22.0))
                .font_weight(FontWeight::SEMIBOLD)
                .child(shown_name(&finding.title))
                .when(mine, |d| {
                    d.cursor_pointer()
                        .hover(|s| s.text_color(hsla(theme.accent)))
                        .tooltip(|window, cx| Tooltip::new("Retitle").build(window, cx))
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.edit_finding_title(id, now.clone(), window, cx);
                        }))
                })
                .into_any_element()
        };
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap(self.z(4.0))
            .child(back)
            .child(title)
    }

    /// The properties under the title, a label column beside a value
    /// column: its status and moves, kind, a vulnerability's severity,
    /// where it is, who filed it, who set its status.
    fn finding_properties(
        &self,
        finding: &Finding,
        mine: bool,
        thread: Option<&Thread>,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = finding.id;
        let kind = if mine {
            let choices = KINDS
                .iter()
                .map(|&kind| {
                    (
                        kind_text(kind).to_owned(),
                        kind == finding.kind,
                        run(move |this| this.change_finding(id, FindingOp::Kind(kind))),
                    )
                })
                .collect();
            self.dock_menu("finding-kind", kind_text(finding.kind), choices, cx)
                .ml(self.z(-6.0))
                .into_any_element()
        } else {
            div().child(kind_text(finding.kind)).into_any_element()
        };
        let vulnerability = finding.kind == FindingKind::Vulnerability;
        let severity = vulnerability.then(|| self.finding_severity(finding, mine, cx));
        let filed = self
            .author_words(&finding.author)
            .gap(self.z(4.0))
            .child(self.meta_dot())
            .child(
                self.finding_time("finding-filed", finding.time.millis())
                    .text_color(hsla(self.theme.text_muted)),
            );
        div()
            .flex()
            .flex_col()
            .gap(self.z(2.0))
            .child(self.property("Status", self.finding_status(finding, cx)))
            .child(self.property("Kind", kind))
            .children(severity.map(|severity| self.property("Severity", severity)))
            .children(thread.map(|thread| self.property("Place", self.finding_place(thread, cx))))
            .child(self.property("Filed by", filed))
            .children(
                finding
                    .status_by
                    .as_ref()
                    .map(|by| self.property("Status set by", self.author_words(by))),
            )
    }

    /// A property: `label` muted in the label column, `value` beside it.
    fn property(&self, label: &str, value: impl IntoElement) -> Div {
        div()
            .flex()
            .items_start()
            .gap(self.z(8.0))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .w(self.z(84.0))
                    .h(self.z(CONTROL))
                    .text_size(self.z(META))
                    .text_color(hsla(self.theme.text_muted))
                    .child(label.to_owned()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .justify_center()
                    .flex_1()
                    .min_w_0()
                    .min_h(self.z(CONTROL))
                    .child(value),
            )
    }

    /// The icon of a move's button: the status it sets.
    const fn move_icon(verdict: Move) -> IconName {
        match verdict {
            Move::Confirm => IconName::CircleCheck,
            Move::Reject => IconName::CircleX,
            Move::Close => IconName::CircleMinus,
            Move::Reopen => IconName::CircleDot,
        }
    }

    /// The status in its tone with why, over the moves offered (the one
    /// asking its reason lit).
    fn finding_status(&self, finding: &Finding, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let id = finding.id;
        let status = status_shown(&finding.status);
        let line = div()
            .flex()
            .items_center()
            .gap(self.z(4.0))
            .min_h(self.z(CONTROL))
            .text_color(hsla(self.tone_color(status.tone)))
            .child(self.tone_mark(status.tone, 13.0))
            .child(status.text);
        let asking = self
            .review
            .findings
            .asking
            .as_ref()
            .filter(|a| a.finding == id);
        let buttons = moves(&finding.status)
            .into_iter()
            .enumerate()
            .map(|(k, verdict)| {
                let lit = asking.is_some_and(|a| a.verdict == verdict);
                self.quiet_button(
                    ("finding-move", k),
                    Self::move_icon(verdict),
                    verdict.title(),
                    lit,
                    true,
                )
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.move_finding(id, verdict, window, cx);
                }))
            });
        div()
            .flex()
            .flex_col()
            .child(line)
            .children(
                status
                    .reason
                    .map(|reason| div().text_color(hsla(theme.text_muted)).child(reason)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(self.z(2.0))
                    .ml(self.z(-6.0))
                    .children(buttons),
            )
    }

    /// The reason asked: Close's quick picks, its box, Cancel and the
    /// move (off until a reason is typed).
    fn finding_reason(&self, asking: &Asking, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let typed = !asking.input.read(cx).value().trim().is_empty();
        let close = asking.verdict == Move::Close;
        let picks = close.then(|| {
            self.segment_bar(CLOSE_PICKS.iter().enumerate().map(|(k, &pick)| {
                self.segment(("finding-pick", k), pick, None, false)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.give_reason(pick, window, cx);
                    }))
            }))
            .self_start()
        });
        let done = self
            .talk_button(
                "finding-reason-done",
                if close { "Close" } else { "Reject" },
                true,
                typed,
            )
            .when(typed, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    let reason = this
                        .review
                        .findings
                        .asking
                        .as_ref()
                        .map(|a| a.input.read(cx).value().to_string())
                        .unwrap_or_default();
                    this.give_reason(&reason, window, cx);
                }))
            });
        let cancel = self
            .talk_button("finding-reason-cancel", "Cancel", false, true)
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.review.findings.asking = None;
                this.focus_findings(window, cx);
                cx.notify();
            }));
        div()
            .flex()
            .flex_col()
            .gap(self.z(6.0))
            .px(self.z(10.0))
            .py(self.z(8.0))
            .rounded(self.z(6.0))
            .border_1()
            .border_color(hsla(theme.border_variant))
            .child(self.review_section(if close {
                "How was it closed?"
            } else {
                "Why is it wrong?"
            }))
            .children(picks)
            .child(
                div()
                    .px(self.z(6.0))
                    .rounded(self.z(4.0))
                    .bg(hsla(theme.editor))
                    .border_1()
                    .border_color(hsla(theme.border_control))
                    .child(Input::new(&asking.input).appearance(false)),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(self.z(6.0))
                    .child(cancel)
                    .child(done),
            )
    }

    /// Where the finding is (a click goes there), a pin before it, over
    /// its line's text.
    fn finding_place(&self, thread: &Thread, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let anchor = self.anchor_of(thread);
        let goes = anchor.goes;
        let quote = (!thread.quote.trim().is_empty()).then(|| self.code_quote(&thread.quote));
        div()
            .flex()
            .flex_col()
            .gap(self.z(4.0))
            .min_w_0()
            .child(
                div()
                    .id("finding-place")
                    .flex()
                    .items_center()
                    .gap(self.z(4.0))
                    .min_w_0()
                    .min_h(self.z(CONTROL))
                    .when(goes.is_some(), |d| {
                        d.cursor_pointer()
                            .hover(|s| s.text_color(hsla(theme.accent)))
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(goes) = goes {
                            this.talk_go(goes, cx);
                        }
                    }))
                    .child(icon(IconName::MapPin, self.z(12.0), hsla(theme.text_muted)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(anchor.text),
                    )
                    .when(anchor.detached, |d| {
                        d.child(self.tag("detached", theme.text_muted))
                    }),
            )
            .children(quote)
    }

    /// A vulnerability's severity: its author's menu (None among them),
    /// in its color for the others.
    fn finding_severity(
        &self,
        finding: &Finding,
        mine: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = finding.id;
        let label = finding.severity.map_or("No severity", severity_text);
        if !mine {
            let color = finding
                .severity
                .map_or(self.theme.text_muted, |s| self.severity_color(s));
            return div()
                .text_color(hsla(color))
                .child(label)
                .into_any_element();
        }
        let set = |severity: Option<Severity>| {
            run(move |this| this.change_finding(id, FindingOp::Severity(severity)))
        };
        let mut choices: Vec<(String, bool, MenuRun)> = SEVERITIES
            .iter()
            .map(|&severity| {
                (
                    severity_text(severity).to_owned(),
                    finding.severity == Some(severity),
                    set(Some(severity)),
                )
            })
            .collect();
        choices.push(("None".to_owned(), finding.severity.is_none(), set(None)));
        self.dock_menu("finding-severity", label, choices, cx)
            .ml(self.z(-6.0))
            .when_some(finding.severity, |d, severity| {
                d.text_color(hsla(self.severity_color(severity)))
            })
            .into_any_element()
    }

    /// Its evidence (a click goes to what an item cites) with Recheck,
    /// what has changed since marked once asked.
    fn finding_evidence(&self, finding: &Finding, cx: &mut Context<Self>) -> Div {
        let id = finding.id;
        let rechecked = self.threads.rechecked.get(&id).map(AsRef::as_ref);
        let asking = rechecked.is_none() && self.review.findings.asked.contains(&id);
        let recheck = self
            .quiet_button(
                "finding-recheck",
                IconName::RotateCw,
                "Recheck",
                false,
                !asking,
            )
            .tooltip(|window, cx| {
                Tooltip::new(
                    "Ask the evidence again: what no longer says what was quoted is marked",
                )
                .build(window, cx)
            })
            .when(!asking, |d| {
                d.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.recheck_finding(id);
                    cx.notify();
                }))
            });
        self.evidence_list(&finding.evidence, rechecked, asking, Some(recheck), cx)
    }

    /// The icon and color of a step's `mark` on the timeline.
    fn activity_glyph(&self, mark: Mark) -> (IconName, u32) {
        let muted = self.theme.text_muted;
        match mark {
            Mark::Filed => (IconName::CirclePlus, muted),
            Mark::Status(tone) => (Self::tone_icon(tone), self.tone_color(tone)),
            Mark::Title => (IconName::Pencil, muted),
            Mark::Kind => (IconName::Shapes, muted),
            Mark::Evidence => (IconName::Quote, muted),
        }
    }

    /// Its activity as a timeline (none if it has none): each step its
    /// mark on a hairline joining them, who and what they did, how long
    /// ago.
    fn finding_activity(&self, finding: &Finding) -> Option<Div> {
        let theme = self.theme;
        let last = finding.activity.len().checked_sub(1)?;
        let rows = finding.activity.iter().enumerate().map(|(k, activity)| {
            let (glyph, color) = self.activity_glyph(activity_mark(&activity.op));
            let more = k < last;
            // Who in the text color, what they did muted, wrapping as one.
            let who = self.author_name(&activity.by);
            let text = format!("{who} {}", activity_text(activity));
            let name = HighlightStyle {
                color: Some(hsla(theme.text)),
                ..HighlightStyle::default()
            };
            div()
                .flex()
                .gap(self.z(8.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_none()
                        .items_center()
                        .w(self.z(14.0))
                        .child(div().flex().items_center().h(self.z(18.0)).child(icon(
                            glyph,
                            self.z(12.0),
                            hsla(color),
                        )))
                        .when(more, |d| {
                            d.child(div().w(px(1.0)).flex_1().bg(hsla(theme.border)))
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .items_start()
                        .gap(self.z(6.0))
                        .when(more, |d| d.pb(self.z(6.0)))
                        .line_height(self.z(18.0))
                        .text_size(self.z(META))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(hsla(theme.text_muted))
                                .child(
                                    StyledText::new(text).with_highlights([(0..who.len(), name)]),
                                ),
                        )
                        .child(
                            self.finding_time(("finding-activity", k), activity.time.millis())
                                .text_color(hsla(theme.text_muted)),
                        ),
                )
        });
        Some(
            div()
                .flex()
                .flex_col()
                .gap(self.z(6.0))
                .child(self.review_section("Activity"))
                .child(div().flex().flex_col().children(rows)),
        )
    }

    /// The reply box under the finding open, the `@` completion over it.
    fn finding_composer(&self, reply: &Entity<TextareaState>, cx: &mut Context<Self>) -> Div {
        let typed = !reply.read(cx).value().trim().is_empty();
        let send = self
            .composer_button("finding-send", IconName::SendHorizontal, typed, typed)
            .tooltip(self.keyed_tooltip("Send", Some("Enter".to_owned())))
            .when(typed, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.send_comment(window, cx);
                }))
            });
        let completion = self
            .review
            .findings
            .completion
            .as_ref()
            .map(|c| self.render_completion(c));
        self.composer(reply, completion, [send])
            .when(self.right_dock.lowest(Panel::Review), |d| {
                d.rounded_b(self.island_corner())
            })
    }

    /// The gutter's mark of a line one of whose threads is `finding`'s: a
    /// speech mark in its status's tone, its title and status in the
    /// tooltip; a click opens it in the review panel.
    pub(crate) fn finding_mark(
        &self,
        id: impl Into<ElementId>,
        finding: &Finding,
        (x, row_h): (f32, f32),
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let color = self.tone_color(status_shown(&finding.status).tone);
        let tip = mark_tip(finding);
        let open = finding.id;
        let size = (f32::from(self.z(11.0))).min(row_h - 2.0);
        div()
            .id(id)
            .absolute()
            .left(px(x))
            .top(px(((row_h - size) / 2.0).round()))
            .size(px(size))
            .cursor_pointer()
            .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.open_finding(open, window, cx);
            }))
            .child(icon(IconName::MessageSquareText, px(size), hsla(color)))
            .into_any_element()
    }
}

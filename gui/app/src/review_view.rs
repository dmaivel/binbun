//! The review panel in the right dock (`Ctrl+K H`), switched by its tabs
//! between the findings (`findings_view`, first) and the changes of the
//! program: a dense list, newest first, under the day they were made, an
//! undo or a redo noted on the step it undid or made again. A layout saved
//! with the History panel opens it on the changes.
//!
//! - **A row** (two lines): its kind of edit's icon and what it did (an
//!   agent call's intent); who (a small avatar), when, how many edits, its
//!   undos and redos, a check if this person reviewed it and the others
//!   who did as small avatars. Pointed at or open, its actions at its
//!   right: Revert (all of it, or Revert Chosen while some edits are
//!   checked) and Mark Reviewed (lit once reviewed: a click unmarks). A
//!   click opens it.
//! - **Open**: what its last revert kept because it changed since; its
//!   edits by kind as `before → after` (renames past five counted, a click
//!   shows all), each with a checkbox; the functions it touches (a click
//!   goes there), each with its C before the change against after it (C
//!   Before/After: the change's own values, not what came later), made
//!   off the UI thread and kept, as a bordered diff.
//! - **The header**: All | Not Reviewed with their counts, whose (Everyone
//!   or an author), the kind of edit, the function (a C pane's History
//!   button sets it, its chip removes it), Mark Shown Reviewed.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use binbun_gui_view::View;
use binbun_gui_view::collab::local_full;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::review::{
    self, DiffLine, EditGroup, EditKind, Facts, Filters, Glyph, KindFilter, Listed, Piece, Row,
};
use binbun_gui_view::session::Session;
use binbun_gui_view::talk::{Goes, Names, history_line};
use binbun_session::HistoryEntry;
use binbun_session::journal::{ChangeId, Key, PublicKey};
use gpui_kit::assets::IconName;
use gpui_kit::component::input::TextareaState;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, Div, ElementId, Entity, FocusHandle, FontWeight, MouseButton,
    MouseDownEvent, SharedString, Stateful, Window, div,
};

use crate::context_menu::OwnItem;
use crate::context_menu::Run as MenuRun;
use crate::findings_view::{FindingsUi, Side};
use crate::icons::icon;
use crate::right_dock::Panel;
use crate::theme::{hsla, with_alpha};
use crate::workspace::{ICON, ICON_BUTTON, Workspace};

/// The size of the panel's secondary text: a row's second line, a day's
/// title, a section's.
pub(crate) const META: f32 = 11.5;

/// The size of a small avatar on a row's second line.
pub(crate) const FACE: f32 = 14.0;

/// The height of the panel's small controls (segments, menus, buttons).
pub(crate) const CONTROL: f32 = 20.0;

/// How far a row's second line and its open part are indented: under its
/// title, past its icon.
const INDENT: f32 = ICON + 6.0;

/// A function's C before a change against after it, as far as made.
#[derive(Clone, Debug)]
enum Before {
    /// Being made.
    Making,
    /// The diff, before against after (empty: the same).
    Diff(Arc<[DiffLine]>),
    /// The change wrote nothing the C prints from what is kept.
    NotKept,
    /// Why it could not be made.
    Failed(String),
}

/// The review panel's state.
#[derive(Debug, Default)]
pub struct ReviewUi {
    /// The side shown: the findings or the changes.
    pub side: Side,
    /// The findings' side.
    pub findings: FindingsUi,
    /// The history, newest first, as of the last event while it shows.
    history: Vec<HistoryEntry>,
    /// Who marked each change reviewed.
    reviews: BTreeMap<ChangeId, Vec<PublicKey>>,
    /// Each listed change's kinds of edit and functions (kept: a change
    /// does not change; cleared as the binary is analysed anew).
    pub facts: BTreeMap<ChangeId, Facts>,
    /// The filters.
    filters: Filters,
    /// The changes open.
    open: HashSet<ChangeId>,
    /// The changes showing every rename.
    every_name: HashSet<ChangeId>,
    /// Each change's edits checked, by number.
    chosen: HashMap<ChangeId, BTreeSet<usize>>,
    /// The C befores shown, by change and function entry.
    before_shown: HashSet<(ChangeId, u64)>,
    /// The C befores made, by change and function entry.
    before: HashMap<(ChangeId, u64), Before>,
    /// How many edits each change's last revert kept (changed since).
    kept: HashMap<ChangeId, usize>,
}

/// The icon of a row's glyph.
const fn glyph_icon(glyph: Glyph) -> IconName {
    match glyph {
        Glyph::Kind(EditKind::Names) => IconName::PencilLine,
        Glyph::Kind(EditKind::Comments) => IconName::MessageSquare,
        Glyph::Kind(EditKind::NumberForms) => IconName::Hash,
        Glyph::Kind(EditKind::Types) => IconName::Braces,
        Glyph::Kind(EditKind::Prototypes) => IconName::SquareFunction,
        Glyph::Kind(EditKind::Corrections) => IconName::Wrench,
        Glyph::Kind(EditKind::Other) => IconName::Bookmark,
        Glyph::Several => IconName::Layers,
        Glyph::Undo => IconName::Undo2,
        Glyph::Redo => IconName::Redo2,
    }
}

impl Workspace {
    /// The history taken again from the session while the review shows
    /// (as it opens, as the history grows), with the review marks and
    /// each new change's kinds and functions.
    pub fn review_history(&mut self) {
        let Some(session) = &self.session else {
            self.review = ReviewUi::default();
            return;
        };
        if !self.right_dock.is_open(Panel::Review) {
            return;
        }
        self.review.history = session.history();
        self.review.reviews = session.reviews();
        for entry in review::listed(&self.review.history) {
            if let Entry::Vacant(slot) = self.review.facts.entry(entry.id) {
                slot.insert(Facts::of(
                    &session.edits_of(entry.id),
                    session.functions_of(entry.id),
                ));
            }
        }
    }

    /// The review opened on the changes of the function at `entry`.
    fn review_function(&mut self, entry: u64) {
        self.review.filters.function = Some(entry);
        self.review.side = Side::Changes;
        self.open_panel(Panel::Review);
    }

    /// A C pane's History button: the review of its function's changes.
    pub fn review_button(&self, id: PaneId, cx: &mut Context<Self>) -> Option<AnyElement> {
        let entry = self.document(self.layout.active(id)?)?.entry;
        let theme = self.theme;
        Some(
            div()
                .id(("review-function", id.0))
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(self.z(ICON_BUTTON))
                .rounded(self.z(4.0))
                .cursor_pointer()
                .hover(|s| s.bg(hsla(theme.element_hover)))
                .tooltip(|window, cx| {
                    Tooltip::new("History: this function's changes").build(window, cx)
                })
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review_function(entry);
                    cx.notify();
                }))
                .child(icon(
                    IconName::FileClock,
                    self.z(ICON),
                    hsla(theme.text_muted),
                ))
                .into_any_element(),
        )
    }

    /// Reverts change `id`: the edits checked, else all; what it kept
    /// said under it.
    fn revert_change(&mut self, id: ChangeId) {
        let chosen: Option<Vec<usize>> = self
            .review
            .chosen
            .get(&id)
            .filter(|chosen| !chosen.is_empty())
            .map(|chosen| chosen.iter().copied().collect());
        let Some(session) = self.session.as_mut() else {
            return;
        };
        match session.undo_change(id, chosen.as_deref()) {
            Ok(Some(undone)) => {
                self.threads.error = None;
                self.review.kept.insert(id, undone.skipped.len());
                self.review.chosen.remove(&id);
                self.review.before.retain(|(change, _), _| *change != id);
                self.ensure_documents();
            }
            Ok(None) => self.threads.error = Some("Nothing left to revert".to_owned()),
            Err(why) => self.threads.error = Some(why),
        }
        self.review_history();
    }

    /// Marks `ids` reviewed by this person, or not.
    fn mark_changes(&mut self, ids: &[ChangeId], reviewed: bool) {
        if ids.is_empty() {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        match session.mark_reviewed(ids, reviewed) {
            Ok(()) => self.threads.error = None,
            Err(why) => self.threads.error = Some(why),
        }
        self.review_history();
    }

    /// Shows or hides the C of the function at `entry` before change
    /// `id`, made off the UI thread the first time.
    fn toggle_before(&mut self, id: ChangeId, entry: u64, cx: &mut Context<Self>) {
        let key = (id, entry);
        if self.review.before_shown.remove(&key) {
            return;
        }
        self.review.before_shown.insert(key);
        if self.review.before.contains_key(&key) {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let Some(function) = session.database().and_then(|db| db.function_at(entry)) else {
            self.review
                .before
                .insert(key, Before::Failed(format!("No function at {entry:X}")));
            return;
        };
        let core = session.core();
        self.review.before.insert(key, Before::Making);
        let made = cx.background_executor().spawn(async move {
            match core.change_documents(function, View::Reading, id) {
                Ok(Some((before, after))) => {
                    Before::Diff(review::line_diff(&before.text, &after.text).into())
                }
                Ok(None) => Before::NotKept,
                Err(why) => Before::Failed(why),
            }
        });
        cx.spawn(async move |this, cx| {
            let made = made.await;
            let _ = this.update(cx, |this, cx| {
                this.review.before.insert(key, made);
                cx.notify();
            });
        })
        .detach();
    }

    // ---- drawing: the panel's parts ----

    /// The review panel: its Findings | Changes tabs over the side shown
    /// (`focus` the findings' keys, `reply` their comment box).
    pub(crate) fn render_review(
        &self,
        focus: &FocusHandle,
        reply: &Entity<TextareaState>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let switch = self.review_switch(cx);
        match self.review.side {
            Side::Findings => self.render_findings(switch, focus, reply, window, cx),
            Side::Changes => self.render_changes(switch, cx),
        }
    }

    /// Findings | Changes as the panel's tabs, the side shown underlined.
    fn review_switch(&self, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let side = self.review.side;
        let tab = |id: &'static str, label: &'static str, to: Side| {
            let on = side == to;
            div()
                .id(id)
                .flex()
                .items_center()
                .h_full()
                .border_b_2()
                .border_color(hsla(if on { theme.accent } else { 0 }))
                .text_color(hsla(if on { theme.text } else { theme.text_muted }))
                .cursor_pointer()
                .hover(|s| s.text_color(hsla(theme.text)))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review.side = to;
                    match to {
                        Side::Findings => this.take_findings(),
                        Side::Changes => this.review_history(),
                    }
                    cx.notify();
                }))
                .child(label)
        };
        self.dock_toolbar()
            .gap(self.z(14.0))
            .child(tab("review-side-findings", "Findings", Side::Findings))
            .child(tab("review-side-changes", "Changes", Side::Changes))
    }

    /// The last write's error, under a side of the panel.
    pub(crate) fn review_error(&self) -> Option<Div> {
        self.threads.error.clone().map(|e| {
            div()
                .px(self.z(10.0))
                .py(self.z(6.0))
                .text_color(hsla(self.theme.error))
                .child(e)
        })
    }

    /// The filters' bar of a side: its rows of controls, a hairline under
    /// it.
    pub(crate) fn review_filter_bar(&self) -> Div {
        div()
            .flex()
            .flex_none()
            .flex_col()
            .gap(self.z(6.0))
            .px(self.z(10.0))
            .py(self.z(8.0))
            .border_b_1()
            .border_color(hsla(self.theme.border_variant))
    }

    /// One segment of a [`Workspace::segment_bar`]: `label`, then `count`
    /// muted, lit when `on`.
    pub(crate) fn segment(
        &self,
        id: impl Into<ElementId>,
        label: &str,
        count: Option<usize>,
        on: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_1()
            .items_center()
            .justify_center()
            .gap(self.z(4.0))
            .h_full()
            .px(self.z(8.0))
            .whitespace_nowrap()
            .cursor_pointer()
            .text_color(hsla(if on { theme.text } else { theme.text_muted }))
            .when(on, |d| d.bg(hsla(theme.element_selected)))
            .when(!on, |d| d.hover(|s| s.bg(hsla(theme.element_hover))))
            .child(label.to_owned())
            .children(count.map(|n| {
                div()
                    .text_size(self.z(META))
                    .text_color(hsla(theme.text_muted))
                    .child(n.to_string())
            }))
    }

    /// Segments joined in one hairline frame, as the settings' choices
    /// are.
    pub(crate) fn segment_bar(&self, segments: impl IntoIterator<Item = Stateful<Div>>) -> Div {
        div()
            .flex()
            .flex_none()
            .h(self.z(CONTROL))
            .rounded(self.z(4.0))
            .border_1()
            .border_color(hsla(self.theme.border))
            .overflow_hidden()
            .children(segments)
    }

    /// A small button of the panel: `glyph` and `label` muted, lit (the
    /// text color on the selected background) when `on`; off (the
    /// placeholder color, no pointer) unless `enabled`.
    pub(crate) fn quiet_button(
        &self,
        id: impl Into<ElementId>,
        glyph: IconName,
        label: &str,
        on: bool,
        enabled: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        let color = if !enabled {
            theme.text_placeholder
        } else if on {
            theme.text
        } else {
            theme.text_muted
        };
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(4.0))
            .h(self.z(CONTROL))
            .px(self.z(6.0))
            .rounded(self.z(4.0))
            .whitespace_nowrap()
            .text_color(hsla(color))
            .when(on && enabled, |d| d.bg(hsla(theme.element_selected)))
            .when(enabled, |d| {
                d.cursor_pointer()
                    .hover(|s| s.bg(hsla(theme.element_hover)).text_color(hsla(theme.text)))
            })
            .child(icon(glyph, self.z(13.0), hsla(color)))
            .when(!label.is_empty(), |d| d.child(label.to_owned()))
    }

    /// A muted `•` between the parts of a row's second line.
    pub(crate) fn meta_dot(&self) -> Div {
        div()
            .flex_none()
            .text_color(hsla(self.theme.text_placeholder))
            .child("\u{2022}")
    }

    /// A small title over a part of a list, an open change or a finding.
    pub(crate) fn review_section(&self, title: &str) -> Div {
        div()
            .text_size(self.z(META))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(hsla(self.theme.text_muted))
            .child(title.to_owned())
    }

    /// A filter's button: `label` and a chevron, opening a menu of
    /// `choices` (each one's title, whether it is the one set, the filters
    /// it sets).
    fn review_menu(
        &self,
        id: &'static str,
        label: &str,
        choices: Vec<(String, bool, Filters)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let choices = choices
            .into_iter()
            .map(|(title, on, filters)| {
                let run: MenuRun = Rc::new(
                    move |this: &mut Self, _: &mut Window, _: &mut Context<Self>| {
                        this.review.filters = filters.clone();
                    },
                );
                (title, on, run)
            })
            .collect();
        self.dock_menu(id, label, choices, cx)
    }

    /// A menu's button of the dock: `label` and a chevron, borderless,
    /// opening a menu of `choices` (each one's title, whether it is the one
    /// set, what it runs).
    pub(crate) fn dock_menu(
        &self,
        id: &'static str,
        label: &str,
        choices: Vec<(String, bool, MenuRun)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(2.0))
            .h(self.z(CONTROL))
            .px(self.z(6.0))
            .rounded(self.z(4.0))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    let items = choices
                        .iter()
                        .map(|(title, on, run)| {
                            let run = Rc::clone(run);
                            let mut item = OwnItem::new(title.clone(), move |this, window, cx| {
                                run(this, window, cx);
                                cx.notify();
                            });
                            item.checked = *on;
                            item
                        })
                        .collect();
                    this.toggle_own_menu(id, e.position, items, window, cx);
                }),
            )
            .child(label.to_owned())
            .child(icon(
                IconName::ChevronDown,
                self.z(12.0),
                hsla(theme.text_muted),
            ))
    }

    // ---- drawing: the changes ----

    /// The changes: the filters over them, the rows under their days, the
    /// last write's error under them; `switch` on top.
    fn render_changes(&self, switch: Div, cx: &mut Context<Self>) -> AnyElement {
        let listed = self
            .session
            .as_ref()
            .map(Session::identity)
            .map(|me| {
                review::rows(
                    &self.review.history,
                    &self.review.reviews,
                    &self.review.facts,
                    me,
                    &self.review.filters,
                )
            })
            .unwrap_or_default();
        let header = self.review_header(&listed, cx);
        let (zone, now) = self.talk_clock();
        let empty = listed.rows.is_empty();
        let mut list = div().flex().flex_col().px(self.z(4.0)).pb(self.z(8.0));
        let mut r = 0;
        for day in review::days(listed.rows, now, &zone) {
            list = list.child(
                self.review_section(&day.title)
                    .px(self.z(6.0))
                    .pt(self.z(12.0))
                    .pb(self.z(4.0)),
            );
            for row in &day.rows {
                list = list.child(self.review_row(r, row, cx));
                r += 1;
            }
        }
        if empty {
            let filtered = self.review.filters != Filters::default();
            list = list.child(
                self.quiet(if filtered {
                    "No changes match the filters"
                } else {
                    "No changes yet"
                })
                .px(self.z(6.0))
                .py(self.z(12.0)),
            );
        }
        div()
            .id("review")
            .size_full()
            .flex()
            .flex_col()
            .child(switch)
            .child(header)
            .child(
                div()
                    .id("review-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(list),
            )
            .children(self.review_error())
            .into_any_element()
    }

    /// The filters: All | Not Reviewed with their counts; whose, the kind
    /// of edit, the function's chip; Mark Shown Reviewed.
    fn review_header(&self, listed: &Listed, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let filters = &self.review.filters;
        let with = |change: &dyn Fn(&mut Filters)| {
            let mut f = filters.clone();
            change(&mut f);
            f
        };
        let mut authors = vec![(
            "Everyone".to_owned(),
            filters.author.is_none(),
            with(&|f| f.author = None),
        )];
        authors.extend(
            review::authors(&self.review.history)
                .into_iter()
                .map(|key| {
                    (
                        self.talk_name(key),
                        filters.author == Some(key),
                        with(&|f| f.author = Some(key)),
                    )
                }),
        );
        let author = filters
            .author
            .map_or_else(|| "Everyone".to_owned(), |key| self.talk_name(key));
        let kinds = KindFilter::ALL
            .iter()
            .map(|&kind| {
                (
                    kind.title().to_owned(),
                    filters.kind == kind,
                    with(&|f| f.kind = kind),
                )
            })
            .collect();
        let unreviewed = filters.unreviewed;
        let switch = |id: &'static str, label: &str, count: usize, to: bool| {
            self.segment(id, label, Some(count), unreviewed == to)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review.filters.unreviewed = to;
                    cx.notify();
                }))
        };
        let shown = review::unreviewed(&listed.rows);
        let any = !shown.is_empty();
        // Beside the function's chip only its icon: the row stays one line.
        let compact = filters.function.is_some();
        let mark = self
            .quiet_button(
                "review-mark-shown",
                IconName::CheckCheck,
                if compact { "" } else { "Mark shown reviewed" },
                false,
                any,
            )
            .ml_auto()
            .tooltip(|window, cx| {
                Tooltip::new("Mark every change shown reviewed by you").build(window, cx)
            })
            .when(any, |d| {
                d.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.mark_changes(&shown, true);
                    cx.notify();
                }))
            });
        self.review_filter_bar()
            .child(
                self.segment_bar([
                    switch("review-all", "All", listed.all, false),
                    switch("review-unreviewed", "Not reviewed", listed.unreviewed, true),
                ])
                .w_full(),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(self.z(2.0))
                    .text_color(hsla(theme.text))
                    .child(self.review_menu("review-author", &author, authors, cx))
                    .child(self.review_menu("review-kind", filters.kind.title(), kinds, cx))
                    .children(self.review_chip(cx))
                    .child(mark),
            )
    }

    /// The function filter's chip (none while it is unset): its name, a
    /// click removes it.
    fn review_chip(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let theme = self.theme;
        let entry = self.review.filters.function?;
        Some(
            div()
                .id("review-function-chip")
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(4.0))
                .h(self.z(CONTROL))
                .px(self.z(6.0))
                .rounded(self.z(4.0))
                .bg(hsla(theme.element_selected))
                .min_w_0()
                .cursor_pointer()
                .tooltip(|window, cx| Tooltip::new("Every function").build(window, cx))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.review.filters.function = None;
                    cx.notify();
                }))
                .child(icon(
                    IconName::SquareFunction,
                    self.z(13.0),
                    hsla(theme.text_muted),
                ))
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(self.place_name(entry)),
                )
                .child(icon(IconName::X, self.z(12.0), hsla(theme.text_muted))),
        )
    }

    /// Row `r`: its icon and what it did over who, when, how many edits,
    /// its undos and redos and who reviewed it (a click opens it), its
    /// actions at its right while pointed at or open; open, its edits and
    /// functions under it.
    fn review_row(&self, r: usize, row: &Row, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let id = row.entry.id;
        let open = self.review.open.contains(&id);
        let group = SharedString::from(format!("review-row-{r}"));
        let line = history_line(&row.entry, &|key| self.talk_name(key), &|key| {
            self.is_agent(key)
        });
        let engine = |key: &Key| self.engine_name(key);
        let place = |address: u64| self.place_name(address);
        let names = Names {
            engine: &engine,
            place: &place,
        };
        let only = self.review.facts.get(&id).and_then(|f| f.only.as_ref());
        let title = review::title(&row.entry.label, &line.what, only, &names);
        let glyph = row.glyph;
        let actions = self.review_actions(r, row, cx);
        // Pointed at, the actions cover the title's end (painted over the
        // row's own background); open, they take their place beside it. A
        // pointer only shows or hides them: it cannot lay the row out anew.
        let actions = if open {
            actions
        } else {
            div()
                .absolute()
                .right_0()
                .top(self.z(-1.0))
                .invisible()
                .group_hover(group.clone(), Styled::visible)
                .rounded(self.z(4.0))
                .bg(hsla(theme.panel))
                .child(
                    actions
                        .pl(self.z(6.0))
                        .rounded(self.z(4.0))
                        .bg(hsla(theme.element_hover)),
                )
        };
        let head = div()
            .relative()
            .flex()
            .items_center()
            .gap(self.z(6.0))
            .child(
                div()
                    .id(("review-glyph", r))
                    .flex_none()
                    .tooltip(move |window, cx| Tooltip::new(glyph.title()).build(window, cx))
                    .child(icon(
                        glyph_icon(glyph),
                        self.z(ICON),
                        hsla(theme.text_muted),
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .when(row.undone(), |d| d.text_color(hsla(theme.text_muted)))
                    .child(title),
            )
            .child(actions);
        let summary = div()
            .id(("review-row", r))
            .flex()
            .flex_col()
            .gap(self.z(2.0))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if !this.review.open.remove(&id) {
                    this.review.open.insert(id);
                }
                cx.notify();
            }))
            .child(head)
            .child(self.review_meta(r, row, &line.who));
        div()
            .group(group)
            .flex()
            .flex_col()
            .px(self.z(6.0))
            .py(self.z(4.0))
            .rounded(self.z(4.0))
            .when(open, |d| d.bg(hsla(theme.element_hover)))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .child(summary)
            .when(open, |d| d.child(self.review_open(r, row, cx)))
    }

    /// Row `r`'s actions: Revert (of the edits checked, if any) while it
    /// can be reverted, and Mark Reviewed (lit once reviewed: a click
    /// unmarks). A click on one does not open or close the row.
    fn review_actions(&self, r: usize, row: &Row, cx: &mut Context<Self>) -> Div {
        let id = row.entry.id;
        let chosen = self.review.chosen.get(&id).map_or(0, BTreeSet::len);
        let reviewed = row.reviewed;
        let revert = row.revertible.then(|| {
            self.quiet_button(
                ("review-revert", r),
                IconName::Undo2,
                if chosen > 0 {
                    "Revert chosen"
                } else {
                    "Revert"
                },
                false,
                true,
            )
            .tooltip(move |window, cx| {
                Tooltip::new(if chosen > 0 {
                    format!(
                        "Revert the {chosen} {} checked",
                        if chosen == 1 { "edit" } else { "edits" }
                    )
                } else {
                    "Revert this change".to_owned()
                })
                .build(window, cx)
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                cx.stop_propagation();
                this.revert_change(id);
                cx.notify();
            }))
        });
        let mark = self
            .quiet_button(
                ("review-mark", r),
                IconName::Check,
                if reviewed {
                    "Reviewed"
                } else {
                    "Mark reviewed"
                },
                reviewed,
                true,
            )
            .tooltip(move |window, cx| {
                Tooltip::new(if reviewed {
                    "Reviewed by you: a click unmarks it"
                } else {
                    "Mark it reviewed by you"
                })
                .build(window, cx)
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                cx.stop_propagation();
                this.mark_changes(&[id], !reviewed);
                cx.notify();
            }));
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(2.0))
            .children(revert)
            .child(mark)
    }

    /// Row `r`'s second line: who made it (`who`, a small avatar before),
    /// when, how many edits, its undos and redos; who reviewed it at its
    /// right.
    fn review_meta(&self, r: usize, row: &Row, who: &str) -> Div {
        let theme = self.theme;
        let author = row.entry.author;
        let face = self.face(author, &self.talk_name(author));
        let edits = row.entry.program;
        let folds = self.review_folds(r, row);
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(self.z(4.0))
            .gap_y(self.z(2.0))
            .pl(self.z(INDENT))
            .text_size(self.z(META))
            .text_color(hsla(theme.text_muted))
            .child(self.avatar_circle(&face, FACE))
            .child(who.to_owned())
            .child(self.meta_dot())
            .child(self.review_time(("review-time", r), &row.entry))
            .child(self.meta_dot())
            .child(format!(
                "{edits} {}",
                if edits == 1 { "edit" } else { "edits" }
            ))
            .children(
                folds
                    .into_iter()
                    .flat_map(|fold| [self.meta_dot().into_any_element(), fold.into_any_element()]),
            )
            .children(self.review_marks(r, row))
    }

    /// Who reviewed row `r`'s change, at the right of its second line:
    /// this person's check, the others' small avatars; none if nobody did.
    fn review_marks(&self, r: usize, row: &Row) -> Option<Stateful<Div>> {
        if !row.reviewed && row.others.is_empty() {
            return None;
        }
        let mut names: Vec<String> = Vec::new();
        if row.reviewed {
            names.push("you".to_owned());
        }
        names.extend(row.others.iter().map(|&key| self.talk_name(key)));
        let tip = format!("Reviewed by {}", names.join(", "));
        let faces = row.others.iter().map(|&key| {
            let face = self.face(key, &self.talk_name(key));
            self.avatar_circle(&face, FACE - 2.0)
        });
        Some(
            div()
                .id(("review-marks", r))
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(2.0))
                .ml_auto()
                .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                .when(row.reviewed, |d| {
                    d.child(icon(
                        IconName::CircleCheck,
                        self.z(13.0),
                        hsla(self.theme.agreed),
                    ))
                })
                .children(faces),
        )
    }

    /// Row `r`'s undos and redos as notes of its second line: `reverted
    /// by Ann 19:08`, its full time in the tooltip.
    fn review_folds(&self, r: usize, row: &Row) -> Vec<Stateful<Div>> {
        let theme = self.theme;
        let (zone, now) = self.talk_clock();
        let made = row.entry.time.millis();
        row.folds
            .iter()
            .enumerate()
            .map(|(k, fold)| {
                let by = self.talk_name(fold.entry.author);
                let time = fold.entry.time.millis();
                let full = local_full(time, &zone);
                div()
                    .id(("review-fold", r * 100 + k))
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(self.z(3.0))
                    .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                    .child(icon(
                        if fold.redo {
                            IconName::Redo2
                        } else {
                            IconName::Undo2
                        },
                        self.z(11.0),
                        hsla(theme.text_muted),
                    ))
                    .child(format!(
                        "{} by {by} {}",
                        fold.verb(),
                        review::fold_time(time, made, now, &zone)
                    ))
            })
            .collect()
    }

    /// When `entry` was made, as its day's row says it (`19:04`), its full
    /// time in the tooltip.
    fn review_time(&self, id: (&'static str, usize), entry: &HistoryEntry) -> Stateful<Div> {
        let (zone, _) = self.talk_clock();
        let time = entry.time.millis();
        let full = local_full(time, &zone);
        div()
            .id(id)
            .flex_none()
            .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
            .child(review::clock(time, &zone))
    }

    /// An open change: what its last revert kept, its edits (by kind,
    /// titled when there are several kinds), its functions.
    fn review_open(&self, r: usize, row: &Row, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let id = row.entry.id;
        let edits = self
            .session
            .as_ref()
            .map(|s| s.edits_of(id))
            .unwrap_or_default();
        let every = self.review.every_name.contains(&id);
        let engine = |key: &Key| self.engine_name(key);
        let place = |address: u64| self.place_name(address);
        let names = Names {
            engine: &engine,
            place: &place,
        };
        let groups = review::edit_groups(&edits, &names, every);
        let titled = groups.len() > 1;
        let kept = self.review.kept.get(&id).copied().filter(|&n| n > 0);
        let functions = self
            .review
            .facts
            .get(&id)
            .map(|f| f.functions.clone())
            .unwrap_or_default();
        div()
            .flex()
            .flex_col()
            .gap(self.z(8.0))
            .pl(self.z(INDENT))
            .pt(self.z(8.0))
            .pb(self.z(2.0))
            .children(kept.map(|n| {
                div().text_color(hsla(theme.error)).child(format!(
                    "{n} {} kept: changed since",
                    if n == 1 { "edit" } else { "edits" }
                ))
            }))
            .children(
                groups
                    .iter()
                    .map(|group| self.review_edits(r, id, group, titled, row.revertible, cx)),
            )
            .when(!functions.is_empty(), |d| {
                d.child(self.review_functions(r, id, &functions, cx))
            })
    }

    /// One kind's edits (under its title if `titled`): each a checkbox
    /// (while the change can be reverted), what (a click goes there),
    /// before → after; "and N more" (a click shows them).
    fn review_edits(
        &self,
        r: usize,
        id: ChangeId,
        group: &EditGroup,
        titled: bool,
        revertible: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = self.theme;
        let chosen = self.review.chosen.get(&id);
        let rows = group.rows.iter().map(|row| {
            let n = row.n;
            let address = row.address;
            let on = chosen.is_some_and(|c| c.contains(&n));
            div()
                .flex()
                .items_start()
                .gap(self.z(6.0))
                .when(revertible, |d| {
                    d.child(
                        div()
                            .id(("review-chosen", r * 10_000 + n))
                            .flex_none()
                            .pt(self.z(2.0))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                let chosen = this.review.chosen.entry(id).or_default();
                                if !chosen.remove(&n) {
                                    chosen.insert(n);
                                }
                                cx.notify();
                            }))
                            .child(icon(
                                if on {
                                    IconName::SquareCheck
                                } else {
                                    IconName::Square
                                },
                                self.z(13.0),
                                hsla(if on { theme.accent } else { theme.text_muted }),
                            )),
                    )
                })
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_x(self.z(6.0))
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .id(("review-what", r * 10_000 + n))
                                .text_size(self.z(META))
                                .text_color(hsla(theme.text_muted))
                                .when(address.is_some(), |d| {
                                    d.cursor_pointer()
                                        .hover(|s| s.text_color(hsla(theme.accent)))
                                })
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    if let Some(address) = address {
                                        this.talk_go(Goes::Address(address), cx);
                                    }
                                }))
                                .child(row.what.clone()),
                        )
                        .child(self.before_after(row.now.clone(), row.proposed.clone())),
                )
        });
        let more = group.more;
        div()
            .flex()
            .flex_col()
            .gap(self.z(4.0))
            .when(titled, |d| d.child(self.review_section(group.kind.title())))
            .children(rows)
            .when(more > 0, |d| {
                d.child(
                    div()
                        .id(("review-more", r))
                        .pl(self.z(if revertible { 19.0 } else { 0.0 }))
                        .text_size(self.z(META))
                        .text_color(hsla(theme.accent))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.review.every_name.insert(id);
                            cx.notify();
                        }))
                        .child(format!("and {more} more")),
                )
            })
    }

    /// `before → after` in the code font, before muted and struck through.
    fn before_after(&self, before: Option<String>, after: String) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(self.z(6.0))
            .min_w_0()
            .font_family(self.settings.code_font.clone())
            .when_some(before, |d, before| {
                d.child(
                    div()
                        .text_color(hsla(theme.text_muted))
                        .line_through()
                        .child(before),
                )
                .child(
                    div()
                        .text_color(hsla(theme.text_placeholder))
                        .child("\u{2192}"),
                )
            })
            .child(div().text_color(hsla(theme.text)).child(after))
    }

    /// The functions change `id` touches: each by name (a click goes
    /// there) with its C Before/After toggle, and that diff while shown.
    fn review_functions(
        &self,
        r: usize,
        id: ChangeId,
        functions: &[u64],
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = self.theme;
        let rows = functions.iter().enumerate().map(|(k, &entry)| {
            let shown = self.review.before_shown.contains(&(id, entry));
            let at = r * 1000 + k;
            div()
                .flex()
                .flex_col()
                .gap(self.z(4.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(self.z(6.0))
                        .child(icon(
                            IconName::SquareFunction,
                            self.z(13.0),
                            hsla(theme.text_muted),
                        ))
                        .child(
                            div()
                                .id(("review-go", at))
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .cursor_pointer()
                                .hover(|s| s.text_color(hsla(theme.accent)))
                                .tooltip(|window, cx| Tooltip::new("Go there").build(window, cx))
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.talk_go(Goes::Address(entry), cx);
                                }))
                                .child(self.place_name(entry)),
                        )
                        .child(
                            self.quiet_button(
                                ("review-before", at),
                                IconName::Diff,
                                "C before",
                                shown,
                                true,
                            )
                            .tooltip(|window, cx| {
                                Tooltip::new(
                                    "The C before and after this change: its own edits, \
                                     not what came later",
                                )
                                .build(window, cx)
                            })
                            .on_click(cx.listener(
                                move |this, _: &ClickEvent, _, cx| {
                                    this.toggle_before(id, entry, cx);
                                    cx.notify();
                                },
                            )),
                        ),
                )
                .when(shown, |d| {
                    d.child(self.review_before(at, self.review.before.get(&(id, entry))))
                })
        });
        div().flex().flex_col().gap(self.z(4.0)).children(rows)
    }

    /// A function's C before a change against after it: a spinner while it
    /// is made, why it could not be, or its lines (removed and added, the
    /// words changed marked) in a hairline box.
    fn review_before(&self, at: usize, before: Option<&Before>) -> AnyElement {
        let theme = self.theme;
        let lines = match before {
            None | Some(Before::Making) => {
                return div()
                    .flex()
                    .items_center()
                    .gap(self.z(6.0))
                    .child(icon(
                        IconName::LoaderCircle,
                        self.z(12.0),
                        hsla(theme.text_muted),
                    ))
                    .child(self.quiet("Making the C before and after\u{2026}"))
                    .into_any_element();
            }
            Some(Before::NotKept) => {
                return self
                    .quiet(
                        "The C before and after is not kept for these edits (types, \
                         definitions, corrections change the decompilation): their rows \
                         say what changed.",
                    )
                    .text_size(self.z(META))
                    .into_any_element();
            }
            Some(Before::Failed(why)) => {
                return div()
                    .text_color(hsla(theme.error))
                    .child(why.clone())
                    .into_any_element();
            }
            Some(Before::Diff(lines)) if lines.is_empty() => {
                return self.quiet("The C is the same").into_any_element();
            }
            Some(Before::Diff(lines)) => lines,
        };
        div()
            .id(("review-diff", at))
            .flex()
            .flex_col()
            .py(self.z(4.0))
            .rounded(self.z(6.0))
            .border_1()
            .border_color(hsla(theme.border))
            .bg(hsla(theme.editor))
            .overflow_x_scroll()
            .font_family(self.settings.code_font.clone())
            .text_size(self.z(12.0))
            .text_color(hsla(theme.editor_foreground))
            .children(lines.iter().map(|line| self.diff_line(line)))
            .into_any_element()
    }

    /// A line of a diff: removed on red, added on green, their changed
    /// words stronger; unchanged muted; lines skipped counted.
    fn diff_line(&self, line: &DiffLine) -> Div {
        let theme = self.theme;
        let row = |mark: &str, color: Option<u32>| {
            div()
                .flex()
                .flex_none()
                .whitespace_nowrap()
                .px(self.z(8.0))
                .when_some(color, |d, c| d.bg(hsla(with_alpha(c, 0x24))))
                .child(
                    div()
                        .flex_none()
                        .w(self.z(14.0))
                        .text_color(hsla(color.unwrap_or(theme.text_muted)))
                        .child(mark.to_owned()),
                )
        };
        let pieces = |pieces: &[Piece], color: u32| -> Vec<Div> {
            pieces
                .iter()
                .map(|piece| {
                    div()
                        .flex_none()
                        .when(piece.changed, |d| d.bg(hsla(with_alpha(color, 0x5c))))
                        .child(SharedString::from(piece.text.clone()))
                })
                .collect()
        };
        match line {
            DiffLine::Same(text) => row(" ", None)
                .text_color(hsla(theme.text_muted))
                .child(text.clone()),
            DiffLine::Skipped(n) => row("", None)
                .text_color(hsla(theme.text_placeholder))
                .child(format!(
                    "\u{22ef} {n} unchanged {}",
                    if *n == 1 { "line" } else { "lines" }
                )),
            DiffLine::Removed(parts) => {
                row("\u{2212}", Some(theme.error)).children(pieces(parts, theme.error))
            }
            DiffLine::Added(parts) => {
                row("+", Some(theme.success)).children(pieces(parts, theme.success))
            }
        }
    }
}

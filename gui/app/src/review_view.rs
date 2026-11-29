//! The review panel in the right dock (`Ctrl+K H`), switched at its top
//! between the findings (`findings_view`, first) and the changes of the
//! program: newest first, one author's steps in a row under one heading,
//! an undo or a redo under the step it undid or made again. A layout saved
//! with the History panel opens it on the changes.
//!
//! - **A row**: what it did (an agent call's intent), when, how many
//!   edits, a check if this person reviewed it, the others who did as
//!   small avatars; a click opens it.
//! - **Open**: its edits by kind as `key: before → after` (renames past
//!   five counted, a click shows all), each with a checkbox; Revert (all
//!   of it, or Revert Chosen while some are checked) and what it kept
//!   because it changed since; Mark Reviewed or Unmark; the functions it
//!   touches (a click goes there), each with its C before the change
//!   against now (C Before), made off the UI thread and kept.
//! - **The header**: whose (Everyone or an author), Not Reviewed by Me,
//!   the kind of edit, the function (a C pane's History button sets it, its
//!   chip removes it), Mark Shown Reviewed.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use binbun_gui_view::View;
use binbun_gui_view::collab::{local_clock, local_full};
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::review::{
    self, DiffLine, EditGroup, Facts, Filters, KindFilter, Piece, Row, Run,
};
use binbun_gui_view::session::Session;
use binbun_gui_view::talk::{Goes, history_line};
use binbun_session::HistoryEntry;
use binbun_session::journal::{ChangeId, PublicKey};
use gpui_kit::assets::IconName;
use gpui_kit::component::input::TextareaState;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, Div, Entity, FocusHandle, FontWeight, MouseButton,
    MouseDownEvent, SharedString, Stateful, Window, div,
};

use crate::context_menu::OwnItem;
use crate::context_menu::Run as MenuRun;
use crate::findings_view::{FindingsUi, Side};
use crate::icons::icon;
use crate::right_dock::Panel;
use crate::theme::{hsla, with_alpha};
use crate::workspace::{ICON, ICON_BUTTON, Workspace};

/// A function's C before a change against now, as far as made.
#[derive(Clone, Debug)]
enum Before {
    /// Being made.
    Making,
    /// The diff (empty: the same).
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
            match core.document_before(function, View::Reading, id) {
                Ok(Some((before, now))) => {
                    Before::Diff(review::line_diff(&before.text, &now.text).into())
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

    // ---- drawing ----

    /// The review panel: Findings | Changes over the side shown (`focus`
    /// the findings' keys, `reply` their comment box).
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

    /// Findings | Changes, the side shown lit.
    fn review_switch(&self, cx: &mut Context<Self>) -> Div {
        let side = self.review.side;
        let button = |id: &'static str, label: &str, to: Side| {
            self.talk_button(id, label, side == to, true)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.review.side = to;
                    match to {
                        Side::Findings => this.take_findings(),
                        Side::Changes => this.review_history(),
                    }
                    cx.notify();
                }))
        };
        self.dock_toolbar()
            .gap(self.z(2.0))
            .child(button("review-side-findings", "Findings", Side::Findings))
            .child(button("review-side-changes", "Changes", Side::Changes))
    }

    /// The last write's error, under a side of the panel.
    pub(crate) fn review_error(&self) -> Option<Div> {
        self.threads.error.clone().map(|e| {
            div()
                .px(self.z(10.0))
                .pb(self.z(6.0))
                .text_color(hsla(self.theme.error))
                .child(e)
        })
    }

    /// The changes: the filters over them, the last write's error under
    /// them; `switch` on top.
    fn render_changes(&self, switch: Div, cx: &mut Context<Self>) -> AnyElement {
        let me = self.session.as_ref().map(Session::identity);
        let runs = me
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
        let mut r = 0;
        let mut list = div().flex().flex_col().gap(self.z(8.0));
        for run in &runs {
            list = list.child(self.review_run(&mut r, run, cx));
        }
        if runs.is_empty() {
            let filtered = self.review.filters != Filters::default();
            list = list.child(self.quiet(if filtered {
                "No changes match the filters"
            } else {
                "No changes yet"
            }));
        }
        div()
            .id("review")
            .size_full()
            .flex()
            .flex_col()
            .child(switch)
            .child(self.review_header(&runs, cx))
            .child(
                div()
                    .id("review-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(self.z(10.0))
                    .child(list),
            )
            .children(self.review_error())
            .into_any_element()
    }

    /// The filters (whose, not reviewed by me, the kind of edit, the
    /// function's chip) and Mark Shown Reviewed.
    fn review_header(&self, runs: &[Run], cx: &mut Context<Self>) -> Div {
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
        let shown = review::unreviewed(runs);
        let any = !shown.is_empty();
        let chip = filters.function.map(|entry| {
            div()
                .id("review-function-chip")
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(4.0))
                .h(self.z(ICON_BUTTON))
                .px(self.z(6.0))
                .rounded(self.z(4.0))
                .bg(hsla(theme.element_selected))
                .cursor_pointer()
                .tooltip(|window, cx| Tooltip::new("Every function").build(window, cx))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.review.filters.function = None;
                    cx.notify();
                }))
                .child(format!("in {}", self.place_name(entry)))
                .child(icon(IconName::X, self.z(12.0), hsla(theme.text_muted)))
        });
        div()
            .flex()
            .flex_none()
            .flex_wrap()
            .items_center()
            .gap(self.z(4.0))
            .px(self.z(10.0))
            .py(self.z(4.0))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .child(self.review_menu("review-author", &author, authors, cx))
            .child(self.review_menu("review-kind", filters.kind.title(), kinds, cx))
            .child(
                self.talk_button("review-unreviewed", "Not reviewed by me", unreviewed, true)
                    .border_1()
                    .border_color(hsla(theme.border_variant))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.review.filters.unreviewed = !unreviewed;
                        cx.notify();
                    })),
            )
            .children(chip)
            .child(
                self.talk_button("review-mark-shown", "Mark shown reviewed", false, any)
                    .ml_auto()
                    .when(any, |d| {
                        d.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.mark_changes(&shown, true);
                            cx.notify();
                        }))
                    }),
            )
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

    /// A menu's button of the dock: `label` and a chevron, opening a menu
    /// of `choices` (each one's title, whether it is the one set, what it
    /// runs).
    pub(crate) fn dock_menu(
        &self,
        id: &'static str,
        label: &str,
        choices: Vec<(String, bool, MenuRun)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let theme = self.theme;
        self.talk_button(id, label, false, true)
            .gap(self.z(2.0))
            .border_1()
            .border_color(hsla(theme.border_variant))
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
            .child(icon(
                IconName::ChevronDown,
                self.z(12.0),
                hsla(theme.text_muted),
            ))
    }

    /// One author's steps under their avatar and name; `r` numbers the
    /// rows drawn.
    fn review_run(&self, r: &mut usize, run: &Run, cx: &mut Context<Self>) -> Div {
        let name = self.talk_name(run.author);
        let face = self.face(run.author, &name);
        let mut rows = div().flex().flex_col().gap(self.z(2.0));
        for row in &run.rows {
            rows = rows.child(self.review_row(*r, row, &name, cx));
            *r += 1;
        }
        div()
            .flex()
            .gap(self.z(8.0))
            .child(self.avatar_circle(&face, 22.0).flex_none())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap(self.z(2.0))
                    .child(div().font_weight(FontWeight::BOLD).child(name))
                    .child(rows),
            )
    }

    /// A change's row (its author named `name` in the heading): what,
    /// when, how many edits, reviewed by me and by whom else, its undos
    /// and redos under it; open, what it did and its actions.
    fn review_row(&self, r: usize, row: &Row, name: &str, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let id = row.entry.id;
        let open = self.review.open.contains(&id);
        let line = history_line(&row.entry, &|key| self.talk_name(key), &|key| {
            self.is_agent(key)
        });
        let edits = row.entry.program;
        let mut count = format!("{edits} {}", if edits == 1 { "edit" } else { "edits" });
        if line.who != name {
            count = format!("{} \u{b7} {count}", line.who);
        }
        let others = row
            .others
            .iter()
            .map(|&key| self.talk_name(key))
            .collect::<Vec<_>>()
            .join(", ");
        let faces = row.others.iter().map(|&key| {
            let face = self.face(key, &self.talk_name(key));
            self.avatar_circle(&face, 14.0)
        });
        let head = div()
            .id(("review-row", r))
            .flex()
            .items_center()
            .gap(self.z(6.0))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if !this.review.open.remove(&id) {
                    this.review.open.insert(id);
                }
                cx.notify();
            }))
            .child(icon(
                if open {
                    IconName::ChevronDown
                } else {
                    IconName::ChevronRight
                },
                self.z(12.0),
                hsla(theme.text_muted),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(line.what),
            )
            .when(!row.others.is_empty(), |d| {
                d.child(
                    div()
                        .id(("review-others", r))
                        .flex()
                        .flex_none()
                        .gap(self.z(2.0))
                        .tooltip(move |window, cx| {
                            Tooltip::new(format!("Reviewed by {others}")).build(window, cx)
                        })
                        .children(faces),
                )
            })
            .when(row.reviewed, |d| {
                d.child(
                    div()
                        .id(("review-mine", r))
                        .flex_none()
                        .tooltip(|window, cx| Tooltip::new("Reviewed by you").build(window, cx))
                        .child(icon(IconName::Check, self.z(14.0), hsla(theme.agreed))),
                )
            })
            .child(self.review_time(("review-time", r), &row.entry));
        div()
            .flex()
            .flex_col()
            .gap(self.z(2.0))
            .py(self.z(2.0))
            .px(self.z(4.0))
            .rounded(self.z(4.0))
            .when(open, |d| d.bg(hsla(theme.element_hover)))
            .child(head)
            .child(self.quiet(count).pl(self.z(18.0)).text_size(self.z(11.0)))
            .children(self.review_folds(r, row))
            .when(open, |d| d.child(self.review_open(r, row, cx)))
    }

    /// Row `r`'s undos and redos: "Reverted by" or "Redone by" whom,
    /// when.
    fn review_folds(&self, r: usize, row: &Row) -> Vec<Div> {
        row.folds
            .iter()
            .enumerate()
            .map(|(k, fold)| {
                let by = self.talk_name(fold.entry.author);
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(6.0))
                    .pl(self.z(18.0))
                    .text_size(self.z(11.0))
                    .text_color(hsla(self.theme.text_muted))
                    .child(if fold.redo {
                        format!("Redone by {by}")
                    } else {
                        format!("Reverted by {by}")
                    })
                    .child(self.review_time(("review-fold-time", r * 100 + k), &fold.entry))
            })
            .collect()
    }

    /// When `entry` was made, its full time in the tooltip.
    fn review_time(&self, id: (&'static str, usize), entry: &HistoryEntry) -> Stateful<Div> {
        let (zone, now) = self.talk_clock();
        let time = entry.time.millis();
        let full = local_full(time, &zone);
        div()
            .id(id)
            .flex_none()
            .ml_auto()
            .text_size(self.z(11.0))
            .text_color(hsla(self.theme.text_muted))
            .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
            .child(local_clock(time, now, &zone))
    }

    /// An open change: Revert (of those checked, if any) and Mark
    /// Reviewed or Unmark, what its last revert kept, its edits, its
    /// functions.
    fn review_open(&self, r: usize, row: &Row, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let id = row.entry.id;
        let edits = self
            .session
            .as_ref()
            .map(|s| s.edits_of(id))
            .unwrap_or_default();
        let every = self.review.every_name.contains(&id);
        let groups = review::edit_groups(&edits, &|key| self.engine_name(key), every);
        let chosen = self.review.chosen.get(&id).is_some_and(|c| !c.is_empty());
        let reviewed = row.reviewed;
        let revert = row.revertible.then(|| {
            self.talk_button(
                ("review-revert", r),
                if chosen { "Revert chosen" } else { "Revert" },
                true,
                true,
            )
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.revert_change(id);
                cx.notify();
            }))
        });
        let mark = self
            .talk_button(
                ("review-mark", r),
                if reviewed { "Unmark" } else { "Mark reviewed" },
                false,
                true,
            )
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.mark_changes(&[id], !reviewed);
                cx.notify();
            }));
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
            .gap(self.z(6.0))
            .pl(self.z(18.0))
            .py(self.z(4.0))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(self.z(4.0))
                    .children(revert)
                    .child(mark),
            )
            .children(kept.map(|n| {
                self.quiet(format!(
                    "{n} {} kept: changed since",
                    if n == 1 { "edit" } else { "edits" }
                ))
                .text_color(hsla(theme.error))
            }))
            .children(
                groups
                    .iter()
                    .map(|group| self.review_edits(r, id, group, row.revertible, cx)),
            )
            .when(!functions.is_empty(), |d| {
                d.child(self.review_functions(r, id, &functions, cx))
            })
    }

    /// A kind's title over its edits: each a checkbox (while the change
    /// can be reverted), what (a click goes there), before → after;
    /// "and N more" (a click shows them).
    fn review_edits(
        &self,
        r: usize,
        id: ChangeId,
        group: &EditGroup,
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
                                self.z(ICON),
                                hsla(if on { theme.text } else { theme.text_muted }),
                            )),
                    )
                })
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .id(("review-what", r * 10_000 + n))
                                .text_size(self.z(11.0))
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
            .child(self.review_section(group.kind.title()))
            .children(rows)
            .when(more > 0, |d| {
                d.child(
                    div()
                        .id(("review-more", r))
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

    /// `before → after` in the code font, before struck through.
    fn before_after(&self, before: Option<String>, after: String) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_wrap()
            .gap(self.z(6.0))
            .font_family(self.settings.code_font.clone())
            .when_some(before, |d, before| {
                d.child(
                    div()
                        .text_color(hsla(theme.text_muted))
                        .line_through()
                        .child(before),
                )
                .child(self.quiet("\u{2192}"))
            })
            .child(div().text_color(hsla(theme.text)).child(after))
    }

    /// A small title over a part of an open change or finding.
    pub(crate) fn review_section(&self, title: &str) -> Div {
        div()
            .pt(self.z(4.0))
            .text_size(self.z(11.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(hsla(self.theme.text_muted))
            .child(title.to_owned())
    }

    /// The functions change `id` touches: each by name (a click goes
    /// there) with its C Before, and that diff while shown.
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
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.talk_go(Goes::Address(entry), cx);
                                }))
                                .child(self.place_name(entry)),
                        )
                        .child(
                            self.talk_button(("review-before", at), "C before", shown, true)
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.toggle_before(id, entry, cx);
                                    cx.notify();
                                })),
                        ),
                )
                .when(shown, |d| {
                    d.child(self.review_before(at, self.review.before.get(&(id, entry))))
                })
        });
        div()
            .flex()
            .flex_col()
            .gap(self.z(4.0))
            .child(self.review_section("Functions"))
            .children(rows)
    }

    /// A function's C before against now: a spinner while it is made,
    /// why it could not be, or its lines (removed and added, the words
    /// changed marked).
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
                    .child(self.quiet("Making the C before\u{2026}"))
                    .into_any_element();
            }
            Some(Before::NotKept) => {
                return self
                    .quiet(
                        "The C before is not kept for these edits (types, definitions, \
                         corrections change the decompilation): their rows say what changed.",
                    )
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
            .rounded(self.z(4.0))
            .bg(hsla(theme.editor))
            .overflow_x_scroll()
            .font_family(self.settings.code_font.clone())
            .text_size(self.z(12.0))
            .text_color(hsla(theme.editor_foreground))
            .children(lines.iter().map(|line| self.diff_line(line)))
            .into_any_element()
    }

    /// A line of a diff: removed red, added green, their changed words
    /// darker; unchanged muted; lines skipped counted.
    fn diff_line(&self, line: &DiffLine) -> Div {
        let theme = self.theme;
        let row = |mark: &str, color: Option<u32>| {
            div()
                .flex()
                .flex_none()
                .whitespace_nowrap()
                .px(self.z(6.0))
                .when_some(color, |d, c| d.bg(hsla(with_alpha(c, 0x26))))
                .child(
                    div()
                        .flex_none()
                        .w(self.z(14.0))
                        .text_color(hsla(theme.text_muted))
                        .child(mark.to_owned()),
                )
        };
        let pieces = |pieces: &[Piece], color: u32| -> Vec<Div> {
            pieces
                .iter()
                .map(|piece| {
                    div()
                        .flex_none()
                        .when(piece.changed, |d| d.bg(hsla(with_alpha(color, 0x66))))
                        .child(SharedString::from(piece.text.clone()))
                })
                .collect()
        };
        match line {
            DiffLine::Same(text) => row(" ", None)
                .text_color(hsla(theme.text_muted))
                .child(text.clone()),
            DiffLine::Skipped(n) => row("", None).child(self.quiet(format!(
                "\u{22ef} {n} unchanged {}",
                if *n == 1 { "line" } else { "lines" }
            ))),
            DiffLine::Removed(parts) => {
                row("\u{2212}", Some(theme.error)).children(pieces(parts, theme.error))
            }
            DiffLine::Added(parts) => {
                row("+", Some(theme.success)).children(pieces(parts, theme.success))
            }
        }
    }
}

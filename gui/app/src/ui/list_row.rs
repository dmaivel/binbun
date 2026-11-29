//! A list's row: one line (22) or two (41). Its leading icon, status or
//! avatar, its title (ellipsized), on two lines a meta line under the
//! title (small, muted: who, when, how many, `•` between them), and at
//! its right what ends it (a count, a tag, a dot) and its actions, shown
//! while the row is pointed at, open, or selected in the list that has
//! the keys; open, its body under it.
//!
//! What ends a row and its actions are centred in the row's height (on
//! two lines, beside both: a 20 control in a 41 row is 10 from the fill's
//! top and bottom) and 6 from the fill's right; the title and meta lines
//! ellipsize before them. A one-line row (22) has no room for a control
//! with that air around it: it ends in a count or a dot, not actions.
//!
//! States: hovered (the hovered fill), open (the hovered fill kept),
//! selected (the selected fill), and selected in the focused list (the
//! focus ring too: a list's selected row is accented only while the list
//! has the keys).

use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{
    ICON_GAP, RADIUS, ROW, ROW_GAP, ROW_INSIDE, ROW_TWO, SMALL, SMALL_LINE, STACK_GAP, UNDER_TITLE,
    space,
};
use crate::theme::hsla;

/// A row being built ([`Ui::list_row`]).
#[must_use = "a row is drawn by `build`"]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a row's independent states, not a state machine"
)]
pub struct ListRow {
    ui: Ui,
    id: ElementId,
    leading: Option<AnyElement>,
    title: Option<AnyElement>,
    muted: bool,
    meta: Option<Div>,
    end: Option<AnyElement>,
    actions: Option<Div>,
    body: Option<AnyElement>,
    selected: bool,
    focused: bool,
    open: bool,
    surface: u32,
}

impl std::fmt::Debug for ListRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListRow")
            .field("id", &self.id)
            .field("selected", &self.selected)
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// A row of a list on the panel; [`ListRow::build`] draws it.
    pub fn list_row(self, id: impl Into<ElementId>) -> ListRow {
        ListRow {
            ui: self,
            id: id.into(),
            leading: None,
            title: None,
            muted: false,
            meta: None,
            end: None,
            actions: None,
            body: None,
            selected: false,
            focused: false,
            open: false,
            surface: self.theme.panel,
        }
    }

    /// A muted `•` between the parts of a meta line.
    pub fn meta_dot(self) -> Div {
        div()
            .flex_none()
            .text_color(hsla(self.theme.text_placeholder))
            .child("\u{2022}")
    }

    /// A list's rows ([`Ui::list_row`]s), [`ROW_GAP`] apart: never flush,
    /// never ruled. A list with sections puts each section's header
    /// before its rows.
    pub fn rows(self, rows: impl IntoIterator<Item = impl IntoElement>) -> Div {
        div().flex().flex_col().gap(self.z(ROW_GAP)).children(rows)
    }

    /// A two-line row's second line, `line`'s parts: small, muted, under
    /// the title past its leading icon.
    fn meta_line(self, line: Div) -> Div {
        line.flex()
            .items_center()
            .gap_x(self.z(space::S4))
            .gap_y(self.z(STACK_GAP))
            .min_w_0()
            .pl(self.z(UNDER_TITLE))
            .text_size(self.z(SMALL))
            .line_height(self.z(SMALL_LINE))
            .text_color(hsla(self.theme.text_muted))
    }

    /// A row's `actions` shown over its title's end while the row (its
    /// `group`) is pointed at, painted on the row's own fill over the
    /// list's `surface` (a pointer only shows or hides them: it cannot lay
    /// the row out anew): the row's height, centred, at its inset from
    /// its right.
    fn hover_actions(
        self,
        actions: Div,
        group: SharedString,
        surface: u32,
        selected: bool,
    ) -> AnyElement {
        let theme = self.theme;
        let fill = if selected {
            theme.element_selected
        } else {
            theme.element_hover
        };
        div()
            .absolute()
            .top_0()
            .bottom_0()
            .right(self.z(ROW_INSIDE - 1.0))
            .flex()
            .invisible()
            .group_hover(group, Styled::visible)
            .bg(hsla(surface))
            .child(
                actions
                    .flex()
                    .items_center()
                    .pl(self.z(ROW_INSIDE))
                    .bg(hsla(fill)),
            )
            .into_any_element()
    }
}

impl FluentBuilder for ListRow {}

impl ListRow {
    /// What leads it: an icon (`ICON`), a status, an avatar.
    pub fn leading(mut self, leading: impl IntoElement) -> Self {
        self.leading = Some(leading.into_any_element());
        self
    }

    /// Its title, on one line, ellipsized.
    pub fn title(mut self, title: impl IntoElement) -> Self {
        self.title = Some(title.into_any_element());
        self
    }

    /// Its title muted: what it names is undone or closed.
    pub const fn muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }

    /// Its second line (making it a two-line row): `line`'s parts, set in
    /// the small muted text under the title. The line wraps or ellipsizes
    /// as its caller makes it.
    pub fn meta(mut self, line: Div) -> Self {
        self.meta = Some(line);
        self
    }

    /// Its actions (ghost buttons), at its right while shown.
    pub fn actions(mut self, actions: Div) -> Self {
        self.actions = Some(actions);
        self
    }

    /// What ends it at the right, always shown, centred in its height: a
    /// count, a tag, a role, an unread dot.
    pub fn end(mut self, end: impl IntoElement) -> Self {
        self.end = Some(end.into_any_element());
        self
    }

    /// What shows under it while it is open.
    pub fn body(mut self, body: impl IntoElement) -> Self {
        self.body = Some(body.into_any_element());
        self
    }

    /// Selected: the selected fill.
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// Its list has the keys: a selected row's focus ring.
    pub const fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    /// Open: the hovered fill kept, its actions beside its title.
    pub const fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    /// The list's surface, if not the panel (the actions shown over the
    /// title's end are painted on it).
    pub const fn on(mut self, surface: u32) -> Self {
        self.surface = surface;
        self
    }

    /// The row.
    pub fn build(self) -> Div {
        self.build_with(|summary| summary)
    }

    /// The row, `summary` (its title and meta lines: what a click on the
    /// row is, its body left out) given its caller's click and tooltip.
    pub fn build_with(self, summary: impl FnOnce(Stateful<Div>) -> Stateful<Div>) -> Div {
        let Self {
            ui,
            id,
            leading,
            title,
            muted,
            meta,
            end,
            actions,
            body,
            selected,
            focused,
            open,
            surface,
        } = self;
        let theme = ui.theme;
        let ring = selected && focused;
        let group = actions
            .as_ref()
            .map(|_| SharedString::from(format!("list-row-{id:?}")));
        // Open or selected in the list with the keys, the actions take
        // their room; else they show over the lines' ends while pointed at.
        let (shown, hovered) = match actions.zip(group.clone()) {
            Some((actions, _)) if open || ring => (Some(actions.flex_none()), None),
            Some((actions, group)) => (
                None,
                Some(ui.hover_actions(actions, group, surface, selected)),
            ),
            None => (None, None),
        };
        let two = meta.is_some();
        let head = div()
            .flex()
            .items_center()
            .gap(ui.z(ICON_GAP))
            .children(leading.map(|l| div().flex().flex_none().child(l)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .when(muted, |d| d.text_color(hsla(theme.text_muted)))
                    .children(title),
            );
        let text = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .gap(ui.z(STACK_GAP))
            .child(head)
            .children(meta.map(|line| ui.meta_line(line)));
        let trailing = (end.is_some() || shown.is_some()).then(|| {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(ui.z(ICON_GAP))
                .children(end)
                .children(shown)
        });
        // The ring's border is inside the row's height and inset.
        let inset = ROW_INSIDE - 1.0;
        let height = if two { ROW_TWO } else { ROW } - 2.0;
        let lines = summary(
            div()
                .id(id)
                .relative()
                .flex()
                .items_center()
                .gap(ui.z(ICON_GAP))
                .min_h(ui.z(height))
                .px(ui.z(inset))
                .when(two, |d| d.py(ui.z(STACK_GAP)))
                .child(text)
                .children(trailing)
                .children(hovered),
        );
        div()
            .flex()
            .flex_none()
            .flex_col()
            .rounded(ui.z(RADIUS))
            .border_1()
            .border_color(hsla(if ring { theme.border_focused } else { 0 }))
            .when_some(group, InteractiveElement::group)
            .when(selected, |d| d.bg(hsla(theme.element_selected)))
            .when(open && !selected, |d| d.bg(hsla(theme.element_hover)))
            .when(!selected, |d| d.hover(|s| s.bg(hsla(theme.element_hover))))
            .child(lines)
            .children(body.map(|body| div().px(ui.z(inset)).child(body)))
    }
}

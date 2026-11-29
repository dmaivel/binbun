//! A list's row: one line (22) or two (41). Its leading icon, status or
//! avatar, its title (ellipsized), on two lines a meta line under the
//! title (small, muted: who, when, how many, `•` between them), and its
//! actions at its right, shown while the row is pointed at, open, or
//! selected in the list that has the keys; open, its body under it.
//!
//! States: hovered (the hovered fill), open (the hovered fill kept),
//! selected (the selected fill), and selected in the focused list (the
//! focus ring too: a list's selected row is accented only while the list
//! has the keys).

use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{
    ICON_GAP, RADIUS, ROW, ROW_INSIDE, ROW_TWO, SMALL, SMALL_LINE, STACK_GAP, UNDER_TITLE, space,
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

    /// A row's `actions` shown over its title's end while the row (its
    /// `group`) is pointed at, painted on the row's own fill over the
    /// list's `surface` (a pointer only shows or hides them: it cannot lay
    /// the row out anew).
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
            .right_0()
            .top(self.z(-1.0))
            .invisible()
            .group_hover(group, Styled::visible)
            .rounded(self.z(RADIUS))
            .bg(hsla(surface))
            .child(
                actions
                    .pl(self.z(ROW_INSIDE))
                    .rounded(self.z(RADIUS))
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

    /// What ends its first line at the right, always shown: a count, a
    /// tag, a role, an unread dot.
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
        let actions = actions.zip(group.clone()).map(|(actions, group)| {
            if open || ring {
                actions.flex_none().into_any_element()
            } else {
                ui.hover_actions(actions, group, surface, selected)
            }
        });
        let two = meta.is_some();
        let head = div()
            .relative()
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
            )
            .children(end.map(|end| div().flex().flex_none().child(end)))
            .children(actions);
        let meta = meta.map(|line| {
            line.flex()
                .items_center()
                .gap_x(ui.z(space::S4))
                .gap_y(ui.z(STACK_GAP))
                .min_w_0()
                .pl(ui.z(UNDER_TITLE))
                .text_size(ui.z(SMALL))
                .line_height(ui.z(SMALL_LINE))
                .text_color(hsla(theme.text_muted))
        });
        // The ring's border is inside the row's height and inset.
        let inset = ROW_INSIDE - 1.0;
        let height = if two { ROW_TWO } else { ROW } - 2.0;
        let lines = summary(
            div()
                .id(id)
                .flex()
                .flex_col()
                .justify_center()
                .gap(ui.z(STACK_GAP))
                .min_h(ui.z(height))
                .px(ui.z(inset))
                .when(two, |d| d.py(ui.z(STACK_GAP)))
                .child(head)
                .children(meta),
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

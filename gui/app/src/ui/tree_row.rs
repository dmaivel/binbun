//! A tree's row (the sidebar's map, a folder, the settings' sections):
//! one line (22), indented by its depth, its disclosure (a chevron in its
//! own slot, kept empty for a leaf so names line up), its icon, its name
//! (ellipsized first) and a right column (a count, an address) in the
//! placeholder's colour. Indent guides run down under each open parent's
//! chevron, the selected row's own ancestor's darker.
//!
//! The chevron's slot is a click target of its own ([`TreeRow::on_toggle`]):
//! it opens or closes the parent and nothing else, the row's own click
//! (selecting, opening the item) not run.
//!
//! A list of one level (the settings' pages) has no disclosures: its rows
//! are flat ([`TreeRow::flat`]), with no slot for one.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, App, ClickEvent, Div, ElementId, Stateful, Window, div, px};

use super::Ui;
use super::scale::{ICON, ICON_GAP, ICON_SMALL, INDENT, RADIUS, ROW, ROW_INSIDE, SMALL};
use crate::icons::icon;
use crate::theme::hsla;

/// What a click on a chevron runs.
type Toggle = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// A tree row's disclosure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disclosure {
    /// A leaf: the slot kept empty.
    Leaf,
    /// A parent folded.
    Closed,
    /// A parent open.
    Open,
}

/// A tree row being built ([`Ui::tree_row`]).
#[must_use = "a row is drawn by `build`"]
pub struct TreeRow {
    ui: Ui,
    id: ElementId,
    depth: usize,
    disclosure: Disclosure,
    icon: Option<AnyElement>,
    name: Option<AnyElement>,
    end: Option<AnyElement>,
    guide: Option<usize>,
    selected: bool,
    focused: bool,
    toggle: Option<Toggle>,
    flat: bool,
}

impl std::fmt::Debug for TreeRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeRow")
            .field("id", &self.id)
            .field("depth", &self.depth)
            .field("disclosure", &self.disclosure)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// A tree row at `depth` (0: the root's children).
    pub fn tree_row(self, id: impl Into<ElementId>, depth: usize) -> TreeRow {
        TreeRow {
            ui: self,
            id: id.into(),
            depth,
            disclosure: Disclosure::Leaf,
            icon: None,
            name: None,
            end: None,
            guide: None,
            selected: false,
            focused: false,
            toggle: None,
            flat: false,
        }
    }
}

/// The x (logical, from the row's inset) of level `level`'s guide: under
/// that level's chevron.
#[expect(clippy::cast_precision_loss, reason = "a tree's depth")]
fn guide_x(level: usize) -> f32 {
    INDENT.mul_add(level as f32, INDENT / 2.0)
}

impl TreeRow {
    /// Its disclosure.
    pub const fn disclosure(mut self, disclosure: Disclosure) -> Self {
        self.disclosure = disclosure;
        self
    }

    /// Its icon (`ICON`).
    pub fn icon(mut self, icon: impl IntoElement) -> Self {
        self.icon = Some(icon.into_any_element());
        self
    }

    /// Its name.
    pub fn name(mut self, name: impl IntoElement) -> Self {
        self.name = Some(name.into_any_element());
        self
    }

    /// Its right column: a count, an address (its caller's font).
    pub fn end(mut self, end: impl IntoElement) -> Self {
        self.end = Some(end.into_any_element());
        self
    }

    /// The level of the selected row's ancestor whose guide runs through
    /// this row, drawn darker.
    pub const fn guide(mut self, level: Option<usize>) -> Self {
        self.guide = level;
        self
    }

    /// Selected: the selected fill.
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// Its tree has the keys: a selected row's focus ring.
    pub const fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    /// In a list of one level: no disclosure's slot.
    pub const fn flat(mut self) -> Self {
        self.flat = true;
        self
    }

    /// What a click on its chevron runs (a parent's): it alone, the row's
    /// click not.
    pub fn on_toggle(
        mut self,
        toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.toggle = Some(Box::new(toggle));
        self
    }

    /// The row, for its caller's click and menu.
    pub fn build(self) -> Stateful<Div> {
        let Self {
            ui,
            id,
            depth,
            disclosure,
            icon: glyph,
            name,
            end,
            guide,
            selected,
            focused,
            toggle,
            flat,
        } = self;
        let theme = ui.theme;
        let inset = ROW_INSIDE - 1.0;
        let guides = (0..depth).map(|level| {
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .left(ui.z(inset + guide_x(level)))
                .w(px(1.0))
                .bg(hsla(if guide == Some(level) {
                    theme.border
                } else {
                    theme.border_variant
                }))
        });
        #[expect(clippy::cast_precision_loss, reason = "a tree's depth")]
        let indent = INDENT * depth as f32;
        div()
            .id(id)
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .h(ui.z(ROW))
            .pl(ui.z(inset + indent))
            .pr(ui.z(inset))
            .rounded(ui.z(RADIUS))
            .border_1()
            .border_color(hsla(if selected && focused {
                theme.border_focused
            } else {
                0
            }))
            .when(selected, |d| d.bg(hsla(theme.element_selected)))
            .when(!selected, |d| d.hover(|s| s.bg(hsla(theme.element_hover))))
            .children(guides)
            .when(!flat, |d| d.child(disclosure_slot(ui, disclosure, toggle)))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap(ui.z(ICON_GAP))
                    .children(glyph.map(|g| div().flex().flex_none().size(ui.z(ICON)).child(g)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .children(name),
                    )
                    .children(end.map(|end| {
                        div()
                            .flex_none()
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(theme.text_placeholder))
                            .child(end)
                    })),
            )
    }
}

/// A row's disclosure: its chevron (none for a leaf) in a slot of its
/// own, a click target opening or closing the parent (`toggle`).
fn disclosure_slot(ui: Ui, disclosure: Disclosure, toggle: Option<Toggle>) -> Stateful<Div> {
    let chevron = match disclosure {
        Disclosure::Leaf => None,
        Disclosure::Closed => Some(IconName::ChevronRight),
        Disclosure::Open => Some(IconName::ChevronDown),
    };
    let toggle = toggle.filter(|_| chevron.is_some());
    div()
        .id("disclosure")
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .w(ui.z(INDENT))
        .h_full()
        .children(chevron.map(|c| icon(c, ui.z(ICON_SMALL), hsla(ui.theme.text_muted))))
        .when_some(toggle, |d, toggle| {
            d.cursor_pointer().on_click(move |e, window, cx| {
                cx.stop_propagation();
                toggle(e, window, cx);
            })
        })
}

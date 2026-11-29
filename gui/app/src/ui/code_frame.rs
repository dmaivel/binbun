//! A function's frame layout on a code pane's rows (the listing's, the
//! unified listing's): its fold row is a control in the code (the control
//! fill, the panes' edge, radius 4, its text in the code font, a chevron
//! after it: a press shows or hides the slots), and each slot shown is a
//! row of its own fill (the panel's colour on the code's, radius 4), the
//! rows set apart by a gap rather than a line: the code's rows are dense
//! (17), so the gap is the scale's least (2) and each fill the row less
//! it, centred.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, div, px};

use super::Ui;
use super::scale::{ICON_SMALL, RADIUS, STACK_GAP, space};
use crate::icons::icon;
use crate::theme::hsla;

impl Ui {
    /// The fold row's control on a code row `row_h` high: `text` (the
    /// row's words in the code font), then a chevron, down while `open`.
    pub fn frame_fold(self, text: impl IntoElement, open: bool, row_h: f32) -> Div {
        let theme = self.theme;
        let chevron = if open {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .h(px(row_h) - self.z(STACK_GAP))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(theme.border_control))
            .bg(hsla(theme.element))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .cursor_pointer()
            .child(text)
            .child(icon(chevron, self.z(ICON_SMALL), hsla(theme.text_muted)))
    }

    /// A slot's row on a code row `row_h` high: `text` (the slot's
    /// offset, size, name and type in the code font) on its own fill.
    pub fn frame_slot(self, text: impl IntoElement, row_h: f32) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .h(px(row_h) - self.z(STACK_GAP))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .bg(hsla(self.theme.panel))
            .child(text)
    }

    /// A row of the frame layout as `layout_row` says (0: the fold row of
    /// a frame `open` or not; a slot's otherwise), around `text`.
    pub fn frame_row(
        self,
        layout_row: u32,
        open: bool,
        text: impl IntoElement,
        row_h: f32,
    ) -> AnyElement {
        if layout_row == 0 {
            self.frame_fold(text, open, row_h).into_any_element()
        } else {
            self.frame_slot(text, row_h).into_any_element()
        }
    }
}

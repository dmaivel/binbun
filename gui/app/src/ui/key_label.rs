//! A key binding as the registry writes it (`Ctrl-K S`): small text in
//! the placeholder's colour, at the right of a menu item, a tooltip or a
//! palette row. Keycaps (an edge around each binding, in the code font)
//! are for where keys are the subject: the key-binding editor.

use gpui_kit::prelude::*;
use gpui_kit::{Div, SharedString, div};

use super::Ui;
use super::scale::{RADIUS, SMALL, space};
use crate::theme::hsla;

impl Ui {
    /// `keys` as a label at the right of what it runs.
    pub fn key_label(self, keys: impl Into<SharedString>) -> Div {
        div()
            .flex_none()
            .whitespace_nowrap()
            .text_size(self.z(SMALL))
            .text_color(hsla(self.theme.text_placeholder))
            .child(keys.into())
    }

    /// `keys` as a keycap: an edge around them, in `code_font`.
    pub fn keycap(self, keys: impl Into<SharedString>, code_font: SharedString) -> Div {
        self.key_label(keys)
            .px(self.z(space::S4))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(self.theme.border_variant))
            .font_family(code_font)
            .text_color(hsla(self.theme.text_muted))
    }
}

//! A card in a panel: evidence, a comment, a code quote's box, a diff, a
//! question asked inline. The editor's surface, the faint edge (a border
//! separates a card from the panel the surfaces alone would not), radius
//! 6. What floats over the panes instead is a [`super::popover`].

use gpui_kit::prelude::*;
use gpui_kit::{Div, div, px};

use super::Ui;
use super::scale::{RADIUS_CARD, space};
use crate::theme::{hsla, solid};

impl Ui {
    /// A card's frame, its content laid out by its caller.
    pub fn card(self) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_col()
            .rounded(self.z(RADIUS_CARD))
            .border_1()
            .border_color(hsla(theme.border_variant))
            .bg(hsla(solid(theme.editor)))
            .overflow_hidden()
    }

    /// A card with its inset (10 across, 8 down), its parts stacked
    /// `gap` apart.
    pub fn card_padded(self, gap: f32) -> Div {
        self.card()
            .gap(self.z(gap))
            .px(self.z(space::S10))
            .py(self.z(space::S8))
    }

    /// A line across a card between its parts (a header, a footer).
    pub fn card_separator(self) -> Div {
        div()
            .flex_none()
            .h(px(1.0))
            .bg(hsla(self.theme.border_variant))
    }
}

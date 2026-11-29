//! What an empty list or panel says: its icon, one sentence (what would
//! be here, or why nothing is), and the action that fills it if there is
//! one.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, SharedString, div};

use super::Ui;
use super::scale::{ICON, ICON_GAP, ROW_INSIDE, space};
use crate::icons::icon;
use crate::theme::hsla;

impl Ui {
    /// `glyph` and `sentence` muted, `action` (a button) under them.
    pub fn empty_state(
        self,
        glyph: IconName,
        sentence: impl Into<SharedString>,
        action: Option<AnyElement>,
    ) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap(self.z(space::S8))
            .px(self.z(ROW_INSIDE))
            .py(self.z(space::S12))
            .text_color(hsla(theme.text_muted))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(ICON_GAP))
                    .child(icon(glyph, self.z(ICON), hsla(theme.text_placeholder)))
                    .child(sentence.into()),
            )
            .children(action)
    }
}

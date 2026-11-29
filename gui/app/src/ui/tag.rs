//! Tags and chips.
//!
//! - A tag names a state in a word (`detached`, `stale`, an agent's
//!   harness) where no icon says it: 11 px, an edge in its tone. Used
//!   sparingly; a status is better told by its icon ([`super::status`]).
//! - A chip is a filter that is set: its icon and value on the selected
//!   fill, an `X` that removes it.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{CONTROL, ICON, ICON_SMALL, RADIUS, SMALL_LINE, TAG, space};
use super::status::Status;
use crate::icons::icon;
use crate::theme::hsla;

/// A tag's tone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// A plain state: the muted text.
    Neutral,
    /// A state that asks nothing (resolved): the placeholder's colour.
    Faint,
    /// A status's meaning in its colour.
    Of(Status),
}

impl Ui {
    /// `text` as a tag in `tone`.
    pub fn tag(self, text: impl Into<SharedString>, tone: Tone) -> Div {
        let color = match tone {
            Tone::Neutral => self.theme.text_muted,
            Tone::Faint => self.theme.text_placeholder,
            Tone::Of(status) => status.color(self.theme),
        };
        div()
            .flex_none()
            .px(self.z(space::S4))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(color))
            .text_color(hsla(color))
            .text_size(self.z(TAG))
            .line_height(self.z(SMALL_LINE))
            .child(text.into())
    }

    /// A filter set to `label`, `glyph` before it; a click removes it.
    pub fn chip(
        self,
        id: impl Into<ElementId>,
        glyph: IconName,
        label: impl Into<SharedString>,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .h(self.z(CONTROL))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .bg(hsla(theme.element_selected))
            .min_w_0()
            .cursor_pointer()
            .child(icon(glyph, self.z(ICON), hsla(theme.text_muted)))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(label.into()),
            )
            .child(icon(
                IconName::X,
                self.z(ICON_SMALL),
                hsla(theme.text_muted),
            ))
    }
}

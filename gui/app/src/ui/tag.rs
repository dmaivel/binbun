//! Tags and chips.
//!
//! - A tag names a state in a word (`detached`, `stale`, an agent's
//!   harness) where no icon says it: 11 px, an edge in its tone. Used
//!   sparingly; a status is better told by its icon ([`super::status`]).
//! - A chip is a filter that is set: its icon and value on the selected
//!   fill, an `X` that removes it.
//! - A reference is what a post cites, folded to a line (`References to
//!   checked_add · 1`): its icon and words, small, in the control's edge
//!   (it is one); a click unfolds it (on the selected fill while unfolded).
//! - A place is a link to a place in the code a message names
//!   (`checked_add · 11EB`, as Insert Location writes it): the map pin and
//!   the place in the links' colour, small, on one line, in the control's
//!   edge and fill; a click goes there.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{CONTROL, ICON, ICON_SMALL, RADIUS, SMALL, SMALL_LINE, TAG, space};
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

    /// What a post cites as a line, `glyph` before `label`; `open` while
    /// unfolded. Its caller's click unfolds it.
    pub fn reference(
        self,
        id: impl Into<ElementId>,
        glyph: IconName,
        label: impl Into<SharedString>,
        open: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .h(self.z(CONTROL))
            .max_w_full()
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(theme.border_control))
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .cursor_pointer()
            .when(open, |d| d.bg(hsla(theme.element_selected)))
            .when(!open, |d| {
                d.bg(hsla(theme.element))
                    .hover(|s| s.bg(hsla(theme.element_hover)))
            })
            .child(icon(glyph, self.z(ICON_SMALL), hsla(theme.text_muted)))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(label.into()),
            )
    }

    /// A place named `label` (`checked_add · 11EB`) as a link. Its
    /// caller's click goes there.
    pub fn place(self, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .h(self.z(CONTROL))
            .max_w_full()
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(theme.border_control))
            .bg(hsla(theme.element))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_accent))
            .cursor_pointer()
            .child(icon(
                IconName::MapPin,
                self.z(ICON_SMALL),
                hsla(theme.text_accent),
            ))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(label.into()),
            )
    }
}

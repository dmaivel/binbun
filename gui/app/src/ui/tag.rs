//! Tags and chips: a pill with a tint and no edge says something; a
//! rectangle with the control's fill and edge does something. Neither is
//! ever a coloured outline.
//!
//! - A tag names a state in a word (`detached`, `stale`, `Suggested`, an
//!   agent's kind) where no icon says it: a fully rounded pill, 11 px, no
//!   edge, a soft wash of its tone's colour ([`tag_wash`]) and that colour
//!   as its text, made to read on the wash ([`Theme::tags`]). Used
//!   sparingly; a status is better told by its icon ([`super::status`]).
//! - A chip does something; it is a small neutral button: the resting fill
//!   (`--element`), the panes' edge, radius 4, its icon in the muted text
//!   and its label in the text; under the pointer, the hovered fill.
//!   - A filter chip ([`Ui::chip`]) is a filter that is set: its icon and
//!     value, an `X`; a click removes it.
//!   - A reference ([`Ui::reference`]) is what a post cites, folded to a
//!     line (`References to checked_add · 1`): its icon and words, small; a
//!     click unfolds it (on the selected fill while unfolded).
//!   - A place ([`Ui::place`]) is a place in the code a message names
//!     (`checked_add · 11EB`, as Insert Location writes it): the map pin
//!     and the place, small, on one line; a click goes there.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{CONTROL, ICON, ICON_SMALL, RADIUS, SMALL, SMALL_LINE, TAG, space};
use super::status::Status;
use crate::icons::{icon, spinning};
use crate::theme::{Theme, hsla, tag_wash};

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

impl Tone {
    /// Its colour (the wash's) and its ink (the text's) in `theme`.
    const fn colors(self, theme: &Theme) -> (u32, u32) {
        let tags = &theme.tags;
        match self {
            Self::Neutral | Self::Of(Status::Closed) => (theme.text_muted, tags.muted),
            Self::Faint => (theme.text_placeholder, tags.faint),
            Self::Of(Status::Open) => (theme.info, tags.info),
            Self::Of(Status::Success) => (theme.success, tags.success),
            Self::Of(Status::Agreed) => (theme.agreed, tags.agreed),
            Self::Of(Status::Error) => (theme.error, tags.error),
            Self::Of(Status::Warning) => (theme.warning, tags.warning),
            Self::Of(Status::Conflict) => (theme.conflict, tags.conflict),
        }
    }
}

impl Ui {
    /// `text` as a tag in `tone`: a pill of its wash, its ink on it.
    pub fn tag(self, text: impl Into<SharedString>, tone: Tone) -> Div {
        let (color, ink) = tone.colors(self.theme);
        div()
            .flex_none()
            .px(self.z(space::S6))
            .rounded_full()
            .bg(hsla(tag_wash(color)))
            .text_color(hsla(ink))
            .text_size(self.z(TAG))
            .line_height(self.z(SMALL_LINE))
            .whitespace_nowrap()
            .child(text.into())
    }

    /// A state as a tag in `tone` led by `glyph` (12, in the tag's ink),
    /// `text` after it; the icon alone where `text` is none (a narrow
    /// bar's: the debugger's state). The spinner
    /// ([`IconName::LoaderCircle`]) turns.
    pub fn icon_tag(self, glyph: IconName, text: Option<SharedString>, tone: Tone) -> Div {
        let (color, ink) = tone.colors(self.theme);
        let padding = if text.is_some() { space::S6 } else { space::S4 };
        let busy = matches!(glyph, IconName::LoaderCircle);
        let glyph = icon(glyph, self.z(ICON_SMALL), hsla(ink));
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .px(self.z(padding))
            .rounded_full()
            .bg(hsla(tag_wash(color)))
            .text_color(hsla(ink))
            .text_size(self.z(TAG))
            .line_height(self.z(SMALL_LINE))
            .whitespace_nowrap()
            .child(if busy {
                spinning(glyph).into_any_element()
            } else {
                glyph.into_any_element()
            })
            .children(text)
    }

    /// A chip's box: a small neutral button (the resting fill, the panes'
    /// edge, radius 4), lit (the selected fill) while `open`.
    fn chip_box(self, id: impl Into<ElementId>, open: bool) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .h(self.z(CONTROL))
            .max_w_full()
            .min_w_0()
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(theme.border_control))
            .text_color(hsla(theme.text))
            .whitespace_nowrap()
            .cursor_pointer()
            .when(open, |d| d.bg(hsla(theme.element_selected)))
            .when(!open, |d| {
                d.bg(hsla(theme.element))
                    .hover(|s| s.bg(hsla(theme.element_hover)))
            })
    }

    /// A chip's label, cut with an ellipsis where it does not fit.
    fn chip_label(label: impl Into<SharedString>) -> Div {
        div()
            .min_w_0()
            .overflow_hidden()
            .text_ellipsis()
            .child(label.into())
    }

    /// A filter set to `label`, `glyph` before it; a click removes it.
    pub fn chip(
        self,
        id: impl Into<ElementId>,
        glyph: IconName,
        label: impl Into<SharedString>,
    ) -> Stateful<Div> {
        let muted = hsla(self.theme.text_muted);
        self.chip_box(id, false)
            .child(icon(glyph, self.z(ICON), muted))
            .child(Self::chip_label(label))
            .child(icon(IconName::X, self.z(ICON_SMALL), muted))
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
        self.chip_box(id, open)
            .text_size(self.z(SMALL))
            .child(icon(glyph, self.z(ICON_SMALL), hsla(self.theme.text_muted)))
            .child(Self::chip_label(label))
    }

    /// A place named `label` (`checked_add · 11EB`). Its caller's click
    /// goes there.
    pub fn place(self, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
        self.chip_box(id, false)
            .text_size(self.z(SMALL))
            .child(icon(
                IconName::MapPin,
                self.z(ICON_SMALL),
                hsla(self.theme.text_muted),
            ))
            .child(Self::chip_label(label))
    }
}

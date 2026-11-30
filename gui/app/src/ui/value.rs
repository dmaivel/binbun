//! A value of the program at a stop: the one component every place that
//! shows one draws (Variables, Registers, Stack; the line ends and hover
//! cards to come). Its text in the code font, at the code's size in a
//! pane (13 by default) and the cards' (12) in panels and cards, its
//! digits tabular. Its states:
//!
//! - as read at this stop: the text;
//! - changed since the last stop: the `--modified` tag wash behind it (a
//!   tag's wash, as the owner chose), the text on it;
//! - the last stop's (the program runs, or this stop's read has not
//!   come): greyed, a changed one's wash kept, fainter;
//! - nothing to show (not live here, not known in this frame): the
//!   placeholder's colour.
//!
//! Every state keeps the same inset, so a value never moves as its state
//! changes.

use gpui_kit::prelude::*;
use gpui_kit::{Div, SharedString, div};

pub use binbun_gui_view::debug_values::ValueState;

use super::Ui;
use super::scale::{CODE_CARD, RADIUS, space};
use crate::sidebar::tabular;
use crate::theme::{hsla, solid, tag_wash, with_alpha};

/// A greyed changed value's wash: half a tag's.
const STALE_WASH: u8 = 0x10;

/// Where a value is drawn: its size.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Size {
    /// In a panel or a card: the cards' code size.
    Panel,
    /// In a pane, at the code's size (logical).
    Pane(f32),
}

impl Ui {
    /// `text` as a value in `state`, in the code font `font` at `size`.
    pub fn value(
        self,
        text: impl Into<SharedString>,
        state: ValueState,
        font: impl Into<SharedString>,
        size: Size,
    ) -> Div {
        let theme = self.theme;
        let (color, wash) = match state {
            ValueState::Plain => (theme.text, None),
            ValueState::Changed => (theme.text, Some(tag_wash(theme.modified))),
            ValueState::Stale { changed } => (
                theme.text_muted,
                changed.then(|| with_alpha(solid(theme.modified), STALE_WASH)),
            ),
            ValueState::Absent => (theme.text_placeholder, None),
        };
        let size = match size {
            Size::Panel => CODE_CARD,
            Size::Pane(size) => size,
        };
        div()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .px(self.z(space::S4))
            .rounded(self.z(RADIUS))
            .font_family(font.into())
            .font_features(tabular())
            .text_size(self.z(size))
            .text_color(hsla(color))
            .when_some(wash, |d, wash| d.bg(hsla(wash)))
            .child(text.into())
    }
}

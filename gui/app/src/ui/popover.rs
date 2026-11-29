//! What floats over the window (a person's card, the session's, a hover
//! card, a join request): the elevated surface, the edge of what floats
//! ([`crate::theme::Theme::border_elevated`]), radius 8 and the one
//! shadow ([`crate::theme::Theme::card_shadow`]), its header row
//! and sections apart by the faint edge. A press outside it or Escape
//! closes it ([`Dismiss::dismissed_by`]).

use std::rc::Rc;

use gpui_kit::prelude::*;
use gpui_kit::{App, Div, FontWeight, KeyDownEvent, MouseDownEvent, SharedString, Window, div};

use super::Ui;
use super::scale::{RADIUS_ELEVATED, space};
use crate::theme::{hsla, solid};

impl Ui {
    /// A popover's frame, its content laid out by its caller.
    pub fn popover(self) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_col()
            .bg(hsla(solid(theme.elevated)))
            .border_1()
            .border_color(hsla(theme.border_elevated))
            .rounded(self.z(RADIUS_ELEVATED))
            .shadow(theme.card_shadow())
            .overflow_hidden()
            .occlude()
    }

    /// A popover's header: `title`, semibold, then its actions at the
    /// right, as far from the popover's edge as from the header's top and
    /// bottom; the faint edge under it.
    pub fn popover_header(self, title: impl Into<SharedString>) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S6))
            .pl(self.z(space::S10))
            .pr(self.z(space::S6))
            .py(self.z(space::S6))
            .border_b_1()
            .border_color(hsla(self.theme.border_variant))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title.into()),
            )
    }

    /// One of a popover's sections, the faint edge above all but the
    /// first.
    pub fn popover_section(self, first: bool) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(self.z(space::S6))
            .px(self.z(space::S10))
            .py(self.z(space::S8))
            .when(!first, |d| {
                d.border_t_1().border_color(hsla(self.theme.border_variant))
            })
    }
}

/// What closes a floating surface.
pub trait Dismiss: InteractiveElement + Sized {
    /// `close` on a press outside it, or on Escape while it (or what is
    /// in it) has the focus.
    fn dismissed_by(self, close: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        let close = Rc::new(close);
        let on_escape = Rc::clone(&close);
        self.on_mouse_down_out(move |_: &MouseDownEvent, window, cx| close(window, cx))
            .on_key_down(move |e: &KeyDownEvent, window, cx| {
                if e.keystroke.key == "escape" && !e.keystroke.modifiers.modified() {
                    cx.stop_propagation();
                    on_escape(window, cx);
                }
            })
    }
}

impl<E: InteractiveElement> Dismiss for E {}

//! A mark in the code's gutter, in the debug column
//! ([`super::breakpoint::COLUMN`]) where no breakpoint or stop arrow is
//! on the line, saying what a line's threads and findings are. One icon
//! at a gutter's size: a thread's bubble in its state's colour, or a
//! finding's status icon; where the line has both, a dot at its corner in
//! the other's colour, ringed in the code's surface so it reads apart from
//! the icon. Beside a breakpoint or the stop arrow, the mark is that dot
//! alone, at the breakpoint's corner ([`Ui::code_dot`]).

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, div};

use super::Ui;
use super::scale::{DOT, ICON_SMALL, RING};
use crate::icons::icon;
use crate::theme::hsla;

impl Ui {
    /// `glyph` in `color`; `dot`'s colour at its top right corner if any,
    /// ringed in `surface` (the code's).
    pub fn code_mark(self, glyph: IconName, color: u32, dot: Option<u32>, surface: u32) -> Div {
        div()
            .relative()
            .flex_none()
            .size(self.z(ICON_SMALL))
            .child(icon(glyph, self.z(ICON_SMALL), hsla(color)))
            .when_some(dot, |d, dot| d.child(self.corner_dot(dot, surface)))
    }

    /// A mark's dot alone in `color`, at the top right corner of an icon's
    /// square (a breakpoint's, a stop arrow's), ringed in `surface`.
    pub fn code_dot(self, color: u32, surface: u32) -> Div {
        div()
            .relative()
            .flex_none()
            .size(self.z(ICON_SMALL))
            .child(self.corner_dot(color, surface))
    }

    /// The dot at an icon's top right corner: `color` ringed in `surface`
    /// (the ring outside the dot's 6, so its colour keeps them).
    fn corner_dot(self, color: u32, surface: u32) -> Div {
        let outer = DOT + 2.0 * RING;
        div()
            .absolute()
            .top(-self.z(RING + 1.0))
            .right(-self.z(RING + 1.0))
            .size(self.z(outer))
            .rounded_full()
            .bg(hsla(color))
            .border(self.z(RING))
            .border_color(hsla(surface))
    }
}

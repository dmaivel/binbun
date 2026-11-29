//! A breakpoint's glyph in the code's debug column: a dot (the scales'
//! [`DOT`]) in the breakpoint's red, its shape saying its state, so it
//! never rests on colour alone and is never taken for an error's icon.
//! Centred in a gutter icon's square ([`ICON_SMALL`]).

use gpui_kit::prelude::*;
use gpui_kit::{Bounds, Div, PathBuilder, Pixels, canvas, div, fill, point, size};

use super::Ui;
use super::scale::{DOT, ICON_SMALL};
use crate::theme::hsla;

/// What a breakpoint's glyph says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breakpoint {
    /// Set and bound: a filled dot.
    Enabled,
    /// Kept but off: a ring.
    Disabled,
    /// Stopping only when its condition holds: a filled dot with an `=`
    /// punched in it.
    Conditional,
    /// Bound to no instruction (its module not loaded, another build of
    /// it, a C line with no instruction): a ring struck through, in the
    /// muted text, not the red.
    Unbound,
    /// Set while the target refuses changes as it runs, written at the
    /// next stop: a dashed ring.
    Pending,
}

impl Breakpoint {
    /// Every state, as the gallery shows them.
    pub const ALL: [Self; 5] = [
        Self::Enabled,
        Self::Disabled,
        Self::Conditional,
        Self::Unbound,
        Self::Pending,
    ];
}

/// The edge of a ring and the strokes inside a dot (logical).
const STROKE: f32 = 1.0;

/// The debug column's width: a gutter's icon and 2 on each side, as the
/// mark column's.
pub const COLUMN: f32 = super::code_mark::COLUMN;

impl Ui {
    /// `state`'s glyph, drawn over `ground` (the code's surface): what is
    /// punched in a dot takes its colour.
    pub fn breakpoint(self, state: Breakpoint, ground: u32) -> Div {
        let theme = self.theme;
        let red = hsla(theme.breakpoint);
        let dot = || {
            div()
                .relative()
                .flex_none()
                .size(self.z(DOT))
                .rounded_full()
        };
        let ring = |color| dot().border(self.z(STROKE)).border_color(color);
        let glyph = match state {
            Breakpoint::Enabled => dot().bg(red),
            Breakpoint::Disabled => ring(red),
            Breakpoint::Pending => ring(red).border_dashed(),
            Breakpoint::Conditional => dot().bg(red).child(self.punched_equals(ground)),
            Breakpoint::Unbound => {
                ring(hsla(theme.text_muted)).child(self.struck(theme.text_muted))
            }
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(self.z(ICON_SMALL))
            .child(glyph)
    }

    /// An `=` across a dot, in `ground`: two bars a stroke thick, a
    /// stroke in from the dot's top and bottom edges' caps, two strokes
    /// apart (on whole pixels at 1:1).
    fn punched_equals(self, ground: u32) -> impl IntoElement {
        let unit = self.z(STROKE);
        canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, (), window, _| {
                for row in [1.0, 4.0] {
                    let at = Bounds::new(
                        point(bounds.origin.x + unit, bounds.origin.y + unit * row),
                        size(bounds.size.width - unit * 2.0, unit),
                    );
                    window.paint_quad(fill(at, hsla(ground)));
                }
            },
        )
        .absolute()
        .size_full()
    }

    /// A stroke from the dot's top right to its bottom left, in `color`,
    /// across its ring (laid over the ring's edge, not inside it).
    fn struck(self, color: u32) -> impl IntoElement {
        let unit = self.z(STROKE);
        canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, (), window, _| {
                let Bounds { origin, size } = bounds;
                let inset = unit * 0.5;
                let mut path = PathBuilder::stroke(unit);
                path.move_to(point(origin.x + size.width - inset, origin.y + inset));
                path.line_to(point(origin.x + inset, origin.y + size.height - inset));
                if let Ok(path) = path.build() {
                    window.paint_path(path, hsla(color));
                }
            },
        )
        .absolute()
        .top(-unit)
        .left(-unit)
        .size(self.z(DOT))
    }
}

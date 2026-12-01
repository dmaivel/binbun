//! A breakpoint's glyph in the code's debug column: a dot (the scales'
//! [`DOT`]) in the breakpoint's red, its shape saying its state, so it
//! never rests on colour alone and is never taken for an error's icon.
//! Centred in a gutter icon's square ([`ICON_SMALL`]). The pc's arrow
//! beside it, in the accent (binbun's "current"): filled at the stop,
//! hollow at a caller frame's line; where both are on a row, the dot
//! sits on the arrow's tail, ringed in the row's colour. Where a click
//! would set one, a ghost of the dot. Someone else's stop, followed, has
//! the same arrow in their colour ([`Ui::debug_cell_in`]): the shape says
//! a stop, the colour whose.

use binbun_gui_view::collab::Avatar;
use gpui_kit::prelude::*;
use gpui_kit::{Bounds, Div, Hsla, PathBuilder, Pixels, canvas, div, fill, point, px, size};

use super::Ui;
use super::avatar;
use super::scale::{DOT, ICON_SMALL};
use crate::theme::{derive, hsla, solid, with_alpha};
pub use binbun_gui_view::debug::Glyph as Breakpoint;
pub use binbun_gui_view::debug_marks::Arrow;

/// The edge of a ring and the strokes inside a dot (logical).
const STROKE: f32 = 1.0;

/// The alpha of the ghost dot: a hint of the red, not a breakpoint.
const GHOST_ALPHA: u8 = 0x66;

/// The pc's arrow in a gutter icon's square (logical, from its top
/// left): a shaft from the left, a head pointing right at the code.
const ARROW: [(f32, f32); 7] = [
    (1.0, 4.0),
    (6.0, 4.0),
    (6.0, 1.5),
    (11.0, 6.0),
    (6.0, 10.5),
    (6.0, 8.0),
    (1.0, 8.0),
];

/// Where the arrow's square starts in the debug column with a dot on its
/// tail, and where the dot's square does (logical): the arrow's head
/// short of the column's end, the dot a pixel in from the pane's edge.
const BESIDE: (f32, f32) = (4.0, -2.0);

/// The debug column's width: a gutter's icon and 2 on each side. It is
/// the code's whole gutter before the line numbers (the C's) or the
/// branch arrows (the listing's): a line's threads and findings show in
/// it too ([`super::code_mark`]).
pub const COLUMN: f32 = 16.0;

/// Someone else's avatar on their stop's row, in the debug column: a
/// gutter's icon.
pub const THEIRS: f32 = ICON_SMALL;

/// Their stop's arrow beside it, its head toward the code.
const THEIRS_ARROW: f32 = 8.0;

/// What a row's debug column points with.
#[derive(Clone, Copy, Debug)]
pub enum Pointer<'a> {
    /// This window's own: the stop's or a caller's arrow, in the accent.
    Own(Arrow),
    /// Someone else's stop, followed: in their colour, their avatar on it.
    Theirs(&'a Avatar),
}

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

    /// The ghost of an enabled breakpoint's dot: where a click in the
    /// debug column sets one.
    pub fn breakpoint_ghost(self) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(self.z(ICON_SMALL))
            .child(
                div()
                    .flex_none()
                    .size(self.z(DOT))
                    .rounded_full()
                    .bg(hsla(with_alpha(solid(self.theme.breakpoint), GHOST_ALPHA))),
            )
    }

    /// The pc's arrow in a gutter icon's square: filled in the accent at
    /// the stop, its edge alone at a caller frame's line; edged in `halo`
    /// where it lies over colours it would not read on (an overview's).
    pub fn pc_arrow(self, arrow: Arrow, halo: Option<u32>) -> Div {
        self.pc_arrow_in(arrow, halo, hsla(self.theme.pc_arrow))
    }

    /// The pc's arrow in `color`: someone else's stop in theirs (a
    /// person's badge, the line Follow shows).
    pub fn pc_arrow_in(self, arrow: Arrow, halo: Option<u32>, color: Hsla) -> Div {
        self.arrow_sized(arrow, (halo, color), ICON_SMALL)
    }

    /// A person's debugging badge, `size` across: the stop's arrow in
    /// their `color`, edged in `halo` (the surface's colour, over their
    /// avatar's edge).
    pub fn stop_badge(self, color: Hsla, halo: u32, size: f32) -> Div {
        self.arrow_sized(Arrow::Stop, (Some(halo), color), size)
    }

    /// The arrow in a square `size` across (its shape drawn on
    /// [`ICON_SMALL`]'s grid, scaled).
    fn arrow_sized(self, arrow: Arrow, (halo, color): (Option<u32>, Hsla), size: f32) -> Div {
        let unit = self.z(STROKE * size / ICON_SMALL);
        let line = self.z(STROKE);
        let shape = canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, (), window, _| {
                let at = |(x, y): (f32, f32)| {
                    point(bounds.origin.x + unit * x, bounds.origin.y + unit * y)
                };
                let points: Vec<_> = ARROW.iter().copied().map(at).collect();
                if let Some(halo) = halo {
                    let mut edge = PathBuilder::stroke(line * 2.0);
                    edge.add_polygon(&points, true);
                    if let Ok(edge) = edge.build() {
                        window.paint_path(edge, hsla(halo));
                    }
                }
                let mut path = match arrow {
                    Arrow::Stop => PathBuilder::fill(),
                    Arrow::Caller => PathBuilder::stroke(line),
                };
                path.add_polygon(&points, true);
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
            },
        )
        .absolute()
        .size_full();
        div().relative().flex_none().size(self.z(size)).child(shape)
    }

    /// A row's cell of the debug column ([`COLUMN`] wide, `row_h` tall):
    /// the pc's `arrow`, and `glyph` (else the ghost dot if `ghost`), over
    /// `ground` (the row's colour as drawn). Nothing to draw: `None`.
    pub fn debug_cell(
        self,
        arrow: Option<Arrow>,
        glyph: Option<Breakpoint>,
        ghost: bool,
        ground: u32,
        row_h: f32,
    ) -> Option<Div> {
        self.debug_cell_in(arrow.map(Pointer::Own), glyph, ghost, ground, row_h)
    }

    /// [`Self::debug_cell`] with this window's arrow or someone else's
    /// stop ([`Pointer`]): theirs is the stop's arrow in their colour with
    /// their avatar ([`THEIRS`] across) on its tail, so whose it is reads
    /// without its hue; with a breakpoint on the row, the dot takes the
    /// avatar's place.
    pub fn debug_cell_in(
        self,
        pointer: Option<Pointer<'_>>,
        glyph: Option<Breakpoint>,
        ghost: bool,
        ground: u32,
        row_h: f32,
    ) -> Option<Div> {
        let dot = glyph
            .map(|g| self.breakpoint(g, ground))
            .or_else(|| ghost.then(|| self.breakpoint_ghost()));
        let cell = div()
            .absolute()
            .left_0()
            .top_0()
            .w(self.z(COLUMN))
            .h(px(row_h))
            .flex()
            .items_center()
            .justify_center();
        let (arrow, color, theirs) = match pointer {
            None => return dot.map(|dot| cell.child(dot)),
            Some(Pointer::Own(arrow)) => (arrow, hsla(self.theme.pc_arrow), None),
            Some(Pointer::Theirs(avatar)) => (
                Arrow::Stop,
                hsla(derive::mark_on(
                    avatar::rgba_of(avatar, self.theme.dark),
                    solid(ground),
                )),
                Some(avatar),
            ),
        };
        match (theirs, dot) {
            (None, None) => Some(cell.child(self.pc_arrow_in(arrow, None, color))),
            (Some(avatar), None) => {
                // Their face at the column's left, the arrow's head out of
                // it toward the code, edged in the row's colour.
                let both = div()
                    .relative()
                    .w(self.z(COLUMN))
                    .h(self.z(ICON_SMALL))
                    .child(self.avatar(avatar, THEIRS).absolute().top_0().left_0())
                    .child(
                        self.stop_badge(color, ground, THEIRS_ARROW)
                            .absolute()
                            .top(self.z((ICON_SMALL - THEIRS_ARROW) / 2.0))
                            .left(self.z(COLUMN - THEIRS_ARROW)),
                    );
                Some(cell.child(both))
            }
            (_, Some(dot)) => {
                let (arrow_at, dot_at) = BESIDE;
                let square = self.z(ICON_SMALL);
                let ring = DOT + 2.0 * STROKE;
                let both = div()
                    .relative()
                    .w(self.z(COLUMN))
                    .h(square)
                    .child(
                        self.pc_arrow_in(arrow, None, color)
                            .absolute()
                            .top_0()
                            .left(self.z(arrow_at)),
                    )
                    .child(
                        div()
                            .absolute()
                            .left(self.z(dot_at + (ICON_SMALL - ring) / 2.0))
                            .top(self.z((ICON_SMALL - ring) / 2.0))
                            .size(self.z(ring))
                            .rounded_full()
                            .bg(hsla(ground)),
                    )
                    .child(dot.absolute().top_0().left(self.z(dot_at)));
                Some(cell.child(both))
            }
        }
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

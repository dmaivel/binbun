//! A code row's plain parts drawn as one element ([`painted`]): its text,
//! its line number or address and bytes, the washes and tints behind them.
//! Each frame lays out and styles every element of the rows in view: a
//! row of nested elements costs that many times over, one painted costs
//! its shaped text.
//!
//! Each piece lands on the pixels the row's elements put it on: layout
//! rounds each length given it and each edge it places to device pixels
//! (halves toward zero, [`snap`]), and the carets and marks beside the
//! text are still laid out.

use gpui_kit::{
    App, Bounds, ContentMask, Hsla, IntoElement, Pixels, Point, ShapedLine, SharedString, Styled,
    TextAlign, TextRun, Window, canvas, fill, point, px, size,
};

/// A part of a painted row, its edges in pixels from the row's left edge.
pub enum Piece {
    /// A rectangle the row's height: its left edge, width and colour.
    Quad(f32, f32, Hsla),
    /// A line of text from `left`, with its runs (colours, backgrounds,
    /// underlines); shown only between `clip`'s edges, if any; `centered`
    /// in the row's height as a flex row's `items_center` places it, else
    /// at its top.
    Text {
        left: f32,
        text: SharedString,
        runs: Vec<TextRun>,
        clip: Option<(f32, f32)>,
        centered: bool,
    },
}

/// `length` on whole device pixels at `scale`, as layout rounds the
/// lengths it is given and the edges it places: halves toward zero.
pub fn snap(length: f32, scale: f32) -> f32 {
    ((length * scale).abs() - 0.5).ceil().copysign(length) / scale
}

/// `pieces` drawn in order over the whole of their parent (a code row),
/// in the code font of `font_size`, its text's lines `line_height` tall.
pub fn painted(pieces: Vec<Piece>, font_size: Pixels, line_height: f32) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, (), window: &mut Window, cx: &mut App| {
            let scale = window.scale_factor();
            let (x, top, height) = (bounds.origin.x, bounds.origin.y, bounds.size.height);
            // A centered text's box is its line height rounded up to device
            // pixels, as layout measures text; its top edge rounds.
            let measured = (line_height * scale).ceil() / scale;
            let middle = px(snap(
                f32::from(top) + (f32::from(height) - measured) / 2.0,
                scale,
            ));
            let line_height = px(line_height);
            for piece in &pieces {
                match piece {
                    Piece::Quad(left, width, color) => {
                        let at = point(x + px(*left), top);
                        window.paint_quad(fill(Bounds::new(at, size(px(*width), height)), *color));
                    }
                    Piece::Text {
                        left,
                        text,
                        runs,
                        clip,
                        centered,
                    } => {
                        let line =
                            window
                                .text_system()
                                .shape_line(text.clone(), font_size, runs, None);
                        let at = point(x + px(*left), if *centered { middle } else { top });
                        match clip {
                            Some((from, to)) => {
                                let shown = Bounds::from_corners(
                                    point(x + px(*from), top),
                                    point(
                                        x + px(to.min(f32::from(bounds.size.width))),
                                        top + height,
                                    ),
                                );
                                window.with_content_mask(
                                    Some(ContentMask { bounds: shown }),
                                    |window| {
                                        paint_line(&line, at, line_height, window, cx);
                                    },
                                );
                            }
                            None => paint_line(&line, at, line_height, window, cx),
                        }
                    }
                }
            }
        },
    )
    .absolute()
    .size_full()
}

/// `line` at `at`: its runs' backgrounds, then its glyphs over them, as a
/// styled text paints.
fn paint_line(
    line: &ShapedLine,
    at: Point<Pixels>,
    line_height: Pixels,
    window: &mut Window,
    cx: &mut App,
) {
    let _ = line.paint_background(at, line_height, TextAlign::Left, None, window, cx);
    let _ = line.paint(at, line_height, TextAlign::Left, None, window, cx);
}

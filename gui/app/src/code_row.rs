//! A code row's common parts drawn as one element ([`painted`]): its line
//! number (the line's tint behind it), the selections' washes and the
//! line's text, the text and washes shown right of the gutter only and
//! moved by the sideways scroll. Each frame lays out and styles every
//! element of the rows in view: a row of nested elements costs that many
//! times over, one painted costs its shaped text.
//!
//! Its parts land on the pixels the row's elements would have: layout
//! rounds each length given it and each edge it places to device pixels
//! (halves toward zero), and the carets and marks beside the text are
//! still laid out.

use gpui_kit::{
    App, Bounds, ContentMask, Hsla, IntoElement, Pixels, SharedString, Styled, TextAlign, TextRun,
    Window, canvas, fill, point, px, size,
};

/// A row's line number ([`Painted::number`]).
pub struct Number {
    /// Its text, padded as the gutter shows it.
    pub text: SharedString,
    /// Its one run (the code font, its colour).
    pub run: TextRun,
    /// The line's tint, behind it.
    pub tint: Option<Hsla>,
}

/// What [`painted`] draws of a row, its positions in pixels from the row's
/// left edge, before they are rounded.
pub struct Painted {
    /// The line number, at `column`, the rest of the gutter wide.
    pub number: Option<Number>,
    /// The line's text and its runs (colours, backgrounds, underlines),
    /// `pad` past the gutter.
    pub text: Option<(SharedString, Vec<TextRun>)>,
    /// The selections' washes under the text: left (from the row's left
    /// edge before the sideways scroll), width, colour.
    pub washes: Vec<(f32, f32, Hsla)>,
    /// Where the line number starts (past the debug column).
    pub column: f32,
    /// Where the scrolled part starts: the gutter's width.
    pub gutter: f32,
    /// The space between the gutter and the text.
    pub pad: f32,
    /// The sideways scroll.
    pub sideways: f32,
    /// The code font's size.
    pub font_size: Pixels,
    /// The row's height (the text's line height).
    pub row_h: f32,
}

/// `row` drawn over the whole of its parent (a code row): washes, then the
/// text, clipped to the right of the gutter, then the line number.
pub fn painted(row: Painted) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, (), window: &mut Window, cx: &mut App| {
            let scale = window.scale_factor();
            let snap = |v: f32| px(((v * scale).abs() - 0.5).ceil().copysign(v) / scale);
            let line_height = px(row.row_h);
            let (x, y) = (bounds.origin.x, bounds.origin.y);
            let gutter = snap(row.gutter);
            // The scrolled content's left edge, placed `-gutter - sideways`
            // from the gutter's.
            let content = x + gutter - snap(row.gutter + row.sideways);
            let scrolled = Bounds::from_corners(point(x + gutter, y), bounds.bottom_right());
            window.with_content_mask(Some(ContentMask { bounds: scrolled }), |window| {
                for &(left, width, color) in &row.washes {
                    let at = point(content + snap(left), y);
                    window.paint_quad(fill(Bounds::new(at, size(snap(width), line_height)), color));
                }
                if let Some((text, runs)) = &row.text {
                    let line =
                        window
                            .text_system()
                            .shape_line(text.clone(), row.font_size, runs, None);
                    let at = point(content + gutter + snap(row.pad), y);
                    // Backgrounds (highlights) first: glyphs go over them.
                    let _ =
                        line.paint_background(at, line_height, TextAlign::Left, None, window, cx);
                    let _ = line.paint(at, line_height, TextAlign::Left, None, window, cx);
                }
            });
            if let Some(number) = &row.number {
                let at = point(x + snap(row.column), y);
                if let Some(tint) = number.tint {
                    let width = snap(row.gutter - row.column);
                    window.paint_quad(fill(Bounds::new(at, size(width, line_height)), tint));
                }
                let line = window.text_system().shape_line(
                    number.text.clone(),
                    row.font_size,
                    std::slice::from_ref(&number.run),
                    None,
                );
                let _ = line.paint(at, line_height, TextAlign::Left, None, window, cx);
            }
        },
    )
    .absolute()
    .size_full()
}

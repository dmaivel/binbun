//! Where a card opened at a name sits (the rename box): in its pane's
//! content, below the pane's header and controls, under the name's line
//! from the name's left; above the line where there is no room under it;
//! never past the content's edges.

/// A rectangle in window pixels, `y` growing downwards.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    /// The left edge.
    pub x: f32,
    /// The top edge.
    pub y: f32,
    /// The width.
    pub w: f32,
    /// The height.
    pub h: f32,
}

impl Rect {
    /// The right edge.
    fn right(self) -> f32 {
        self.x + self.w
    }

    /// The bottom edge.
    fn bottom(self) -> f32 {
        self.y + self.h
    }
}

/// The name a card is about, where it shows: its left edge and its
/// line's top and bottom.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Name {
    /// The name's left edge.
    pub x: f32,
    /// Its line's top.
    pub top: f32,
    /// Its line's bottom.
    pub bottom: f32,
}

/// Where a card `w` × `h` about `name` goes in `area` (its pane's
/// content, the header above it): under the name's line from the name's
/// left; above the line where the room under it is short and above it
/// is not (else on the roomier side); kept inside `area`, no wider or
/// taller than it. With no name in sight (`None`, or its line outside
/// `area`), at `area`'s top left.
pub fn at_name(name: Option<Name>, w: f32, h: f32, area: Rect) -> Rect {
    let w = w.min(area.w).max(0.0);
    let h = h.min(area.h).max(0.0);
    let name = name.filter(|n| n.bottom > area.y && n.top < area.bottom());
    let Some(name) = name else {
        return Rect {
            x: area.x,
            y: area.y,
            w,
            h,
        };
    };
    let room_below = area.bottom() - name.bottom;
    let room_above = name.top - area.y;
    let y = if room_below >= h || (room_above < h && room_below >= room_above) {
        name.bottom
    } else {
        name.top - h
    };
    // `min` then `max`: a degenerate area keeps the card at its top left.
    let y = y.min(area.bottom() - h).max(area.y);
    let x = name.x.min(area.right() - w).max(area.x);
    Rect { x, y, w, h }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pane's content: below a 40 px header, 600 × 400.
    const AREA: Rect = Rect {
        x: 200.0,
        y: 100.0,
        w: 600.0,
        h: 400.0,
    };

    /// A name at `x` on a 20 px line at `top`, as [`at_name`] takes it.
    #[expect(clippy::unnecessary_wraps, reason = "at_name's argument")]
    fn name(x: f32, top: f32) -> Option<Name> {
        Some(Name {
            x,
            top,
            bottom: top + 20.0,
        })
    }

    #[test]
    fn under_the_name_from_its_left() {
        let r = at_name(name(300.0, 160.0), 420.0, 40.0, AREA);
        assert_eq!(
            r,
            Rect {
                x: 300.0,
                y: 180.0,
                w: 420.0,
                h: 40.0
            }
        );
    }

    #[test]
    fn above_the_line_near_the_bottom() {
        let r = at_name(name(300.0, 460.0), 420.0, 40.0, AREA);
        assert_eq!(r.y, 420.0);
    }

    #[test]
    fn never_over_the_header() {
        // The name on the first line of a pane too short for the card
        // under it: the card stays in the content, never above it.
        let area = Rect { h: 50.0, ..AREA };
        let r = at_name(name(300.0, 100.0), 420.0, 40.0, area);
        assert!(r.y >= area.y);
        assert!(r.y + r.h <= area.y + area.h);
        // The first line, room below: under it, not over the header.
        let r = at_name(name(300.0, 100.0), 420.0, 40.0, AREA);
        assert_eq!(r.y, 120.0);
    }

    #[test]
    fn kept_inside_the_right_edge() {
        let r = at_name(name(700.0, 160.0), 420.0, 40.0, AREA);
        assert_eq!(r.x, 380.0);
        assert_eq!(r.x + r.w, AREA.x + AREA.w);
    }

    #[test]
    fn a_name_scrolled_left_starts_at_the_content() {
        let r = at_name(name(120.0, 160.0), 420.0, 40.0, AREA);
        assert_eq!(r.x, AREA.x);
    }

    #[test]
    fn no_wider_than_a_narrow_pane() {
        let area = Rect { w: 300.0, ..AREA };
        let r = at_name(name(260.0, 160.0), 420.0, 40.0, area);
        assert_eq!((r.x, r.w), (200.0, 300.0));
    }

    #[test]
    fn no_name_in_sight_at_the_top_left() {
        let top_left = Rect {
            x: 200.0,
            y: 100.0,
            w: 420.0,
            h: 40.0,
        };
        assert_eq!(at_name(None, 420.0, 40.0, AREA), top_left);
        // Scrolled out above or below.
        assert_eq!(at_name(name(300.0, 40.0), 420.0, 40.0, AREA), top_left);
        assert_eq!(at_name(name(300.0, 520.0), 420.0, 40.0, AREA), top_left);
    }

    #[test]
    fn a_degenerate_area_does_not_panic() {
        let area = Rect {
            w: -5.0,
            h: -5.0,
            ..AREA
        };
        let r = at_name(name(300.0, 100.0), 420.0, 40.0, area);
        assert_eq!((r.w, r.h), (0.0, 0.0));
    }
}

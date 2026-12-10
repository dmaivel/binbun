//! The debugger in the listing and the C: the debug column (the pc's
//! arrow, breakpoints, a ghost dot where a click sets one; a click toggles
//! one; a line's threads and findings show in it too), as the unified
//! listing's rows and the
//! graph's blocks carry it row by row; the stop's and a caller's rows
//! ([`Workspace::debug_band`]), "pc is elsewhere" at the edge of a pane
//! on its own that does not show the pc, and the pc and the breakpoints
//! on the scrollbar (the arrow, dots) and on the feature map.

use binbun_gui_view::cdoc::CDocument;
use binbun_gui_view::commands::Command;
use binbun_gui_view::debug_marks::{self, Arrow, CMarks, Side, breakpoint_tip};
use binbun_gui_view::feature_map::Across;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::{LineKind, Listing};
use binbun_session::debugger::Request;
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Context, Div, ElementId, MouseButton, MouseDownEvent, MouseMoveEvent, Pixels,
    Point, Window, div, px,
};

use crate::collab::FollowedStop;
use crate::listing_view::SCROLLBAR;
use crate::theme::{hsla, solid};
use crate::ui::Ui;
use crate::ui::breakpoint::{Breakpoint, COLUMN};
use crate::ui::button::Kind;
use crate::ui::scale::{CONTROL_INSET, DOT, ICON_SMALL, RADIUS};
use crate::workspace::{TabKind, Workspace, rows_in, whole_rows_in};

/// Where "pc is elsewhere" sits and which way it points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elsewhere {
    /// Before the rows shown: at the top.
    Above,
    /// After them: at the bottom.
    Below,
    /// In another function than the C shows: at the bottom.
    Away,
}

impl From<Side> for Elsewhere {
    fn from(side: Side) -> Self {
        match side {
            Side::Above => Self::Above,
            Side::Below => Self::Below,
        }
    }
}

/// A mark on a scrollbar or the feature map: the pc, or a breakpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overview {
    /// The pc (or, stopped outside the binary, its caller line).
    Pc,
    /// A breakpoint.
    Breakpoint(Breakpoint),
}

impl Workspace {
    /// The band of a row the debugger marks: the stop line's or a caller
    /// frame's, replacing the row's own background.
    pub(crate) fn debug_band(&self, arrow: Option<Arrow>) -> Option<u32> {
        arrow.map(|arrow| match arrow {
            Arrow::Stop => self.theme.debug_line,
            Arrow::Caller => self.theme.debug_frame_line,
        })
    }

    /// The row under the pointer in pane `id`'s debug column, if any.
    pub(crate) fn ghost_row(&self, id: PaneId) -> Option<u64> {
        self.debug_hover
            .filter(|&(pane, _)| pane == id)
            .map(|(_, row)| row)
    }

    /// Row `n`'s cell of pane `id`'s debug column where each row carries
    /// its own (the unified listing's, a graph block's), drawn by `ui` (a
    /// graph's zoom in it) over `ground`, `row_h` tall: the `arrow`, and
    /// else the stop this window follows (`followed`, in its person's
    /// colour with their face), and for an instruction at `address` its
    /// breakpoint, the ghost dot under the pointer, the breakpoint's
    /// tooltip, a click toggling it.
    pub(crate) fn row_debug_cell(
        &self,
        (id, n): (PaneId, u64),
        address: Option<u64>,
        (arrow, followed): (Option<Arrow>, Option<&FollowedStop>),
        (ui, ground, row_h): (Ui, u32, f32),
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let glyph = address.and_then(|a| self.debug.glyph_at(a));
        let ghost = address.is_some() && glyph.is_none() && self.ghost_row(id) == Some(n);
        let cell = ui.debug_cell_in(Self::pointer(arrow, followed), glyph, ghost, ground, row_h);
        let Some(address) = address else {
            return cell.map(IntoElement::into_any_element);
        };
        let tip = self
            .debug
            .breakpoint_at(address)
            .map_or_else(|| "Set Breakpoint".to_owned(), breakpoint_tip);
        Some(
            div()
                .id(ElementId::NamedInteger(
                    format!("debug-cell-{}", id.0).into(),
                    n,
                ))
                .absolute()
                .left_0()
                .top_0()
                .w(ui.z(COLUMN))
                .h(px(row_h))
                .cursor_pointer()
                .tooltip(self.key_tooltip(tip, Command::ToggleBreakpoint))
                .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                    let hover = hovered.then_some((id, n));
                    if this.debug_hover != hover && (*hovered || this.ghost_row(id) == Some(n)) {
                        this.debug_hover = hover;
                        cx.notify();
                    }
                }))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                        let request = this.debug.toggle_at(address);
                        this.send_debug(request, cx);
                    }),
                )
                .children(cell)
                .into_any_element(),
        )
    }

    /// The listing row `n` of pane `id` shows: its arrow, its breakpoint's
    /// glyph, whether a click there sets one (an instruction).
    pub(crate) fn listing_debug(
        &self,
        listing: &Listing,
        n: u64,
    ) -> (Option<Arrow>, Option<Breakpoint>, bool) {
        let Some(line) = listing.line(n).filter(|l| l.kind == LineKind::Instruction) else {
            return (None, None, false);
        };
        (
            debug_marks::arrow_at(&self.debug, line.address),
            self.debug.glyph_at(line.address),
            true,
        )
    }

    /// The debugger's marks in `document`.
    pub(crate) fn c_debug(&self, document: &CDocument) -> CMarks {
        debug_marks::c_marks(&self.debug, document, |a| self.of_document(document, a))
    }

    /// The debugger's marks in `document` as pane `id` shows its lines: a
    /// folded line's on its fold's header.
    pub(crate) fn c_debug_in(&self, id: PaneId, document: &CDocument) -> CMarks {
        self.c_debug(document).onto(&self.c_shown(id, document))
    }

    /// The line of `document` the pc is on, if it is in its function.
    pub(crate) fn c_pc_line(&self, document: &CDocument) -> Option<usize> {
        self.debug
            .pc_address()
            .filter(|&a| self.of_document(document, a))
            .and_then(|a| document.line_for(a))
    }

    /// Whether the instruction at `address` is of `document`'s function.
    fn of_document(&self, document: &CDocument, address: u64) -> bool {
        self.listing
            .as_ref()
            .and_then(|l| l.function_of(address))
            .is_some_and(|(f, _)| f == document.function)
    }

    /// The row of pane `id` (the listing's; the C's line, its folds
    /// skipped) under `position` (the window's), counted as its clicks
    /// count them.
    fn debug_row_at(&self, id: PaneId, position: Point<Pixels>) -> Option<u64> {
        let c = matches!(self.layout.active(id), Some(TabKind::C { .. }));
        let state = self.panes.get(&id)?;
        let (anchor, height) = if c {
            (state.c.scroll.anchor, self.settings.c_line_height)
        } else {
            (
                state.listing.scroll.anchor,
                self.settings.listing_line_height,
            )
        };
        let y = f32::from(position.y - state.bounds.get().origin.y);
        let row = anchor.line + rows_in(y + anchor.offset + 1.0, self.row(height)) - 1;
        if !c {
            return Some(row);
        }
        let document = self.c_document(id)?;
        let line = self
            .c_shown(id, &document)
            .line(usize::try_from(row).ok()?)?;
        Some(line as u64)
    }

    /// Pane `id`'s debug column, over its rows' cells: the pointer there
    /// shows the ghost dot, and a tooltip on a breakpoint (its number,
    /// hits, why it is not set) or where one would be set; a click
    /// toggles the breakpoint of the row (an instruction's in the
    /// listing, the line's in the C).
    pub(crate) fn debug_column(&self, id: PaneId, cx: &mut Context<Self>) -> AnyElement {
        let row = self.ghost_row(id);
        let tip = row.and_then(|row| self.column_tip(id, row));
        div()
            // Keyed by the row pointed at, so each row's tooltip starts
            // afresh.
            .id(ElementId::NamedInteger(
                format!("debug-column-{}", id.0).into(),
                row.unwrap_or(u64::MAX),
            ))
            .absolute()
            .left_0()
            .top_0()
            .bottom_0()
            .w(self.z(COLUMN))
            .cursor_pointer()
            .when_some(tip, |d, tip| {
                d.tooltip(self.key_tooltip(tip, Command::ToggleBreakpoint))
            })
            .on_mouse_move(cx.listener(move |this, e: &MouseMoveEvent, _, cx| {
                let hover = this.debug_row_at(id, e.position).map(|row| (id, row));
                if this.debug_hover != hover {
                    this.debug_hover = hover;
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                if !*hovered && this.ghost_row(id).is_some() {
                    this.debug_hover = None;
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    if let Some(row) = this.debug_row_at(id, e.position) {
                        this.toggle_breakpoint_row(id, row, cx);
                    }
                }),
            )
            .into_any_element()
    }

    /// The tooltip of row `row` of pane `id`'s debug column: its
    /// breakpoint's, else where a click sets one, "Set Breakpoint".
    fn column_tip(&self, id: PaneId, row: u64) -> Option<String> {
        let kind = self.layout.active(id)?;
        let breakpoint = if matches!(kind, TabKind::Listing) {
            let line = self
                .listing
                .as_ref()?
                .line(row)
                .filter(|l| l.kind == LineKind::Instruction)?;
            self.debug.breakpoint_at(line.address)
        } else if matches!(kind, TabKind::C { .. }) {
            let document = self.document(kind)?;
            let n = usize::try_from(row).ok()?;
            let line = document.lines.get(n)?;
            match self.c_debug_in(id, document).breakpoints.get(&n) {
                Some(drawn) => self.debug.breakpoints.iter().find(|b| b.id == drawn.id),
                None if line.addresses.is_empty() => return None,
                None => None,
            }
        } else {
            return None;
        };
        Some(breakpoint.map_or_else(|| "Set Breakpoint".to_owned(), breakpoint_tip))
    }

    /// Toggles the breakpoint of row `row` of pane `id` (a click in the
    /// debug column, F2 on the cursor's row): an instruction's in the
    /// listing; in the C, the one drawn on the line, else the line's.
    pub(crate) fn toggle_breakpoint_row(&mut self, id: PaneId, row: u64, cx: &mut Context<Self>) {
        let request = match self.layout.active(id) {
            Some(TabKind::Listing) => self
                .listing
                .as_ref()
                .and_then(|l| l.line(row))
                .filter(|l| l.kind == LineKind::Instruction)
                .map(|l| self.debug.toggle_at(l.address)),
            Some(kind @ TabKind::C { .. }) => {
                let Some(document) = self.document(kind).cloned() else {
                    return;
                };
                let Ok(n) = usize::try_from(row) else {
                    return;
                };
                let drawn = self.c_debug_in(id, &document).breakpoints.get(&n).copied();
                match drawn {
                    Some(drawn) => Some(Request::RemoveBreakpoint(drawn.id)),
                    None => document
                        .lines
                        .get(n)
                        .filter(|l| !l.addresses.is_empty())
                        .map(|_| {
                            self.debug.toggle_line(
                                document.function,
                                document.entry,
                                document.view,
                                n,
                            )
                        }),
                }
            }
            _ => None,
        };
        if let Some(request) = request {
            self.send_debug(request, cx);
        }
        cx.notify();
    }

    /// Where the pc is from pane `id`'s rows, if it is stopped, the pane
    /// on its own and the pc not shown: `row` the pc's row (`None`: not
    /// in what the pane shows), `first` the first row shown, `height` the
    /// rows' (a setting's).
    pub(crate) fn pc_elsewhere(
        &self,
        id: PaneId,
        row: Option<u64>,
        first: u64,
        height: f32,
    ) -> Option<Elsewhere> {
        self.debug.pc_address()?;
        if self.layout.pane(id).is_none_or(|p| p.synced) {
            return None;
        }
        let Some(row) = row else {
            return Some(Elsewhere::Away);
        };
        let h = self
            .panes
            .get(&id)
            .map_or(0.0, |s| f32::from(s.bounds.get().size.height));
        let rows = whole_rows_in(h, self.row(height));
        debug_marks::elsewhere(row, first, rows).map(Elsewhere::from)
    }

    /// "pc is elsewhere" at pane `id`'s edge `at` points: a click there
    /// takes the pane to the pc.
    pub(crate) fn pc_elsewhere_button(
        &self,
        id: PaneId,
        at: Elsewhere,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let glyph = match at {
            Elsewhere::Above => IconName::ArrowUp,
            Elsewhere::Below => IconName::ArrowDown,
            Elsewhere::Away => IconName::ArrowRight,
        };
        let button = ui
            .button(("pc-elsewhere", id.0), Kind::Secondary)
            .icon(glyph)
            .label("pc is elsewhere")
            .build()
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.go_to_pc(id, window, cx);
            }));
        // It floats over the code: the elevated surface under the
        // button's fill, its edge and shadow.
        let lifted = div()
            .rounded(ui.z(RADIUS))
            .bg(hsla(solid(theme.elevated)))
            .shadow(theme.card_shadow())
            // The interface's font, not the code's it sits over.
            .font_family(self.settings.ui_font.clone())
            .text_size(ui.z(self.settings.ui_font_size))
            .child(button);
        let inset = ui.z(CONTROL_INSET);
        div()
            .absolute()
            .left_0()
            .right(ui.z(SCROLLBAR))
            .flex()
            .justify_center()
            .map(|d| match at {
                Elsewhere::Above => d.top(inset),
                Elsewhere::Below | Elsewhere::Away => d.bottom(inset),
            })
            .child(lifted)
            .into_any_element()
    }

    /// Takes pane `id` to the pc, as a jump.
    fn go_to_pc(&mut self, id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        let Some(pc) = self.debug.pc_address() else {
            return;
        };
        if self.layout.focused() != id {
            self.focus_pane(id, window, cx);
        }
        self.jump(pc, cx);
    }

    /// The listing's rows of the pc and the breakpoints, for its
    /// scrollbar.
    pub(crate) fn listing_overview(&self, listing: &Listing) -> Vec<(u64, Overview)> {
        let mut marks: Vec<(u64, Overview)> = self
            .debug
            .breakpoints
            .iter()
            .flat_map(|b| {
                b.addresses
                    .iter()
                    .filter_map(|&a| debug_marks::listing_row(listing, a))
                    .map(|row| (row, Overview::Breakpoint(b.glyph)))
            })
            .collect();
        marks.extend(
            self.debug
                .pc_address()
                .and_then(|pc| debug_marks::listing_row(listing, pc))
                .map(|row| (row, Overview::Pc)),
        );
        marks
    }

    /// The C's lines of the pc (`pc`, [`Self::c_pc_line`]) and the
    /// breakpoints, for its scrollbar.
    pub(crate) fn c_overview(marks: &CMarks, pc: Option<usize>) -> Vec<(u64, Overview)> {
        marks
            .breakpoints
            .iter()
            .map(|(&n, b)| (n as u64, Overview::Breakpoint(b.glyph)))
            .chain(pc.map(|n| (n as u64, Overview::Pc)))
            .collect()
    }

    /// `marks` on pane `id`'s scrollbar of `total` rows: the pc's arrow,
    /// the breakpoints' dots (in their glyph's colour), where the cursor's
    /// mark would be for their rows.
    pub(crate) fn scrollbar_marks(
        &self,
        id: PaneId,
        total: u64,
        marks: &[(u64, Overview)],
    ) -> Option<AnyElement> {
        if marks.is_empty() || total == 0 {
            return None;
        }
        let h = self
            .panes
            .get(&id)
            .map_or(0.0, |s| f32::from(s.bounds.get().size.height));
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            reason = "a scrollbar's pixels"
        )]
        let y = |row: u64| ((row as f64 / total as f64) as f32) * (h - 2.0);
        let ui = self.ui();
        let square = f32::from(ui.z(ICON_SMALL));
        let dot = f32::from(ui.z(DOT));
        // The breakpoints first, the pc over them.
        let mut sorted: Vec<&(u64, Overview)> = marks.iter().collect();
        sorted.sort_by_key(|(_, mark)| matches!(mark, Overview::Pc));
        let drawn = sorted.into_iter().map(|&(row, mark)| match mark {
            Overview::Pc => ui
                .pc_arrow(Arrow::Stop, Some(solid(self.theme.editor)))
                .absolute()
                .top(px((y(row) + 1.0 - square / 2.0).max(0.0)))
                .left(px(1.0))
                .into_any_element(),
            Overview::Breakpoint(glyph) => self
                .overview_dot(glyph)
                .top(px((y(row) + 1.0 - dot / 2.0).max(0.0)))
                .left(px(((f32::from(ui.z(SCROLLBAR)) - dot) / 2.0).floor()))
                .into_any_element(),
        });
        Some(
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .right_0()
                .w(self.z(SCROLLBAR))
                .children(drawn)
                .into_any_element(),
        )
    }

    /// A breakpoint's dot on an overview: filled in its glyph's colour (an
    /// unbound one's the muted text's), absolutely placed by its caller.
    fn overview_dot(&self, glyph: Breakpoint) -> Div {
        let color = if glyph == Breakpoint::Unbound {
            self.theme.text_muted
        } else {
            self.theme.breakpoint
        };
        div()
            .absolute()
            .size(self.z(DOT))
            .rounded_full()
            .bg(hsla(solid(color)))
    }

    /// The pc and the breakpoints on the feature map, `pixel` placing an
    /// address along its strip of `length`, `strip` its band across:
    /// breakpoints as dots (ringed in the panel's colour), the pc as its
    /// arrow over them, in the band's middle.
    pub(crate) fn feature_debug_marks(
        &self,
        pixel: impl Fn(u64) -> Option<u64>,
        strip: Across,
        length: f32,
    ) -> Vec<AnyElement> {
        let ui = self.ui();
        let middle = strip.band + strip.thickness / 2.0;
        #[expect(clippy::cast_precision_loss, reason = "a strip's pixels")]
        let place = |element: Div, p: u64, size: f32| {
            let along = (p as f32 - size / 2.0).clamp(0.0, (length - size).max(0.0));
            let across = (middle - size / 2.0).round();
            if strip.vertical {
                element.top(px(along)).left(px(across))
            } else {
                element.left(px(along)).top(px(across))
            }
        };
        let ring = f32::from(ui.z(DOT)) + 2.0;
        let mut marks: Vec<AnyElement> = self
            .debug
            .breakpoints
            .iter()
            .flat_map(|b| b.addresses.iter().map(move |&a| (a, b.glyph)))
            .filter_map(|(a, glyph)| {
                let p = pixel(a)?;
                let dot = self
                    .overview_dot(glyph)
                    .border_1()
                    .border_color(hsla(solid(self.theme.panel)))
                    .size(px(ring));
                Some(place(dot, p, ring).into_any_element())
            })
            .collect();
        if let Some(p) = self.debug.pc_address().and_then(&pixel) {
            let square = f32::from(ui.z(ICON_SMALL));
            let arrow = ui
                .pc_arrow(Arrow::Stop, Some(solid(self.theme.panel)))
                .absolute();
            marks.push(place(arrow, p, square).into_any_element());
        }
        marks
    }
}

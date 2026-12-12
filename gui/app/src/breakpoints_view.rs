//! The Breakpoints panel (in the right dock): each breakpoint in the order
//! it was set, a two-line row: its enable checkbox; its glyph, its place
//! (the function in the UI font, the offset in the code font) and how
//! many times the program stopped at it; under them its kind and the code
//! at its place (its C line and number where binbun has the function
//! decompiled, else the instruction, in the code's colours), or why it is
//! unbound. A click goes to its place in the listing and the C; Remove is
//! among the row's actions. With none, the key that sets one.

use binbun_gui_view::Assumptions;
use binbun_gui_view::FunctionId;
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::debug_breakpoints::{self, BreakpointRow, BreakpointsBody, Kind};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, ClickEvent, Context, Div, FontWeight, div};

use crate::sidebar::tabular;
use crate::theme::hsla;
use crate::ui::list_row::ListRow;
use crate::ui::scale::{CODE_CARD, ROW_OUTSIDE, SMALL, space};
use crate::workspace::Workspace;

impl Workspace {
    /// The Breakpoints panel (the C of the breakpoints' functions asked
    /// for, for their rows' code).
    pub fn render_breakpoints(&mut self, cx: &mut Context<Self>) -> AnyElement {
        self.ensure_breakpoints_code();
        let ui = self.ui();
        let list = div()
            .id("breakpoints-panel")
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .pb(self.z(space::S8));
        let function_at = |address: u64| {
            let listing = self.listing.as_ref()?;
            let (_, entry) = listing.function_of(address)?;
            let name = self
                .session
                .as_ref()
                .and_then(|session| listing.shown_name(entry, session.overlay()))
                .map_or_else(|| format!("sub_{entry:X}"), str::to_owned);
            Some((entry, name))
        };
        match debug_breakpoints::body(&self.debug, function_at) {
            BreakpointsBody::Empty => {
                let sentence = commands::key_label(&self.keymap, Command::ToggleBreakpoint)
                    .map_or_else(
                        || "Toggle Breakpoint on a line sets one".to_owned(),
                        |keys| format!("{keys} on a line sets a breakpoint"),
                    );
                list.pt(self.z(space::S4))
                    .child(ui.empty_state(IconName::CircleDot, sentence, None))
                    .into_any_element()
            }
            BreakpointsBody::List(rows) => list
                .pt(self.z(ROW_OUTSIDE))
                .child(ui.rows(rows.iter().map(|row| self.breakpoint_row(row, cx))))
                .into_any_element(),
        }
    }

    /// Breakpoint `row`'s row: its checkbox; its glyph, its place, its
    /// hits at the end; under them its kind and its code, or why it is
    /// unbound; Remove while pointed at.
    fn breakpoint_row(&self, row: &BreakpointRow, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let id = row.id;
        let toggle = row.toggle_request();
        let remove = row.remove_request();
        let checkbox = ui
            .checkbox(("breakpoint-enabled", id), row.enabled)
            .tooltip(ui.tooltip(
                if row.enabled {
                    "Disable Breakpoint"
                } else {
                    "Enable Breakpoint"
                },
                None,
            ))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                cx.stop_propagation();
                this.send_debug(toggle.clone(), cx);
            }));
        let end = row.hits.clone().map(|hits| {
            div()
                .font_features(tabular())
                .text_size(self.z(SMALL))
                .text_color(hsla(self.theme.text_placeholder))
                .child(hits)
        });
        let actions = div().child(
            ui.icon_button(("breakpoint-remove", id), IconName::Trash)
                .build()
                .tooltip(ui.tooltip("Remove Breakpoint", None))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    cx.stop_propagation();
                    this.send_debug(remove.clone(), cx);
                })),
        );
        let address = row.address;
        let tip = row
            .reason
            .clone()
            .unwrap_or_else(|| format!("Go to {}", row.place()));
        ui.list_row(("breakpoint", id))
            .leading(checkbox)
            .title(self.breakpoint_title(row))
            .when_some(end, ListRow::end)
            .meta(self.breakpoint_meta(row))
            .actions(actions)
            .build_with(|summary| {
                let summary = summary.tooltip(ui.tooltip(tip, None));
                match address {
                    Some(address) => summary.cursor_pointer().on_click(cx.listener(
                        move |this, _: &ClickEvent, window, cx| {
                            this.jump(address, cx);
                            let pane = this.layout.focused();
                            this.focus_pane(pane, window, cx);
                        },
                    )),
                    None => summary,
                }
            })
            .into_any_element()
    }

    /// A breakpoint row's title: its glyph, its function (semibold) and
    /// offset (muted, the code font).
    fn breakpoint_title(&self, row: &BreakpointRow) -> Div {
        let theme = self.theme;
        let code_font = self.settings.code_font.clone();
        div()
            .flex()
            .items_center()
            .min_w_0()
            .gap(self.z(space::S6))
            .child(self.ui().breakpoint(row.glyph, theme.panel))
            .child(
                div()
                    .flex()
                    .items_baseline()
                    .min_w_0()
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(row.name.clone().unwrap_or_else(|| row.place())),
                    )
                    .children(row.offset.clone().map(|offset| {
                        div()
                            .flex_none()
                            .font_family(code_font)
                            .text_size(self.z(CODE_CARD))
                            .text_color(hsla(theme.text_muted))
                            .child(offset)
                    })),
            )
    }

    /// A breakpoint row's second line: its kind, then its code or why it
    /// is unbound (a C line's number before).
    fn breakpoint_meta(&self, row: &BreakpointRow) -> Div {
        let theme = self.theme;
        let kind = div()
            .flex_none()
            .text_color(hsla(theme.text_placeholder))
            .child(row.kind.text());
        let second = match &row.reason {
            Some(reason) => {
                let number = match row.kind {
                    Kind::Line { line, .. } => Some(line + 1),
                    Kind::Instruction => None,
                };
                div()
                    .flex()
                    .min_w_0()
                    .gap(self.z(space::S6))
                    .children(number.map(|number| {
                        div()
                            .flex_none()
                            .font_family(self.settings.code_font.clone())
                            .font_features(tabular())
                            .text_size(self.z(CODE_CARD))
                            .text_color(hsla(theme.text_placeholder))
                            .child(number.to_string())
                    }))
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(reason.clone()),
                    )
            }
            None => self.breakpoint_code(row),
        };
        div()
            .flex()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .gap(self.z(space::S6))
            .child(kind)
            .child(second.flex_1().min_w_0())
    }

    /// Asks for the C of each breakpoint's function.
    fn ensure_breakpoints_code(&mut self) {
        let preferred = self.c_view_setting();
        let wanted: Vec<(FunctionId, Assumptions)> = self
            .debug
            .breakpoints
            .iter()
            .filter_map(|breakpoint| {
                let (at, view) = match breakpoint.line {
                    Some((entry, view, _)) => (entry, view),
                    None => (*breakpoint.addresses.first()?, preferred),
                };
                Some((self.listing.as_ref()?.function_of(at)?.0, view))
            })
            .collect();
        let Some(session) = &mut self.session else {
            return;
        };
        for (function, view) in wanted {
            session.ensure(function, view);
        }
    }

    /// The code at breakpoint `row`'s place: a C line's own line in the
    /// view it was set in, once that C is here, else the code at its
    /// address ([`Self::frame_code`]).
    fn breakpoint_code(&self, row: &BreakpointRow) -> Div {
        if let Kind::Line {
            entry, view, line, ..
        } = row.kind
            && let Some(document) = self
                .listing
                .as_ref()
                .and_then(|listing| listing.function_of(entry))
                .and_then(|(function, _)| self.session.as_ref()?.document(function, view))
            && line < document.lines.len()
        {
            let (text, runs) = self.c_line_excerpt(document, line);
            return self.code_excerpt(Some(line), text, runs, true);
        }
        row.address
            .map_or_else(div, |address| self.frame_code(address, true))
    }
}

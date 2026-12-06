//! The Log tab (Help › Log, or the status bar's message clicked): the
//! window's log ([`binbun_gui_view::log`]), oldest first, kept to its end
//! as entries come. Each entry its time, its level's mark, its text (the
//! mouse selects it, Ctrl+C copies the selection) and how many times it
//! came in a row; a right click copies it, or the selection; the header
//! copies the whole log, or clears it. A tab of the bottom dock unless
//! moved; drawn, it has been seen, and the status bar says nothing more
//! of what it shows. Not saved with the layout: the log is the window's,
//! for as long as it is open.

use binbun_gui_view::log::{Entry, Level, Log};
use gpui_kit::assets::IconName;
use gpui_kit::base::TextSelection;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, ClipboardItem, Context, MouseButton, MouseDownEvent, ScrollHandle,
    SharedString, StyledText, Window, div, px,
};
use jiff::tz::TimeZone;

use crate::context_menu::OwnItem;
use crate::icons::icon;
use crate::selectable_text::SelectableText;
use crate::sidebar::tabular;
use crate::theme::hsla;
use crate::workspace::{ROW_PAD, TabKind, Workspace};

/// The log as the window shows it.
#[derive(Debug, Default)]
pub struct LogUi {
    /// What was logged.
    pub log: Log,
    /// The rows' scrolling.
    scroll: ScrollHandle,
    /// How many entries were drawn last, with the newest's count: one
    /// more since scrolls to the end.
    drawn: (usize, u32),
}

/// Unix milliseconds now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl LogUi {
    /// Logs `message` as an error, now.
    pub fn fail(&mut self, message: impl Into<String>) {
        self.log.push(Level::Error, message, now());
    }

    /// Logs `message` as a warning, now.
    pub fn warn(&mut self, message: impl Into<String>) {
        self.log.push(Level::Warning, message, now());
    }
}

impl Workspace {
    /// Logs `message` as an error: the status bar says it until the log
    /// is shown.
    pub fn fail(&mut self, message: impl Into<String>) {
        self.log.fail(message);
    }

    /// Logs `message` as a warning, as [`Self::fail`].
    pub fn warn(&mut self, message: impl Into<String>) {
        self.log.warn(message);
    }

    /// The log shown (opened in the bottom dock if it is not there) or,
    /// if `toggle` and it is shown, closed.
    pub fn show_log(&mut self, toggle: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.show_shell(TabKind::Log, toggle, window, cx);
    }

    /// Whether the window tab shown shows the log.
    pub fn log_shown(&self) -> bool {
        self.place_of(&TabKind::Log)
            .is_some_and(|(_, _, shown)| shown)
    }

    /// The Log tab's content: a header (how many entries; Copy All,
    /// Clear) over the entries.
    pub fn render_log(&mut self, cx: &mut Context<Self>) -> AnyElement {
        self.log.log.seen();
        let theme = self.theme;
        let ui = self.ui();
        let zone = TimeZone::system();
        let newest = (
            self.log.log.entries().len(),
            self.log.log.entries().last().map_or(0, |e| e.count),
        );
        if newest != self.log.drawn {
            self.log.drawn = newest;
            self.log.scroll.scroll_to_bottom();
        }
        let count = self.log.log.entries().len();
        let header = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(4.0))
            .h(px(self.row(self.ui_line() + ROW_PAD)))
            .px(self.z(12.0))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .text_color(hsla(theme.text_muted))
            .child(div().flex_1().child(match count {
                1 => "1 entry".to_owned(),
                n => format!("{n} entries"),
            }))
            .child(
                ui.icon_button("log-copy", IconName::Copy)
                    .small()
                    .build()
                    .tooltip(ui.tooltip("Copy All", None))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        let text = this.log.log.text(&TimeZone::system());
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                    })),
            )
            .child(
                ui.icon_button("log-clear", IconName::Trash)
                    .small()
                    .build()
                    .tooltip(ui.tooltip("Clear", None))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.log.log.clear();
                        cx.notify();
                    })),
            );
        let rows: Vec<AnyElement> = if self.log.log.is_empty() {
            vec![
                div()
                    .px(self.z(12.0))
                    .py(self.z(6.0))
                    .text_color(hsla(theme.text_placeholder))
                    .child("Nothing has gone wrong in this window.")
                    .into_any_element(),
            ]
        } else {
            self.log
                .log
                .entries()
                .enumerate()
                .map(|(i, entry)| self.log_row(i, entry, &zone, cx))
                .collect()
        };
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(hsla(theme.editor))
            .child(header)
            .child(
                div()
                    .id("log-rows")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.log.scroll)
                    .py(self.z(4.0))
                    .children(rows),
            )
            .into_any_element()
    }

    /// Entry `i`'s row: its time, its level's mark, its text, how many
    /// times; a right click's menu copies.
    fn log_row(
        &self,
        i: usize,
        entry: &Entry,
        zone: &TimeZone,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let (glyph, color) = match entry.level {
            Level::Error => (IconName::CircleAlert, theme.error),
            Level::Warning => (IconName::ShieldAlert, theme.warning),
        };
        let line = entry.line(zone);
        let text = SharedString::from(entry.text.clone());
        div()
            .id(("log-entry", i))
            .flex()
            .items_start()
            .gap(self.z(8.0))
            .px(self.z(12.0))
            .py(self.z(2.0))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    this.log_menu(&line, e, window, cx);
                }),
            )
            .child(
                div()
                    .flex_none()
                    .font_features(tabular())
                    .text_color(hsla(theme.text_muted))
                    .child(entry.clock(zone)),
            )
            .child(
                div()
                    .flex_none()
                    .h(self.z(self.ui_line()))
                    .flex()
                    .items_center()
                    .child(icon(glyph, self.z(12.0), hsla(color))),
            )
            .child(div().flex_1().min_w_0().child(SelectableText::new(
                ("log-text", i),
                text.clone(),
                StyledText::new(text),
                hsla(theme.selection),
                |text| text,
            )))
            .when(entry.count > 1, |d| {
                d.child(
                    div()
                        .flex_none()
                        .font_features(tabular())
                        .text_color(hsla(theme.text_muted))
                        .child(format!("\u{d7}{}", entry.count)),
                )
            })
            .into_any_element()
    }

    /// A right click on an entry (`line` as copied): Copy (the text
    /// selected, else the entry), Copy All.
    fn log_menu(
        &mut self,
        line: &str,
        e: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // The selection as it is now: the press on the menu clears it
        // before the item runs.
        let selected = TextSelection::selected_text(window, cx);
        let copied = if selected.is_empty() {
            line.to_owned()
        } else {
            selected
        };
        let items = vec![
            OwnItem::new("Copy", move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()));
            }),
            OwnItem::new("Copy All", |this, _, cx| {
                let text = this.log.log.text(&TimeZone::system());
                cx.write_to_clipboard(ClipboardItem::new_string(text));
            }),
        ];
        self.open_own_menu(e.position, items, window, cx);
    }
}

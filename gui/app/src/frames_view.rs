//! The Frames panel (in the right dock): each thread a section header over
//! its frames (the stop's thread first and open, the others folded, their
//! state at the header's end; a click opens one, its frames read then; a
//! program of one thread keeps its one header), innermost first, each a
//! two-line row: its icon (the stop's arrow, a held thread's hollow one,
//! a caller's return, a library), the function in the
//! UI font and the offset of its place in the code font, its static
//! address at the end; under them the code at that place (its C line and
//! number where binbun has the function decompiled, else the instruction,
//! in the code's colours) or, outside the binary, the module's path. A
//! frame unwound the weaker way is tagged. Runs of library frames fold
//! into one row that opens on a click. A click on a frame selects it and
//! moves the views to its call (`--debug-frame-line`); another thread's
//! makes that thread the one the panels read and the steps step. The last stop's
//! frames stay greyed while the program runs and after it ended; with no
//! session, how to start one. The binary's first session homes Frames in
//! the dock's top half with the debugger's other panels; a stop never
//! takes a half from a panel the person is using.

use binbun_gui_view::FunctionId;
use binbun_gui_view::View;
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::debug::Fold;
use binbun_gui_view::debug_frames::{
    Entry, FrameIcon, FrameRow, FramesBody, ThreadSection, state_why, state_word,
};
use binbun_gui_view::debug_marks::Arrow;
use binbun_gui_view::settings::CView;
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, Div, ElementId, FontWeight, StyledText, TextRun, div,
};

use crate::icons::icon;
use crate::sidebar::tabular;
use crate::theme::hsla;
use crate::ui::button::Kind;
use crate::ui::scale::{CODE_CARD, ICON, ROW_OUTSIDE, SMALL, space};
use crate::ui::status::Status;
use crate::ui::tag::Tone;
use crate::workspace::Workspace;

/// The stop's arrow's opacity while the frames are the last stop's.
const GREYED: f32 = 0.4;

impl Workspace {
    /// The binary's first session lays out the debugger's panels
    /// ([`crate::right_dock::RightDock::lay_out_debugger`]), never in
    /// front of a panel the person is using. Later sessions and stops
    /// leave the dock as the person left it. The frames' functions' C is
    /// asked for, for their rows' code.
    pub fn frames_folded(&mut self, fold: &Fold) {
        match fold {
            Fold::Started | Fold::Stopped => {
                let shown = self.right_sidebar && !self.right_dock.is_empty();
                if self.right_dock.lay_out_debugger(shown) {
                    self.right_sidebar = true;
                }
            }
            Fold::Frames | Fold::ThreadFrames => self.ensure_frames_code(),
            Fold::Changed | Fold::Running | Fold::Ended | Fold::Refused(..) => {}
        }
    }

    /// Asks for the C of each frame's function in the binary, every
    /// thread's read.
    fn ensure_frames_code(&mut self) {
        let view = self.c_view_setting();
        let functions: Vec<FunctionId> = self
            .debug
            .all_frames()
            .filter_map(|frame| {
                let at = frame.call.or(frame.address)?;
                Some(self.listing.as_ref()?.function_of(at)?.0)
            })
            .collect();
        let Some(session) = &mut self.session else {
            return;
        };
        for function in functions {
            session.ensure(function, view);
        }
    }

    /// The view the C tabs open in.
    pub const fn c_view_setting(&self) -> View {
        match self.settings.c_view {
            CView::Reading => View::Reading,
            CView::Exact => View::Exact,
        }
    }

    /// The Frames panel.
    pub fn render_frames(&self, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let list = div()
            .id("frames-panel")
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .pb(self.z(space::S8));
        match self.frames_panel.body(&self.debug) {
            FramesBody::Empty { sentence, run } => {
                let action = run.then(|| self.frames_run(cx).into_any_element());
                list.child(ui.empty_state(IconName::Layers, sentence, action))
                    .into_any_element()
            }
            FramesBody::List { threads, live } => list
                .children(
                    threads
                        .into_iter()
                        .map(|section| self.frames_of_thread(section, live, cx)),
                )
                .into_any_element(),
        }
    }

    /// A thread's header and, while open, its frames (or why there are
    /// none). Among several threads the header folds on a click (its
    /// frames read when opened) and ends in the thread's state.
    fn frames_of_thread(
        &self,
        section: ThreadSection,
        live: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let ThreadSection {
            thread,
            title,
            state,
            open,
            entries,
            note,
        } = section;
        let mut header = ui.section_header(title).in_list();
        if let Some(open) = open {
            header = header.folds(open);
        }
        if let Some(state) = state {
            header = header.action(
                div()
                    .id("frames-thread-state")
                    .text_color(hsla(theme.text_placeholder))
                    .child(state_word(state))
                    .tooltip(ui.tooltip(state_why(state), None)),
            );
        }
        let header = match (open, thread) {
            (Some(_), Some(id)) => div()
                .id("frames-thread")
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.frames_panel.toggle_thread(&this.debug, id);
                    this.ask_debug_values();
                    cx.notify();
                }))
                .child(header.build())
                .into_any_element(),
            _ => header.build().into_any_element(),
        };
        let body = match note {
            Some(note) => Some(
                ui.list_row("frames-thread-note")
                    .title(div().text_color(hsla(theme.text_muted)).child(note))
                    .build()
                    .into_any_element(),
            ),
            None if entries.is_empty() => None,
            None => Some(
                ui.rows(entries.into_iter().map(|entry| match entry {
                    Entry::Frame(row) => self.frame_row(thread, row, live, cx),
                    Entry::Folded {
                        first,
                        count,
                        module,
                    } => self.folded_frames(thread, first, count, &module, live, cx),
                }))
                .into_any_element(),
            ),
        };
        // Its rows' ids are the thread's own.
        div()
            .id(ElementId::NamedInteger(
                "frames-section".into(),
                thread.unwrap_or_default(),
            ))
            .flex()
            .flex_col()
            .child(header)
            .children(body)
            .into_any_element()
    }

    /// Run… (the Run dialog), and the key that runs the last program.
    pub(crate) fn frames_run(&self, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let again = commands::key_label(&self.keymap, Command::DebugContinue);
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .child(
                ui.button("frames-run", Kind::Secondary)
                    .icon(IconName::Play)
                    .label("Run…")
                    .build()
                    .tooltip(self.key_tooltip("Run a Program…", Command::DebugRun))
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.run(Command::DebugRun, window, cx);
                    })),
            )
            .children(again.map(|keys| {
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(space::S4))
                    .child(format!("or {keys}"))
                    .child(
                        div()
                            .text_color(hsla(self.theme.text_placeholder))
                            .child("runs the last again"),
                    )
            }))
    }

    /// A frame's icon (14): the stop's arrow in the accent (hollow for a
    /// held thread's innermost frame, as the views draw it), a caller's
    /// return or a library's package in the muted text (the placeholder's
    /// while greyed, the arrow faded).
    fn frame_icon(&self, kind: FrameIcon, live: bool) -> Div {
        let muted = hsla(if live {
            self.theme.text_muted
        } else {
            self.theme.text_placeholder
        });
        let glyph = match kind {
            FrameIcon::Stop => self
                .ui()
                .pc_arrow(Arrow::Stop, None)
                .when(!live, |arrow| arrow.opacity(GREYED))
                .into_any_element(),
            FrameIcon::Held => self
                .ui()
                .pc_arrow(Arrow::Caller, None)
                .when(!live, |arrow| arrow.opacity(GREYED))
                .into_any_element(),
            FrameIcon::Caller => {
                icon(IconName::CornerDownLeft, self.z(ICON), muted).into_any_element()
            }
            FrameIcon::Library => icon(IconName::Package, self.z(ICON), muted).into_any_element(),
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(self.z(ICON))
            .child(glyph)
    }

    /// Frame `row`'s row, of thread `thread`: its icon; its function
    /// (semibold) and offset (muted, the code font), a tag if unwound the
    /// weaker way, its address at the end; under them its code (or
    /// module); greyed and inert unless `live`.
    fn frame_row(
        &self,
        thread: Option<u64>,
        row: FrameRow,
        live: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let ui = self.ui();
        let code_font = self.settings.code_font.clone();
        let (strong, quiet) = if live {
            (theme.text, theme.text_muted)
        } else {
            (theme.text_muted, theme.text_placeholder)
        };
        let FrameRow {
            index,
            icon: kind,
            name,
            offset,
            address,
            code,
            module,
            weak,
            selected,
        } = row;
        let title = div()
            .flex()
            .items_center()
            .min_w_0()
            .gap(self.z(space::S6))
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
                            .text_color(hsla(strong))
                            .child(name.unwrap_or_else(|| "?".to_owned())),
                    )
                    .children(offset.map(|offset| {
                        div()
                            .flex_none()
                            .font_family(code_font.clone())
                            .text_size(self.z(CODE_CARD))
                            .text_color(hsla(quiet))
                            .child(offset)
                    })),
            )
            .children(weak.map(|weak| {
                div()
                    .id(("frame-weak", index))
                    .flex_none()
                    .child(ui.tag(weak.tag(), Tone::Of(Status::Warning)))
                    .tooltip(ui.tooltip(weak.why(), None))
            }));
        let end = div()
            .font_family(code_font)
            .font_features(tabular())
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_placeholder))
            .child(format!("{address:X}"));
        let second = match (code, module) {
            (Some(code), _) => self.frame_code(code, live),
            (None, Some(module)) => div()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .text_color(hsla(quiet))
                .child(module),
            (None, None) => div(),
        };
        ui.list_row(("frame", index))
            .leading(self.frame_icon(kind, live))
            .title(title)
            .end(end)
            .meta(second.flex_1())
            .selected(selected)
            .build_with(|summary| {
                if live {
                    summary.cursor_pointer().on_click(cx.listener(
                        move |this, _: &ClickEvent, window, cx| {
                            this.select_debug_frame(thread, index, window, cx);
                        },
                    ))
                } else {
                    summary
                }
            })
            .into_any_element()
    }

    /// The code at static `address`: its C line's number (placeholder)
    /// and text where binbun has its function's C, else its instruction;
    /// in the code font at the cards' size, in the code's colours (the
    /// placeholder's while greyed), ellipsized.
    pub fn frame_code(&self, address: u64, live: bool) -> Div {
        let function = self
            .listing
            .as_ref()
            .and_then(|listing| listing.function_of(address))
            .map(|(function, _)| function);
        let preferred = self.c_view_setting();
        let other = match preferred {
            View::Reading => View::Exact,
            View::Exact => View::Reading,
        };
        let has = |view: View| {
            function
                .and_then(|f| self.session.as_ref()?.document(f, view))
                .is_some()
        };
        let view = if !has(preferred) && has(other) {
            other
        } else {
            preferred
        };
        let (number, text, runs) = self.excerpt_at(function, address, view);
        self.code_excerpt(number, text, runs, live)
    }

    /// A line of code: its C line's number (placeholder, from 0 given),
    /// if any, and its text in the code font at the cards' size, in the
    /// code's colours `runs` (the placeholder's unless `live`),
    /// ellipsized.
    pub fn code_excerpt(
        &self,
        number: Option<usize>,
        text: String,
        runs: Vec<TextRun>,
        live: bool,
    ) -> Div {
        let theme = self.theme;
        let shown = if live {
            StyledText::new(text).with_runs(runs)
        } else {
            StyledText::new(text)
        };
        div()
            .flex()
            .min_w_0()
            .gap(self.z(space::S6))
            .font_family(self.settings.code_font.clone())
            .text_size(self.z(CODE_CARD))
            .text_color(hsla(theme.text_placeholder))
            .children(number.map(|number| {
                div()
                    .flex_none()
                    .font_features(tabular())
                    .child((number + 1).to_string())
            }))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(shown),
            )
    }

    /// A run of `count` frames of `module` from frame `first` of thread
    /// `thread`, folded: one line, a click opens it.
    fn folded_frames(
        &self,
        thread: Option<u64>,
        first: usize,
        count: usize,
        module: &str,
        live: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let module = if module.is_empty() {
            "a library"
        } else {
            module
        };
        self.ui()
            .list_row(("frames-folded", first))
            .leading(self.frame_icon(FrameIcon::Library, live))
            .title(
                div()
                    .text_color(hsla(if live {
                        theme.text_muted
                    } else {
                        theme.text_placeholder
                    }))
                    .child(format!("{count} frames in {module}")),
            )
            .build_with(|summary| {
                summary
                    .cursor_pointer()
                    .tooltip(self.ui().tooltip("Show these frames", None))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.frames_panel.open(&this.debug, thread, first);
                        cx.notify();
                    }))
            })
            .into_any_element()
    }
}

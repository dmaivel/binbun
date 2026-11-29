//! The settings pane (Ctrl+, or the palette): at the left its pages (a
//! group of settings each, then Key Bindings) as a flat tree under the
//! search; at the right the page chosen: its headline, then its settings
//! in sections, a gap between rows, each a setting's row with its description
//! under its name and its control at the right: a switch, a segmented
//! choice, a stepper (typed in, or stepped by − and +, the arrows and the
//! wheel), a font's dropdown listing the bundled and installed families
//! (monospace ones for code), each in its own font, a theme's dropdown
//! (Select Theme), a program's field, a relay's segments (binbun, n0,
//! Custom) with a URL field for Custom. Enter or leaving a field sets
//! what was typed in it. A change applies at once and is written to the
//! settings file. The search filters both sides: the pages with something
//! matching it (and how many), and the page's rows. The Symbols page ends
//! with the symbol cache's path and size, quiet. The Agents page ends with
//! each agent's command as a field (a built-in's own as its placeholder;
//! the user's own with × to remove it) and a row adding one: a name and a
//! command.
//!
//! The Key Bindings page lists the commands by menu: each its menu's path
//! and where its keys work, its keys as keycaps, the commands bound to the
//! same keys where both work, a pencil recording new keys (Enter saves
//! them, Escape cancels) and, once changed, a reset to its defaults.
//! `[keys]` in the settings file keeps what changed, and stays the truth.

use std::rc::Rc;

use binbun_gui_view::agents;
use binbun_gui_view::commands::{Menu, by_id, stroke_labels};
use binbun_gui_view::key_bindings::{self, Press, Recording, Row};
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::settings::{
    CollabRelay, CustomAgent, Info, KEY_BINDINGS, Kind, PAGES, SETTINGS, Setting, matches,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::{PopupMenu, PopupMenuItem};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, DismissEvent, Div, Entity, Focusable, FontWeight,
    KeyDownEvent, Keystroke, MouseButton, OperatingSystem, ScrollEvent, SharedString, Subscription,
    Window, anchored, deferred, div, font, px,
};

use crate::fonts::{BUNDLED_CODE, BUNDLED_UI};
use crate::icons::icon;
use crate::popup;
use crate::scrolling::{Area, wheel};
use crate::sidebar::tabular;
use crate::theme::{hsla, solid};
use crate::ui::scale::{
    HEADER_ABOVE, HEADER_BELOW, HEADLINE, HEADLINE_LINE, ICON, ICON_BUTTON, ICON_SMALL, RADIUS,
    ROW_GAP, ROW_OUTSIDE, SETTING_ROW, space,
};
use crate::ui::status::Status;
use crate::ui::switch::switch;
use crate::workspace::{PickerKind, TabKind, Workspace};

/// The settings column's widest.
const COLUMN: f32 = 640.0;
/// The page list's width.
const NAV: f32 = 200.0;
/// A dropdown's width: a font's, a theme's, the agent's.
const DROPDOWN: f32 = 200.0;
/// A program's field's width.
const PROGRAM: f32 = 260.0;
/// The relay's segments: the setting's value each sets (Custom: the URL
/// typed beside it).
const RELAYS: &[&str] = &["binbun", "n0", "Custom"];
/// The relay's URL field's width.
const RELAY_URL: f32 = 240.0;
/// The page the symbol cache's line ends (its path and size).
const SYMBOLS: &str = "Symbols";
/// The page the agents' rows end (each agent's command, and adding one).
pub const AGENTS: &str = "Agents";
/// An agent's command field's width, and the name field adding one.
const AGENT_COMMAND: f32 = 240.0;
const AGENT_NAME: f32 = 140.0;
/// The fields adding an agent.
const ADD_NAME: &str = "agent-add:name";
const ADD_COMMAND: &str = "agent-add:command";

/// What an agent's field does with the text typed (Enter, or leaving it:
/// `true` for Enter), and says what it then shows.
type FieldSet =
    Rc<dyn Fn(&mut Workspace, &str, bool, &mut Window, &mut Context<Workspace>) -> String>;

/// Keys being recorded on the Key Bindings page, in pane `pane`: the
/// window's keystrokes are taken while that pane has the keys.
pub struct KeyRecording {
    pane: PaneId,
    recording: Recording,
    _keys: Subscription,
}

/// The operating system keystrokes are written for.
const OS: OperatingSystem = if cfg!(target_os = "macos") {
    OperatingSystem::Mac
} else if cfg!(target_os = "windows") {
    OperatingSystem::Windows
} else {
    OperatingSystem::Linux
};

/// `n` on the nearest of `step`'s multiples.
fn on_step(n: f64, step: f64) -> f64 {
    (n / step).round() * step
}

/// A number box's number: whole numbers without a point, others with the
/// places they need (`0.85`, not `0.8500000000000001`).
fn shown(n: f64) -> String {
    let text = format!("{n:.6}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// A page's icon in the list.
fn page_icon(page: &str) -> IconName {
    match page {
        "Font" => IconName::Type,
        "Window" => IconName::AppWindow,
        "Listing" => IconName::List,
        "C" => IconName::CodeXml,
        "Scrolling" => IconName::Mouse,
        "Peek" => IconName::Eye,
        SYMBOLS => IconName::BookOpenText,
        "Signatures" => IconName::Signature,
        "Updates" => IconName::CircleArrowUp,
        "Collaboration" => IconName::Users,
        "Python" => IconName::SquareTerminal,
        AGENTS => IconName::Bot,
        KEY_BINDINGS => IconName::Keyboard,
        _ => IconName::Settings,
    }
}

impl Workspace {
    /// The settings pane's search field (made the first time).
    pub fn settings_search(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        if let Some(search) = &self.settings_search {
            return search.clone();
        }
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search settings"));
        cx.subscribe_in(&search, window, |this, _, e: &InputEvent, _, cx| {
            if matches!(e, InputEvent::Change) {
                this.reset_settings_scroll();
            }
            cx.notify();
        })
        .detach();
        self.settings_search = Some(search.clone());
        search
    }

    /// Every settings pane scrolled to its top (another page, another
    /// search).
    fn reset_settings_scroll(&mut self) {
        let panes: Vec<PaneId> = self.panes.keys().copied().collect();
        for id in panes {
            self.reset_area(Area::Settings(id));
        }
    }

    /// The settings opened at `page` (Customize… in the robot's menu, Key
    /// Map), the search cleared so that it shows whole.
    pub fn open_settings_page(
        &mut self,
        page: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(search) = self.settings_search.clone() {
            search.update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.show_settings_page(page);
        let id = self.layout.focused();
        self.open_tab(id, TabKind::Settings, window, cx);
        cx.notify();
    }

    /// The settings pane shows `page`, from its top; keys being recorded
    /// on another are not.
    fn show_settings_page(&mut self, page: &'static str) {
        if self.settings_page != page {
            self.settings_page = page;
            self.key_recording = None;
            self.reset_settings_scroll();
        }
    }

    /// The pages the search `query` leaves, each with how many of its
    /// settings (or commands: `keys`) match.
    fn settings_pages(query: &str, keys: &[Row]) -> Vec<(&'static str, usize)> {
        PAGES
            .iter()
            .filter_map(|&page| {
                let found = if page == KEY_BINDINGS {
                    keys.iter()
                        .filter(|row| key_bindings::matches(row, query))
                        .count()
                } else {
                    SETTINGS
                        .iter()
                        .filter(|i| i.group == page && matches(i, query))
                        .count()
                };
                (query.is_empty() || found > 0).then_some((page, found))
            })
            .collect()
    }

    /// Pane `id`'s settings.
    pub fn render_settings(
        &mut self,
        id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let search = self.settings_search(window, cx);
        let query = search.read(cx).value().trim().to_owned();
        let focus = self.panes.get(&id).map(|s| s.focus.clone());
        let keys = if query.is_empty() && self.settings_page != KEY_BINDINGS {
            Vec::new()
        } else {
            key_bindings::rows(&self.settings.keys)
        };
        let pages = Self::settings_pages(&query, &keys);
        let page = pages
            .iter()
            .map(|&(page, _)| page)
            .find(|&page| page == self.settings_page)
            .or_else(|| pages.first().map(|&(page, _)| page));
        let nav = self.settings_nav(id, &search, &query, &pages, page, window, cx);
        let column = div()
            .flex()
            .flex_col()
            .w_full()
            .max_w(self.z(COLUMN))
            .pt(self.z(space::S16))
            .pb(self.z(space::S24));
        let column = match page {
            Some(page) => {
                let rows = if page == KEY_BINDINGS {
                    self.key_binding_rows(id, &keys, &query, cx)
                } else {
                    self.settings_rows(page, &query, window, cx)
                };
                column.child(self.page_headline(page)).children(rows)
            }
            None => column.child(ui.empty_state(IconName::Search, "No settings match.", None)),
        };
        let content = self
            .scroll_area(Area::Settings(id), ("settings-rows", id.0), column, cx)
            .flex_1()
            .min_h_0()
            .px(self.z(space::S16));
        div()
            .id(("settings", id.0))
            .size_full()
            .flex()
            .bg(hsla(theme.under(theme.editor)))
            .rounded_b(self.island_corner())
            .when_some(focus, |d, f| d.track_focus(&f))
            .child(nav)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .bg(hsla(theme.editor))
                    .rounded_br(self.island_corner())
                    .child(content),
            )
            .into_any_element()
    }

    /// A page's headline, alone: no line under a title saying what the
    /// page is for; its rows' descriptions say what needs saying.
    fn page_headline(&self, page: &'static str) -> Div {
        div()
            .px(self.z(space::S8))
            .pb(self.z(space::S4))
            .text_size(self.z(HEADLINE))
            .line_height(self.z(HEADLINE_LINE))
            .font_weight(FontWeight::SEMIBOLD)
            .child(page)
    }

    /// A section's rows, a 4 px gap between each: never a separator line,
    /// never flush.
    fn page_rows(&self, rows: Vec<AnyElement>) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .gap(self.z(ROW_GAP))
            .children(rows)
            .into_any_element()
    }

    /// A section's header on a page, `count` after its title if any.
    fn page_section(&self, title: &'static str, count: Option<usize>) -> AnyElement {
        let header = self.ui().section_header(title);
        let header = match count {
            Some(n) => header.count(n),
            None => header,
        };
        div()
            .px(self.z(space::S8))
            .pt(self.z(HEADER_ABOVE))
            .pb(self.z(HEADER_BELOW))
            .child(header.build())
            .into_any_element()
    }

    /// The page list under the search: a click shows its page.
    #[expect(clippy::too_many_arguments, reason = "a render step's inputs")]
    fn settings_nav(
        &mut self,
        id: PaneId,
        search: &Entity<InputState>,
        query: &str,
        pages: &[(&'static str, usize)],
        current: Option<&'static str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let typing = search.read(cx).focus_handle(cx).is_focused(window);
        let found: usize = pages.iter().map(|&(_, n)| n).sum();
        let field = ui
            .filter_field("", "")
            .input(Input::new(search).appearance(false).small())
            .caret(typing)
            .end((!query.is_empty()).then(|| found.to_string()))
            .build();
        let rows = pages.iter().map(|&(name, n)| {
            let on = current == Some(name);
            let row = ui
                .tree_row(name, 0)
                .flat()
                .icon(icon(
                    page_icon(name),
                    self.z(ICON),
                    hsla(if on { theme.text } else { theme.text_muted }),
                ))
                .name(name)
                .selected(on);
            let row = if query.is_empty() {
                row
            } else {
                row.end(n.to_string())
            };
            row.build().on_click(cx.listener(move |this, _, _, cx| {
                this.show_settings_page(name);
                cx.notify();
            }))
        });
        let list = div()
            .flex()
            .flex_col()
            .p(self.z(ROW_OUTSIDE))
            .children(rows);
        div()
            .w(self.z(NAV))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(hsla(theme.border_variant))
            .bg(hsla(theme.panel))
            .rounded_bl(self.island_corner())
            .child(field)
            .child(
                self.scroll_area(Area::SettingsNav(id), ("settings-nav", id.0), list, cx)
                    .flex_1()
                    .min_h_0(),
            )
            .into_any_element()
    }

    /// Page `page`'s settings the search `query` leaves, by section, then
    /// its own rows (the symbol cache's, the agents').
    fn settings_rows(
        &mut self,
        page: &'static str,
        query: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let mut out = Vec::new();
        let mut rows = Vec::new();
        let mut section = None;
        for info in SETTINGS
            .iter()
            .filter(|i| i.group == page && matches(i, query))
        {
            if section != Some(info.section) {
                if !rows.is_empty() {
                    out.push(self.page_rows(std::mem::take(&mut rows)));
                }
                if !info.section.is_empty() {
                    out.push(self.page_section(info.section, None));
                }
                section = Some(info.section);
            }
            rows.push(self.setting_row(info, window, cx));
        }
        if page == SYMBOLS {
            rows.push(self.symbol_cache_row(SETTING_ROW, window, cx));
        }
        if !rows.is_empty() {
            out.push(self.page_rows(rows));
        }
        if page == AGENTS {
            out.push(self.page_section("Commands", None));
            let agents = self.agent_setting_rows(window, cx);
            out.push(self.page_rows(agents));
        }
        out
    }

    fn setting_row(
        &mut self,
        info: &'static Info,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let key = info.key;
        let control: AnyElement = match info.kind {
            Kind::Toggle => {
                let on = matches!(self.settings.get(key), Some(Setting::Bool(true)));
                let this = cx.entity().downgrade();
                switch(key, on)
                    .on_click(move |checked, window, cx| {
                        let _ = this.update(cx, |this, cx| {
                            this.set_setting(key, &Setting::Bool(*checked), window, cx);
                        });
                    })
                    .into_any_element()
            }
            Kind::Choice(names) => self.segmented(key, names, cx),
            Kind::Number { min, max, step } => self.number_box(key, (min, max, step), window, cx),
            Kind::Font { monospace } => self.font_picker(key, monospace, cx),
            Kind::Theme { .. } => self.theme_choice(key, cx),
            Kind::Program => self.program_field(key, window, cx),
            Kind::Relay => self.relay_choice(key, window, cx),
            Kind::Agent => self.agent_choice(cx),
        };
        self.ui()
            .setting_row(key, info.name, Some(info.tooltip.into()), control)
            .into_any_element()
    }

    /// The Key Bindings page's rows the search `query` leaves, by menu:
    /// a section each, then the commands no menu holds.
    fn key_binding_rows(
        &self,
        pane: PaneId,
        keys: &[Row],
        query: &str,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let shown: Vec<&Row> = keys
            .iter()
            .filter(|row| key_bindings::matches(row, query))
            .collect();
        let mut rows = Vec::new();
        for menu in Menu::ALL.map(Some).into_iter().chain([None]) {
            let section: Vec<&Row> = shown
                .iter()
                .copied()
                .filter(|row| row.info.menu == menu)
                .collect();
            if section.is_empty() {
                continue;
            }
            let title = menu.map_or("No menu", Menu::title);
            rows.push(self.page_section(title, Some(section.len())));
            let section = section
                .into_iter()
                .map(|row| self.key_binding_row(pane, row, cx))
                .collect();
            rows.push(self.page_rows(section));
        }
        rows
    }

    /// A command's row: its title over its menu's path and where its keys
    /// work; at the right the commands bound to the same keys, its keys,
    /// its reset (once changed) and its pencil. While its keys are
    /// recorded: those pressed, and Save and Cancel.
    fn key_binding_row(&self, pane: PaneId, row: &Row, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let info = row.info;
        let id = info.id;
        let recording = self
            .key_recording
            .as_ref()
            .filter(|r| r.recording.id == id)
            .map(|r| &r.recording);
        let code: SharedString = self.settings.code_font.clone().into();
        let keycaps = |keys: &str| {
            div().flex().items_center().gap(self.z(space::S2)).children(
                stroke_labels(keys)
                    .into_iter()
                    .map(|stroke| ui.keycap(stroke, code.clone())),
            )
        };
        let keys = match recording {
            Some(r) if r.strokes.is_empty() => ui.key_label("Press keys…"),
            Some(r) => keycaps(&r.strokes.join(" ")),
            None => div()
                .flex()
                .items_center()
                .gap(self.z(space::S6))
                .children(row.keys.iter().map(|keys| keycaps(keys))),
        };
        let conflict = (recording.is_none() && !row.conflicts.is_empty()).then(|| {
            let names: Vec<&str> = row
                .conflicts
                .iter()
                .map(|c| c.title.trim_end_matches('…'))
                .collect();
            ui.status_label(
                Status::Conflict,
                ICON_SMALL,
                &format!("Also {}", names.join(", ")),
            )
            .whitespace_nowrap()
        });
        let actions = self.key_binding_actions(pane, row, recording, cx);
        let description: SharedString = if recording.is_some() {
            "Press the keys, then Enter to save them; Escape cancels.".into()
        } else {
            key_bindings::description(info).into()
        };
        // Controls side by side: 6 apart, the buttons among them.
        let control = div()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .children(conflict)
            .child(keys)
            .children(actions);
        ui.setting_row(id, info.title, Some(description), control)
            .when(recording.is_some(), |d| d.bg(hsla(theme.element_selected)))
            .into_any_element()
    }

    /// A command row's buttons: its reset (an empty slot until its keys
    /// changed) and its pencil; while its keys are `recording`, Save (once
    /// a stroke is pressed) and Cancel.
    fn key_binding_actions(
        &self,
        pane: PaneId,
        row: &Row,
        recording: Option<&Recording>,
        cx: &mut Context<Self>,
    ) -> [AnyElement; 2] {
        let ui = self.ui();
        let id = row.info.id;
        match recording {
            Some(r) => {
                let save = r.strokes.join(" ");
                [
                    ui.icon_button("save", IconName::Check)
                        .enabled(!save.is_empty())
                        .build()
                        .tooltip(ui.tooltip("Save Keys", Some("Enter".to_owned())))
                        .when(!save.is_empty(), |d| {
                            d.on_click(cx.listener(move |this, _, window, cx| {
                                this.key_recording = None;
                                this.set_command_keys(id, Some(vec![save.clone()]), window, cx);
                            }))
                        })
                        .into_any_element(),
                    ui.icon_button("cancel", IconName::X)
                        .build()
                        .tooltip(ui.tooltip("Cancel", Some("Esc".to_owned())))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.key_recording = None;
                            cx.notify();
                        }))
                        .into_any_element(),
                ]
            }
            None => [
                if row.changed {
                    ui.icon_button("reset", IconName::RotateCcw)
                        .build()
                        .tooltip(ui.tooltip("Reset to Default", None))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.set_command_keys(id, None, window, cx);
                        }))
                        .into_any_element()
                } else {
                    div().size(self.z(ICON_BUTTON)).into_any_element()
                },
                ui.icon_button("record", IconName::Pencil)
                    .build()
                    .tooltip(ui.tooltip("Record Keys", None))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.record_keys(pane, id, window, cx);
                    }))
                    .into_any_element(),
            ],
        }
    }

    /// Records keys for command `id` in pane `pane`: the pane takes the
    /// keys (out of the search), and the window's keystrokes go to the
    /// recording rather than to what they are bound to, while it has them.
    fn record_keys(
        &mut self,
        pane: PaneId,
        id: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(focus) = self.panes.get(&pane).map(|p| p.focus.clone()) {
            window.focus(&focus, cx);
        }
        let this = cx.weak_entity();
        let handle = window.window_handle();
        let keys = cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != handle {
                return;
            }
            let taken = this
                .update(cx, |this, cx| {
                    this.recorded_key(&event.keystroke, window, cx)
                })
                .unwrap_or(false);
            if taken {
                cx.stop_propagation();
            }
        });
        self.key_recording = Some(KeyRecording {
            pane,
            recording: Recording::new(id),
            _keys: keys,
        });
        cx.notify();
    }

    /// `keystroke` while keys are recorded: whether the recording took it.
    /// Its pane no longer having the keys ends the recording, the
    /// keystroke left to what has them.
    fn recorded_key(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(pane) = self.key_recording.as_ref().map(|r| r.pane) else {
            return false;
        };
        if !self
            .panes
            .get(&pane)
            .is_some_and(|p| p.focus.is_focused(window))
        {
            self.key_recording = None;
            cx.notify();
            return false;
        }
        if keystroke.is_modifier_key() {
            return true;
        }
        let Some(recording) = self.key_recording.as_mut().map(|r| &mut r.recording) else {
            return false;
        };
        let id = recording.id;
        match recording.press(&keystroke.unparse(OS)) {
            Press::Cancel => self.key_recording = None,
            Press::Save(keys) => {
                self.key_recording = None;
                self.set_command_keys(id, Some(vec![keys]), window, cx);
            }
            Press::Recorded => {}
        }
        cx.notify();
        true
    }

    /// Command `id`'s keys made `keys` (`None`: its defaults), written to
    /// the settings file's `[keys]` and bound.
    fn set_command_keys(
        &mut self,
        id: &str,
        keys: Option<Vec<String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(info) = by_id(id) else {
            return;
        };
        let mut next = self.settings.clone();
        match keys {
            Some(keys) => key_bindings::bind(&mut self.settings_file, &mut next.keys, info, keys),
            None => key_bindings::reset(&mut self.settings_file, &mut next.keys, id),
        }
        self.save_settings_file();
        self.apply_settings(next, window, cx);
    }

    /// Setting `key`'s field (made the first time) and whether it has the
    /// focus: Enter or leaving it sets the setting to what was typed
    /// (`set`, which says what the field then shows); when the setting
    /// becomes `now` other than by its typing, it shows `now` once it is
    /// not being typed in. Not on any frame where the two differ: leaving
    /// the field draws a frame before its blur is heard, which would put
    /// the setting back over the typing.
    fn setting_field(
        &mut self,
        key: &'static str,
        now: String,
        placeholder: &'static str,
        set: fn(&mut Self, &'static str, &str, &mut Window, &mut Context<Self>) -> String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Entity<InputState>, bool) {
        let (input, _, synced) = self.setting_inputs.entry(key).or_insert_with(|| {
            let input = cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(now.clone())
                    .placeholder(placeholder)
            });
            let changes = cx.subscribe_in(
                &input,
                window,
                move |this, input, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        let text = input.read(cx).value().trim().to_owned();
                        let shows = set(this, key, &text, window, cx);
                        this.show_in_field(key, shows, window, cx);
                    }
                },
            );
            (input, changes, now.clone())
        });
        let input = input.clone();
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        if !focused && *synced != now {
            synced.clone_from(&now);
            input.update(cx, |s, cx| s.set_value(now, window, cx));
        }
        (input, focused)
    }

    /// Setting `key`'s field shows `text`, as the setting.
    fn show_in_field(
        &mut self,
        key: &'static str,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some((input, _, synced)) = self.setting_inputs.get_mut(key) {
            synced.clone_from(&text);
            input.update(cx, |s, cx| s.set_value(text, window, cx));
        }
    }

    /// A program (`python.interpreter`) as a field.
    fn program_field(
        &mut self,
        key: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let now = self.setting_value(key);
        let set = |this: &mut Self,
                   key: &'static str,
                   text: &str,
                   window: &mut Window,
                   cx: &mut Context<Self>| {
            if text != this.setting_value(key) {
                this.set_setting(key, &Setting::Text(text.to_owned()), window, cx);
            }
            this.setting_value(key)
        };
        let (input, focused) = self.setting_field(key, now, "", set, window, cx);
        self.text_field(&input, focused, PROGRAM)
    }

    /// A field of `width` (logical) holding `input`: the editor's fill,
    /// the control's edge, the focus ring while it has the keys.
    fn text_field(&self, input: &Entity<InputState>, focused: bool, width: f32) -> AnyElement {
        let theme = self.theme;
        div()
            .w(self.z(width))
            .h(self.z(ICON_BUTTON))
            .px(self.z(space::S4))
            .flex()
            .items_center()
            .border_1()
            .border_color(hsla(if focused {
                theme.border_focused
            } else {
                theme.border_control
            }))
            .rounded(self.z(RADIUS))
            .bg(hsla(solid(theme.editor)))
            .child(Input::new(input).appearance(false).small())
            .into_any_element()
    }

    /// The robot's agent (`agents.default`) as a dropdown: its name, or
    /// Choose…; a click opens the agent picker.
    fn agent_choice(&self, cx: &mut Context<Self>) -> AnyElement {
        let now = &self.settings.agent;
        let none = now.is_empty();
        let label = if none { "Choose…" } else { now.as_str() };
        self.ui()
            .dropdown_field("agent", label, false)
            .w(self.z(DROPDOWN))
            .when(none, |d| d.text_color(hsla(self.theme.text_muted)))
            .on_click(cx.listener(|this, _, window, cx| {
                this.choose_agent(false, window, cx);
            }))
            .into_any_element()
    }

    /// The Agents page's own rows: each agent's command as a field (a
    /// built-in's own as its placeholder; changed, it is kept in
    /// `[agents.commands]`), "not found" under a name whose program the
    /// user's shell doesn't find, × beside the user's own; then a row
    /// adding one.
    fn agent_setting_rows(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let ui = self.ui();
        let mut rows = Vec::new();
        for (k, choice) in self.agent_choices(true, cx).into_iter().enumerate() {
            let name = choice.name.clone();
            let (now, placeholder, set): (String, String, FieldSet) = if choice.custom {
                let named = name.clone();
                let set: FieldSet = Rc::new(move |this, text, _, window, cx| {
                    let mut custom = this.settings.custom_agents.clone();
                    if let Some(agent) = custom.iter_mut().find(|a| a.name == named)
                        && !text.is_empty()
                        && agent.command != text
                    {
                        text.clone_into(&mut agent.command);
                        this.set_custom_agents(custom, window, cx);
                    }
                    this.settings
                        .custom_agents
                        .iter()
                        .find(|a| a.name == named)
                        .map(|a| a.command.clone())
                        .unwrap_or_default()
                });
                (choice.command.clone(), String::new(), set)
            } else {
                let named = name.clone();
                let set: FieldSet = Rc::new(move |this, text, _, window, cx| {
                    let changed = |this: &Workspace| {
                        this.settings
                            .agent_commands
                            .get(&named)
                            .cloned()
                            .unwrap_or_default()
                    };
                    if text != changed(this) {
                        this.set_agent_command(&named, text, window, cx);
                    }
                    changed(this)
                });
                let own = agents::harness(&name)
                    .and_then(|h| h.command)
                    .unwrap_or("no command known");
                let changed = self
                    .settings
                    .agent_commands
                    .get(&name)
                    .cloned()
                    .unwrap_or_default();
                (changed, own.to_owned(), set)
            };
            let (input, focused) =
                self.agent_field(format!("agent:{name}"), now, placeholder, set, window, cx);
            let field = self.text_field(&input, focused, AGENT_COMMAND);
            let end = if choice.custom {
                let named = name.clone();
                ui.icon_button(("agent-remove", k), IconName::X)
                    .build()
                    .tooltip(ui.tooltip("Remove", None))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let custom = this
                            .settings
                            .custom_agents
                            .iter()
                            .filter(|a| a.name != named)
                            .cloned()
                            .collect();
                        this.set_custom_agents(custom, window, cx);
                        this.agent_inputs.remove(&format!("agent:{named}"));
                    }))
                    .into_any_element()
            } else {
                div().size(self.z(ICON_BUTTON)).into_any_element()
            };
            let found = (choice.found == Some(false)).then(|| "Not found by your shell".into());
            rows.push(
                ui.setting_row(
                    ("agent-row", k),
                    name,
                    found,
                    self.agent_control([field, end]),
                )
                .into_any_element(),
            );
        }
        rows.push(self.agent_add_row(window, cx));
        rows
    }

    /// An agent row's control: its fields and its button, apart by the
    /// controls' gap.
    fn agent_control<const N: usize>(&self, parts: [AnyElement; N]) -> Div {
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .children(parts)
    }

    /// The row adding an agent: its name and command as fields, and Add
    /// (Enter in the command field too; in the name field it moves to the
    /// command's while that is empty).
    fn agent_add_row(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let on_name: FieldSet = Rc::new(|this, _, enter, window, cx| {
            if enter {
                if this.agent_text(ADD_COMMAND, cx).is_empty() {
                    if let Some((input, ..)) = this.agent_inputs.get(ADD_COMMAND) {
                        let input = input.clone();
                        input.update(cx, |s, cx| s.focus(window, cx));
                    }
                } else {
                    this.add_agent(window, cx);
                }
            }
            this.agent_text(ADD_NAME, cx)
        });
        let on_command: FieldSet = Rc::new(|this, _, enter, window, cx| {
            if enter {
                this.add_agent(window, cx);
            }
            this.agent_text(ADD_COMMAND, cx)
        });
        // What is typed is what they show: never put back over it.
        let typed = (
            self.agent_text(ADD_NAME, cx),
            self.agent_text(ADD_COMMAND, cx),
        );
        let (name, name_focused) = self.agent_field(
            ADD_NAME.to_owned(),
            typed.0,
            "Name".to_owned(),
            on_name,
            window,
            cx,
        );
        let (command, command_focused) = self.agent_field(
            ADD_COMMAND.to_owned(),
            typed.1,
            "Command, as typed in a terminal".to_owned(),
            on_command,
            window,
            cx,
        );
        let name = self.text_field(&name, name_focused, AGENT_NAME);
        let command = self.text_field(&command, command_focused, AGENT_COMMAND);
        let add = ui
            .icon_button("agent-add", IconName::Plus)
            .build()
            .tooltip(ui.tooltip("Add Agent", Some("Enter".to_owned())))
            .on_click(cx.listener(|this, _, window, cx| this.add_agent(window, cx)))
            .into_any_element();
        ui.setting_row(
            "agent-add-row",
            "New agent",
            None,
            self.agent_control([name, command, add]),
        )
        .into_any_element()
    }

    /// An agent's field `key` (made the first time) and whether it has the
    /// focus, as [`Self::setting_field`]: Enter or leaving it hands the
    /// text typed to `set`, which says what it then shows.
    fn agent_field(
        &mut self,
        key: String,
        now: String,
        placeholder: String,
        set: FieldSet,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Entity<InputState>, bool) {
        let (input, _, synced) = self.agent_inputs.entry(key.clone()).or_insert_with(|| {
            let input = cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(now.clone())
                    .placeholder(placeholder)
            });
            let changes = cx.subscribe_in(
                &input,
                window,
                move |this, input, e: &InputEvent, window, cx| {
                    let enter = matches!(e, InputEvent::PressEnter { .. });
                    if enter || matches!(e, InputEvent::Blur) {
                        let text = input.read(cx).value().trim().to_owned();
                        let shows = set(this, &text, enter, window, cx);
                        this.show_in_agent_field(&key, shows, window, cx);
                    }
                },
            );
            (input, changes, now.clone())
        });
        let input = input.clone();
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        if !focused && *synced != now {
            synced.clone_from(&now);
            input.update(cx, |s, cx| s.set_value(now, window, cx));
        }
        (input, focused)
    }

    /// Agent field `key` shows `text`.
    fn show_in_agent_field(
        &mut self,
        key: &str,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some((input, _, synced)) = self.agent_inputs.get_mut(key) {
            synced.clone_from(&text);
            input.update(cx, |s, cx| s.set_value(text, window, cx));
        }
    }

    /// What agent field `key` holds, trimmed.
    fn agent_text(&self, key: &str, cx: &Context<Self>) -> String {
        self.agent_inputs
            .get(key)
            .map(|(input, ..)| input.read(cx).value().trim().to_owned())
            .unwrap_or_default()
    }

    /// Add: the agent typed in the adding row made one of the user's own,
    /// its fields emptied; a name taken or a field empty is said instead.
    fn add_agent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.agent_text(ADD_NAME, cx);
        let command = self.agent_text(ADD_COMMAND, cx);
        let taken = agents::launchables(&self.settings)
            .iter()
            .any(|a| a.name.eq_ignore_ascii_case(&name));
        let problem = if name.is_empty() {
            Some("An agent needs a name.".to_owned())
        } else if taken {
            Some(format!("There is an agent named {name} already."))
        } else if command.is_empty() {
            Some(format!("{name} needs a command to start it."))
        } else {
            None
        };
        if let Some(problem) = problem {
            self.error = Some(problem);
            cx.notify();
            return;
        }
        let mut custom = self.settings.custom_agents.clone();
        custom.push(CustomAgent { name, command });
        self.set_custom_agents(custom, window, cx);
        self.show_in_agent_field(ADD_NAME, String::new(), window, cx);
        self.show_in_agent_field(ADD_COMMAND, String::new(), window, cx);
    }

    /// The relay (`collab.relay`): binbun, n0 or Custom as segments, and
    /// for Custom the relay's URL as a field.
    fn relay_choice(
        &mut self,
        key: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let url = match &self.settings.collab_relay {
            CollabRelay::Custom(url) => Some(url.clone()),
            CollabRelay::Binbun | CollabRelay::N0 => None,
        };
        let custom = self.relay_custom || url.is_some();
        let now = self.settings.collab_relay.name().to_owned();
        let chosen = move |name: &str| {
            if custom {
                name == "Custom"
            } else {
                name == now
            }
        };
        let click =
            move |this: &mut Self, name: &str, window: &mut Window, cx: &mut Context<Self>| {
                if name == "Custom" {
                    this.relay_custom = true;
                    cx.notify();
                } else {
                    this.relay_custom = false;
                    this.set_setting(key, &Setting::Text(name.to_owned()), window, cx);
                }
            };
        let segments = self.segments(RELAYS, chosen, click, cx);
        let field = custom.then(|| {
            let set = |this: &mut Self,
                       key: &'static str,
                       text: &str,
                       window: &mut Window,
                       cx: &mut Context<Self>| {
                // Only while Custom is chosen: leaving the field for binbun
                // or n0 does not set the URL typed.
                let custom = this.relay_custom
                    || matches!(this.settings.collab_relay, CollabRelay::Custom(_));
                if !custom || text.is_empty() {
                    return text.to_owned();
                }
                let typed = Setting::Text(text.to_owned());
                if this.settings.get(key).as_ref() == Some(&typed) {
                    // Already the setting: the error of a URL refused here
                    // before goes, not one from elsewhere.
                    if let Some(refused) = this.relay_refused.take()
                        && this.settings_error.as_ref() == Some(&refused)
                    {
                        this.settings_error = None;
                        cx.notify();
                    }
                } else {
                    this.set_setting(key, &typed, window, cx);
                    this.relay_refused = if this.settings.get(key) == Some(typed) {
                        None
                    } else {
                        this.settings_error.clone()
                    };
                }
                // What was typed, a URL refused too: the error says why.
                text.to_owned()
            };
            let (input, focused) = self.setting_field(
                key,
                url.unwrap_or_default(),
                "https://relay.example.org",
                set,
                window,
                cx,
            );
            self.text_field(&input, focused, RELAY_URL)
        });
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .child(segments)
            .children(field)
            .into_any_element()
    }

    /// A choice as a segmented control.
    fn segmented(
        &self,
        key: &'static str,
        names: &'static [&'static str],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let now = self.setting_value(key);
        self.segments(
            names,
            move |name| name == now,
            move |this, name, window, cx| {
                this.set_setting(key, &Setting::Text(name.to_owned()), window, cx);
            },
            cx,
        )
    }

    /// `names` as a segmented control, the one `chosen` says chosen; a
    /// click on one runs `click` with its name.
    fn segments(
        &self,
        names: &'static [&'static str],
        chosen: impl Fn(&str) -> bool,
        click: impl Fn(&mut Self, &str, &mut Window, &mut Context<Self>) + Clone + 'static,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        ui.segmented(names.iter().map(|&name| {
            let click = click.clone();
            ui.segment(name, name, None, chosen(name))
                .on_click(cx.listener(move |this, _, window, cx| {
                    click(this, name, window, cx);
                }))
        }))
        .into_any_element()
    }

    /// A number as a stepper: typed in (a number off its steps goes to the
    /// nearest; one out of its bounds to the bound), stepped by − and +,
    /// by Up and Down while it has the focus, and by the wheel over it.
    fn number_box(
        &mut self,
        key: &'static str,
        (min, max, step): (f64, f64, f64),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let value = match self.settings.get(key) {
            Some(Setting::Number(n)) => n,
            _ => min,
        };
        let set = |this: &mut Self,
                   key: &'static str,
                   text: &str,
                   window: &mut Window,
                   cx: &mut Context<Self>| {
            let Some(&Info {
                kind: Kind::Number { min, max, step },
                ..
            }) = SETTINGS.iter().find(|i| i.key == key)
            else {
                return text.to_owned();
            };
            let to = match text.parse::<f64>() {
                Ok(typed) if typed.is_finite() => on_step(typed, step).clamp(min, max),
                // Not a number: the box shows the setting again.
                Ok(_) | Err(_) => match this.settings.get(key) {
                    Some(Setting::Number(n)) => n,
                    _ => min,
                },
            };
            if this.settings.get(key) != Some(Setting::Number(to)) {
                this.set_setting(key, &Setting::Number(to), window, cx);
            }
            // What was typed, as set (`13.0` as `13`, `99` as the bound).
            shown(to)
        };
        let (input, focused) = self.setting_field(key, shown(value), "", set, window, cx);
        let to = move |by: f64| on_step(value + by * step, step).clamp(min, max);
        let step_to =
            move |this: &mut Self, to: f64, window: &mut Window, cx: &mut Context<Self>| {
                this.set_setting(key, &Setting::Number(to), window, cx);
                this.show_in_field(key, shown(to), window, cx);
            };
        let down = (value > min).then(|| {
            cx.listener(move |this, _: &ClickEvent, window, cx| {
                step_to(this, to(-1.0), window, cx);
            })
        });
        let up = (value < max).then(|| {
            cx.listener(move |this, _: &ClickEvent, window, cx| {
                step_to(this, to(1.0), window, cx);
            })
        });
        self.ui()
            .stepper(
                "number",
                Input::new(&input).appearance(false).small().text_right(),
            )
            .focused(focused)
            .on_down(down)
            .on_up(up)
            .build()
            .font_features(tabular())
            .on_scroll(cx.listener(move |this, e: &ScrollEvent, window, cx| {
                let up = match wheel(e) {
                    binbun_gui_view::scroll::Wheel::Lines(y)
                    | binbun_gui_view::scroll::Wheel::Pixels(y) => y,
                };
                if up != 0.0 {
                    step_to(this, to(up.signum().into()), window, cx);
                }
                cx.stop_propagation();
            }))
            .capture_key_down(cx.listener(move |this, e: &KeyDownEvent, window, cx| {
                let by = match e.keystroke.key.as_str() {
                    "up" => 1.0,
                    "down" => -1.0,
                    "pageup" => 10.0,
                    "pagedown" => -10.0,
                    _ => return,
                };
                step_to(this, to(by), window, cx);
                cx.stop_propagation();
            }))
            .into_any_element()
    }

    /// A font setting's dropdown, the family in its own font, and when
    /// open its list.
    fn font_picker(
        &self,
        key: &'static str,
        monospace: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let now = self.setting_value(key);
        let open = self
            .font_menu
            .as_ref()
            .filter(|(k, _, _)| *k == key)
            .map(|(_, p, _)| p.clone());
        self.ui()
            .dropdown_field("font", &now, open.is_some())
            .relative()
            .w(self.z(DROPDOWN))
            .font_family(now.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    // Pressed again, its open menu closes.
                    window.prevent_default();
                    cx.stop_propagation();
                    if this
                        .font_menu
                        .as_ref()
                        .is_some_and(|(open, ..)| *open == key)
                    {
                        this.font_menu = None;
                        cx.notify();
                    } else {
                        this.open_font_menu(key, monospace, window, cx);
                    }
                }),
            )
            .when_some(open, |d, popup| {
                d.child(deferred(
                    anchored()
                        .snap_to_window_with_margin(px(popup::MARGIN))
                        .child(div().occlude().mt(self.z(ICON_BUTTON + 2.0)).child(popup)),
                ))
            })
            .into_any_element()
    }

    /// A theme setting's dropdown: the theme's name; a click opens Select
    /// Theme.
    fn theme_choice(&self, key: &'static str, cx: &mut Context<Self>) -> AnyElement {
        let now = self.setting_value(key);
        self.ui()
            .dropdown_field("theme", &now, false)
            .w(self.z(DROPDOWN))
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_picker(PickerKind::Theme, window, cx);
            }))
            .into_any_element()
    }

    fn open_font_menu(
        &mut self,
        key: &'static str,
        monospace: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let families = if monospace {
            let mut all: Vec<String> = BUNDLED_CODE.iter().map(|&s| s.to_owned()).collect();
            for name in self.monospace_fonts(window) {
                if !all.contains(&name) {
                    all.push(name);
                }
            }
            all
        } else {
            let mut all: Vec<String> = BUNDLED_UI.iter().map(|&s| s.to_owned()).collect();
            let mut installed = window.text_system().all_font_names();
            installed.sort();
            installed.dedup();
            all.extend(
                installed
                    .into_iter()
                    .filter(|n| !n.starts_with('.') && !BUNDLED_UI.contains(&n.as_str())),
            );
            all
        };
        let now = self.setting_value(key);
        let this = cx.entity().downgrade();
        let popup = PopupMenu::build(window, cx, move |mut m, window, _| {
            for family in &families {
                let shown = family.clone();
                let chosen = family.clone();
                let this = this.clone();
                m = m.item(
                    PopupMenuItem::element(move |_, _| {
                        div().font(font(shown.clone())).child(shown.clone())
                    })
                    .checked(*family == now)
                    .on_click(move |_, window, cx| {
                        let _ = this.update(cx, |this, cx| {
                            this.font_menu = None;
                            this.set_setting(key, &Setting::Text(chosen.clone()), window, cx);
                        });
                    }),
                );
            }
            // A list's height at most, and no more than the window has.
            let room = popup::room(window, px(popup::MARGIN));
            m.max_h(px(420.0).min(room))
                .scrollable(true)
                .min_w(px(260.0))
        });
        let sub = cx.subscribe_in(&popup, window, |this, _, _: &DismissEvent, _, cx| {
            this.font_menu = None;
            cx.notify();
        });
        popup.update(cx, |p, cx| {
            let handle = p.focus_handle(cx);
            window.focus(&handle, cx);
        });
        self.font_menu = Some((key, popup, sub));
        cx.notify();
    }

    /// The installed families whose `i` is as wide as their `M`, found once.
    fn monospace_fonts(&mut self, window: &Window) -> Vec<String> {
        if let Some(found) = &self.mono_fonts {
            return found.clone();
        }
        let ts = window.text_system();
        let mut names = ts.all_font_names();
        names.sort();
        names.dedup();
        let found: Vec<String> = names
            .into_iter()
            .filter(|name| !name.starts_with('.'))
            .filter(|name| {
                let id = ts.resolve_font(&font(name.clone()));
                let width = |c| ts.advance(id, px(16.0), c).map(|s| f32::from(s.width)).ok();
                matches!((width('i'), width('M')), (Some(i), Some(m)) if i > 0.0 && (i - m).abs() < 0.01)
            })
            .collect();
        self.mono_fonts = Some(found.clone());
        found
    }
}

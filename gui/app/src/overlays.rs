//! What floats over the panes: the one-line prompts (`N` on a function's,
//! a global's or a frame slot's name),
//! go anywhere, the one palette (`G`, the command center: with
//! nothing typed the places visited, names and addresses as typed; after
//! `>`, as `Ctrl+Shift+P` opens it, commands with their keys and settings
//! with inline toggles), and the peek card (a name's C
//! or typed bytes, its kind and address, its xrefs numbered 1–9).

use std::time::Duration;

use binbun_gui_view::NumberForm;
use binbun_gui_view::Stage;
use binbun_gui_view::cdoc::identifier;
use binbun_gui_view::commands::{self, COMMANDS, key_label};
use binbun_gui_view::corrections::Op;
use binbun_gui_view::fuzzy::{Query, filter, parse_address};
use binbun_gui_view::goto::{self, Candidate, Candidates, Shows};
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::Role;
use binbun_gui_view::map::Kind;
use binbun_gui_view::peek::{Kind as PeekKind, XREFS, peek, provenance};
use binbun_gui_view::placement::{self, Name, Rect};
use binbun_gui_view::projects::{project_title, share_of};
use binbun_gui_view::recent::Recent;
use binbun_gui_view::session::project;
use binbun_gui_view::settings::{Kind as SettingKind, SETTINGS, Setting, Theme as Mode};
use binbun_gui_view::slices;
use binbun_gui_view::structedit::StructTarget;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputEvent, InputState, Position};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Context, Div, FontWeight, KeyDownEvent, MouseButton, MouseDownEvent, Pixels, Point,
    Stateful, StyledText, Subscription, Window, div, point, px,
};

use crate::collab::token_column;
use crate::corrections::{address_typed, array_count_typed};
use crate::highlight::Highlight;
use crate::icons::{icon, icon_at};
use crate::popup::icon_path;
use crate::scrolling::Area;
use crate::sidebar::kind_icon;
use crate::theme::{hsla, solid};
use crate::ui::scale::{SMALL, space};
use crate::workspace::{
    ICON, PaletteItem, PeekCard, Picker, PickerKind, Prompt, PromptKind, TabKind, Workspace, f,
    same_file,
};

/// The most go-anywhere rows.
const GOTO_ROWS: usize = 12;
/// The most rows go anywhere lists with nothing typed (places visited, or
/// functions).
const PLACES: usize = 100;
/// A picker row's height (logical).
const PICKER_ROW: f32 = 30.0;
/// The picker rows shown at once; more scroll.
const PICKER_ROWS: u64 = 12;
/// The C lines a peek card shows.
const PEEK_LINES: usize = 14;
/// The C lines a peek card holds (it scrolls through them).
const PEEK_MAX: usize = 400;
/// The prompt's width (logical), where its pane is as wide.
const PROMPT_WIDTH: f32 = 420.0;
/// The prompt's height (logical): its field, padding and border.
const PROMPT_HEIGHT: f32 = 40.0;

impl Workspace {
    // ---- cards ----

    /// A card over the panes (the peek card, the why card, a reveal's
    /// the C under none): the popover surface, a border the editor's colour does not
    /// swallow and a shadow lifting it off the text under it.
    pub fn card(&self) -> Div {
        let theme = self.theme;
        div()
            .bg(hsla(solid(theme.elevated)))
            .border_1()
            .border_color(hsla(theme.border))
            .rounded(self.z(6.0))
            .shadow(theme.card_shadow())
            .occlude()
    }

    // ---- prompts ----

    /// `N`: renames what is under the cursor: a variable in place, a
    /// function or global in a prompt.
    pub fn rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.layout.focused();
        if self.menu_subject.is_none()
            && matches!(self.layout.active(id), Some(TabKind::C { .. }))
            && self.open_field(id, window, cx)
        {
            return;
        }
        if self.menu_subject.is_none()
            && let Some((entry, offset, shown, default)) = self.slot_under_cursor()
        {
            self.open_prompt(
                PromptKind::Slot(entry, offset),
                &shown,
                &default,
                window,
                cx,
            );
            return;
        }
        let address = self.rename_target();
        if let Some(address) = address {
            let current = self.shown_name(address).unwrap_or_default();
            let default = self
                .listing
                .as_ref()
                .and_then(|l| l.name(address))
                .unwrap_or("")
                .to_owned();
            self.open_prompt(PromptKind::Rename(address), &current, &default, window, cx);
        }
    }

    /// What `N` names outside a variable: the name under the cursor, else
    /// the cursor's item (the function, in C).
    fn rename_target(&self) -> Option<u64> {
        if let Some(subject) = self.menu_subject {
            return Some(subject);
        }
        let id = self.layout.focused();
        let state = self.panes.get(&id)?;
        let listing = self.listing.as_ref()?;
        let session = self.session.as_ref()?;
        match self.layout.active(id)? {
            TabKind::Listing if state.unified.on => self.unified_subject(id),
            TabKind::Listing => {
                let db = session.database()?;
                let rendered = listing.render(db, state.listing.cursor, session.overlay());
                let named = state
                    .listing
                    .token
                    .and_then(|i| rendered.tokens.get(i))
                    .filter(|t| {
                        matches!(t.role, Role::CodeName | Role::DataName | Role::ImportName)
                    })
                    .and_then(|t| t.target);
                named.or_else(|| listing.line(state.listing.cursor).map(|l| l.address))
            }
            kind @ TabKind::C { .. } => {
                let document = self.document(kind)?;
                let by_name = state
                    .c
                    .span
                    .filter(|&s| document.variable(s).is_none())
                    .and_then(|s| self.c_name_address(document, s));
                Some(by_name.unwrap_or(document.entry))
            }
            TabKind::Settings
            | TabKind::Console
            | TabKind::Log
            | TabKind::Terminal(_)
            | TabKind::Strings
            | TabKind::Xrefs { .. }
            | TabKind::Struct(_)
            | TabKind::Found(_)
            | TabKind::Folder(_) => None,
        }
    }

    /// The stack variable under the focused listing's cursor (`var_54`):
    /// its function's entry, its slot's offset from the stack pointer on
    /// entry, its name as shown and the listing's own.
    fn slot_under_cursor(&self) -> Option<(u64, i64, String, String)> {
        let id = self.layout.focused();
        if self.layout.active(id)? != &TabKind::Listing {
            return None;
        }
        let state = self.panes.get(&id)?;
        let listing = self.listing.as_ref()?;
        let session = self.session.as_ref()?;
        let db = session.database()?;
        let n = state.listing.cursor;
        let token = state.listing.token?;
        let own = listing
            .lines()
            .render(db, n)
            .tokens
            .into_iter()
            .nth(token)?;
        if own.role != Role::LocalName {
            return None;
        }
        let (entry, offset) = listing.lines().local(listing.line(n)?.address, &own.text)?;
        let shown = listing
            .render(db, n, session.overlay())
            .tokens
            .into_iter()
            .nth(token)
            .map_or_else(|| own.text.clone(), |t| t.text);
        Some((entry, offset, shown, own.text))
    }

    /// The name of `address` as shown.
    fn shown_name(&self, address: u64) -> Option<String> {
        let session = self.session.as_ref()?;
        self.listing
            .as_ref()?
            .shown_name(address, session.overlay())
            .map(str::to_owned)
    }

    pub(crate) fn open_prompt(
        &mut self,
        kind: PromptKind,
        current: &str,
        default: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let current = current.to_owned();
        let default = default.to_owned();
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(current)
                .placeholder(default)
        });
        let sub = cx.subscribe_in(
            &input,
            window,
            |this, input, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => {
                    let text = input.read(cx).value().to_string();
                    this.commit_prompt(&text, window, cx);
                }
                InputEvent::Change => {
                    if let Some(prompt) = &mut this.prompt {
                        prompt.error = false;
                    }
                    cx.notify();
                }
                InputEvent::Focus | InputEvent::Blur => {}
            },
        );
        // A name is edited (the caret after it, as the C's rename field
        // opens); a bookmark's name or a number is typed anew.
        let edited = matches!(kind, PromptKind::Rename(_) | PromptKind::Slot(..));
        input.update(cx, |s, cx| {
            if edited {
                let end = s.value().len();
                s.set_selected_range(end..end, cx);
            } else {
                s.select_all(window, cx);
            }
            s.focus(window, cx);
        });
        self.prompt = Some(Prompt {
            kind,
            pane: self.layout.focused(),
            input,
            error: false,
            _sub: sub,
        });
        cx.notify();
    }

    fn commit_prompt(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = &self.prompt else {
            return;
        };
        let kind = prompt.kind;
        let done = match kind {
            PromptKind::Rename(address) => match identifier(text) {
                Ok(name) => {
                    self.clocks.rename = Some(std::time::Instant::now());
                    self.session
                        .as_mut()
                        .map_or(Ok(()), |s| s.rename(address, name))
                }
                Err(error) => Err(error),
            },
            PromptKind::Slot(entry, offset) => match identifier(text) {
                Ok(name) => self
                    .session
                    .as_mut()
                    .map_or(Ok(()), |s| s.rename_slot(entry, offset, name)),
                Err(error) => Err(error),
            },
            PromptKind::Bookmark(address) => {
                let name = text.trim();
                if let Some(session) = self.session.as_mut() {
                    session.bookmark(address, Some(name.to_owned()));
                }
                Ok(())
            }
            PromptKind::Array(address) => {
                array_count_typed(text).and_then(|count| self.correct(Op::Array(count), address))
            }
            PromptKind::FunctionEnd(address) => {
                address_typed(text).and_then(|end| self.correct(Op::End(end), address))
            }
        };
        match done {
            Ok(()) => {
                self.prompt = None;
                let id = self.layout.focused();
                self.pin_active(id);
                self.ensure_documents();
                self.refresh_sidebar();
                self.focus_pane(id, window, cx);
            }
            Err(_) => {
                if let Some(prompt) = &mut self.prompt {
                    prompt.error = true;
                }
            }
        }
        cx.notify();
    }

    /// Closes every overlay, the focus back to the focused pane (Escape,
    /// a command); whether one was open.
    pub fn close_overlays(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let open = self.shut_overlays(window, cx);
        if open {
            let id = self.layout.focused();
            self.focus_pane(id, window, cx);
        }
        open
    }

    /// A press outside the overlays closes them, and the press goes on to
    /// what it landed on, which takes the focus if it takes any: nothing
    /// hands it back to the focused pane first (a field pressed is typed
    /// in, a control's press leaves the keys in no pane, where letters
    /// would run commands). Runs before the press reaches anything
    /// (`on_mouse_down_out`'s capture phase).
    pub fn dismiss_overlays(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The card's own focus (About, a picker without a field, the
        // peek card) goes with it, else the next frame would give it to
        // the pane (the check in `render`).
        let held = self.overlay_focus.is_focused(window);
        if self.shut_overlays(window, cx) && held {
            window.blur(cx);
        }
        cx.notify();
    }

    /// Closes every overlay, the focus left where it is; whether one was
    /// open.
    fn shut_overlays(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let collab = self.close_collab_dialog();
        let debug = self.close_debug_dialog();
        let folders = self.files_and_folders.close();
        let details = self.banners.close_details();
        let open = collab
            || debug
            || folders
            || details
            || self.prompt.is_some()
            || self.picker.is_some()
            || self.field.is_some()
            || self.comment.is_some()
            || self.peek.is_some()
            || self.facts.card.is_some()
            || self.about
            || self.symbol_cache.question.is_some()
            || self.projects.question.is_some()
            || self.terminals.question.is_some()
            || self.close_ir_dropdowns();
        self.prompt = None;
        self.picker = None;
        self.slicing = None;
        self.choosing = None;
        // Escape (or a click away) from Select Theme restores the theme.
        if self.theme_preview.take().is_some() {
            self.apply_theme(window, cx);
        }
        self.field = None;
        self.comment = None;
        self.facts.card = None;
        self.about = false;
        self.symbol_cache.question = None;
        self.projects.question = None;
        // Not answered: the terminal's program keeps running, its tab back.
        if let Some(id) = self.terminals.question.take() {
            self.show_shell(TabKind::Terminal(id), false, window, cx);
        }
        self.close_peek();
        open
    }

    /// Esc closes the open overlays, and Enter the About card (and answers
    /// Clear Symbol Cache's and Import Project's questions, and chooses the
    /// row selected in a picker without a field, whose rows the arrows
    /// move through), whatever has the focus (none, after a menu closed):
    /// the keys are taken before any element sees them. An open menu keeps
    /// its Esc.
    pub fn intercept_overlay_keys(window: &Window, cx: &mut Context<Self>) -> Subscription {
        let this = cx.weak_entity();
        let handle = window.window_handle();
        cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != handle || event.keystroke.modifiers.modified() {
                return;
            }
            let key = event.keystroke.key.as_str();
            if !matches!(key, "escape" | "enter" | "up" | "down") {
                return;
            }
            let closed = this
                .update(cx, |this, cx| {
                    let menu = this.menu.is_some() || this.context_menu.is_some();
                    if matches!(key, "up" | "down") {
                        let untyped = this.picker.as_ref().is_some_and(|p| !p.kind.typed());
                        if untyped && !menu {
                            this.move_picker(key == "up", cx);
                        }
                        return untyped && !menu;
                    }
                    if key == "enter"
                        && !menu
                        && (this.answer_clear_question(window, cx)
                            || this.answer_import_question(window, cx)
                            || this.confirm_untyped_picker(window, cx))
                    {
                        return true;
                    }
                    if menu || (key == "enter" && !this.about) {
                        return false;
                    }
                    // A find bar closes last, with nothing over it; then a
                    // selection goes (before Escape goes back).
                    let closed = this.close_overlays(window, cx)
                        || (key == "escape" && this.close_find(window, cx))
                        || (key == "escape" && this.clear_selection());
                    cx.notify();
                    closed
                })
                .unwrap_or(false);
            if closed {
                cx.stop_propagation();
            }
        })
    }

    /// Opens the About card, which takes the focus.
    pub fn open_about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_overlays(window, cx);
        self.about = true;
        window.focus(&self.overlay_focus, cx);
        cx.notify();
    }

    // ---- pickers ----

    /// Opens a picker, nothing typed.
    pub fn open_picker(&mut self, kind: PickerKind, window: &mut Window, cx: &mut Context<Self>) {
        self.open_picker_with(kind, "", window, cx);
    }

    /// Opens a picker with `typed` in its field, the caret after it (the
    /// palette: go anywhere with `>`).
    pub fn open_picker_with(
        &mut self,
        kind: PickerKind,
        typed: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (visited, places) = if kind == PickerKind::GoTo {
            self.candidates = self.goto_candidates();
            self.goto_places()
        } else {
            (false, Vec::new())
        };
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(typed.to_owned())
                .placeholder(kind.placeholder())
        });
        let sub = cx.subscribe_in(
            &input,
            window,
            |this, input, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => this.confirm_picker(window, cx),
                InputEvent::Change => {
                    let text = input.read(cx).value().to_string();
                    this.filter_picker(&text);
                    this.preview_theme(cx);
                    cx.notify();
                }
                InputEvent::Focus | InputEvent::Blur => {}
            },
        );
        input.update(cx, |s, cx| {
            if typed.is_empty() {
                if kind.typed() {
                    s.focus(window, cx);
                }
            } else {
                let end = u32::try_from(typed.encode_utf16().count()).unwrap_or(0);
                s.set_cursor_position(Position::new(0, end), window, cx);
            }
        });
        if !kind.typed() {
            window.focus(&self.overlay_focus, cx);
        }
        self.picker = Some(Picker {
            kind,
            input,
            rows: Vec::new(),
            address: None,
            selected: 0,
            shows: Shows::default(),
            places,
            visited,
            _sub: sub,
        });
        self.filter_picker(typed);
        if kind == PickerKind::Agent {
            // The robot's agent now is selected first.
            let current = &self.settings.agent;
            if let Some(picker) = &mut self.picker
                && let Some(k) = picker.rows.iter().position(|(i, _)| {
                    self.agent_choices
                        .get(*i)
                        .is_some_and(|c| &c.name == current)
                })
            {
                picker.selected = k;
            }
        }
        if kind == PickerKind::Theme {
            // The theme shown now is selected first.
            let current = match &self.theme_preview {
                Some(name) => name.clone(),
                None if self.is_dark() => self.settings.dark_theme.clone(),
                None => self.settings.light_theme.clone(),
            };
            let list = self.themes.list();
            if let Some(picker) = &mut self.picker
                && let Some(k) = picker.rows.iter().position(|(i, _)| {
                    list.get(*i)
                        .is_some_and(|l| l.name.eq_ignore_ascii_case(&current))
                })
            {
                picker.selected = k;
            }
        }
        cx.notify();
    }

    /// Shows the theme selected in Select Theme, until it is kept (Enter)
    /// or the picker closes (the theme before comes back).
    fn preview_theme(&mut self, cx: &mut Context<Self>) {
        let Some(picker) = self.picker.as_ref().filter(|p| p.kind == PickerKind::Theme) else {
            return;
        };
        let list = self.themes.list();
        let name = picker
            .rows
            .get(picker.selected)
            .and_then(|(i, _)| list.get(*i))
            .map(|l| l.name.clone());
        if name.is_some() && name != self.theme_preview {
            self.theme_preview = name;
            self.resolve_theme(cx);
        }
    }

    /// Every name go anywhere knows: the user's, functions', symbols' and
    /// strings', each address once per name; the binary's own name for
    /// what the user renamed that row's alias, not a row.
    fn goto_candidates(&self) -> Vec<Candidate> {
        let (Some(listing), Some(session)) = (&self.listing, &self.session) else {
            return Vec::new();
        };
        let Some(db) = session.database() else {
            return Vec::new();
        };
        let overlay = session.overlay();
        let linked = goto::linked_kinds(db);
        let named = |address: u64| {
            if db.function_at(address).is_some() {
                Kind::Function
            } else {
                linked.get(&address).copied().unwrap_or(Kind::Data)
            }
        };
        let mut out = Candidates::default();
        for (&address, name) in &overlay.bookmarks {
            out.add(name, address, Kind::Bookmark);
        }
        for (&address, name) in &overlay.names {
            out.renamed(name, address, named(address));
        }
        for &(entry, _) in &self.functions {
            if let Some(name) = listing.shown_name(entry, overlay) {
                out.add(name, entry, Kind::Function);
            }
        }
        for (&address, name) in db.names() {
            out.symbol(name, address, named(address));
        }
        for s in self.strings.iter() {
            if let Some(name) = listing.name(s.address) {
                out.symbol(name, s.address, Kind::String);
            }
        }
        out.into_vec()
    }

    /// Go anywhere's rows with nothing typed, and whether they are places
    /// visited: those on the focused pane's trail, newest first (an
    /// address in a function its function); with none, the functions in
    /// address order.
    fn goto_places(&self) -> (bool, Vec<Candidate>) {
        let (Some(listing), Some(session)) = (&self.listing, &self.session) else {
            return (false, Vec::new());
        };
        let Some(db) = session.database() else {
            return (false, Vec::new());
        };
        let overlay = session.overlay();
        let linked = goto::linked_kinds(db);
        let candidate = |address: u64| {
            let shown = listing.shown_name(address, overlay).map(str::to_owned);
            let (kind, name) = if db.function_at(address).is_some() {
                (Some(Kind::Function), shown)
            } else if self.strings.iter().any(|s| s.address == address) {
                (Some(Kind::String), shown)
            } else if let Some(name) = shown {
                let kind = linked.get(&address).copied().unwrap_or(Kind::Data);
                (Some(kind), Some(name))
            } else {
                (None, None)
            };
            Candidate {
                name: name.unwrap_or_else(|| listing.describe(address)),
                address,
                kind,
                alias: None,
            }
        };
        let place = |address: u64| listing.function_of(address).map_or(address, |(_, e)| e);
        let visited = self
            .focused_trail_ref()
            .map(|trail| goto::recent(trail.visited(), place, PLACES))
            .unwrap_or_default();
        if visited.is_empty() {
            let functions = self.functions.iter().take(PLACES);
            (
                false,
                functions.map(|&(entry, _)| candidate(entry)).collect(),
            )
        } else {
            (true, visited.into_iter().map(candidate).collect())
        }
    }

    /// The palette's items, in order: commands ([`commands::in_palette`]:
    /// not the stages or cursor moves; the window's commands no menu
    /// holds, as the symbols bar's, too), then settings.
    pub fn palette_items() -> Vec<PaletteItem> {
        COMMANDS
            .iter()
            .filter(|i| commands::in_palette(i))
            .map(|i| PaletteItem::Command(i.command))
            .chain(SETTINGS.iter().map(|s| PaletteItem::Setting(s.key)))
            .collect()
    }

    /// A palette item's label.
    pub fn palette_label(item: PaletteItem) -> String {
        match item {
            PaletteItem::Command(c) => {
                commands::lookup(c).map_or_else(String::new, |i| i.title.to_owned())
            }
            PaletteItem::Setting(key) => binbun_gui_view::settings::info(key)
                .map_or_else(String::new, |i| format!("{}: {}", i.group, i.name)),
        }
    }

    fn filter_picker(&mut self, text: &str) {
        self.reset_area(Area::Picker);
        let Some(picker) = &mut self.picker else {
            return;
        };
        let query = Query::new(text);
        match picker.kind {
            PickerKind::GoTo => {
                let (shows, typed) = goto::shows(text, picker.visited);
                picker.shows = shows;
                picker.address = None;
                picker.rows = match shows {
                    Shows::Recent | Shows::Functions => {
                        (0..picker.places.len()).map(|i| (i, Vec::new())).collect()
                    }
                    Shows::Commands => {
                        let labels: Vec<String> = Self::palette_items()
                            .into_iter()
                            .map(Self::palette_label)
                            .collect();
                        let query = Query::new(typed);
                        let rows = filter(&query, labels.iter().map(String::as_str), usize::MAX);
                        rows.into_iter().map(|(i, m)| (i, m.positions)).collect()
                    }
                    Shows::Names => {
                        picker.address = parse_address(text).filter(|&a| {
                            self.listing
                                .as_ref()
                                .zip(self.session.as_ref())
                                .and_then(|(l, s)| l.find(&format!("{a:X}"), s.overlay()))
                                .is_some()
                        });
                        let rows = goto::filter(&query, &self.candidates, GOTO_ROWS);
                        rows.into_iter().map(|(i, m)| (i, m.positions)).collect()
                    }
                };
            }
            PickerKind::Recent => {
                let paths: Vec<String> = self.recent.iter().map(recent_label).collect();
                let rows = filter(&query, paths.iter().map(String::as_str), usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
            PickerKind::Theme => {
                let names: Vec<String> = self.themes.list().into_iter().map(|l| l.name).collect();
                let rows = filter(&query, names.iter().map(String::as_str), usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
            PickerKind::Slice => {
                let arches = self
                    .slicing
                    .iter()
                    .flat_map(|slicing| &slicing.slices)
                    .map(|slice| slice.arch.as_str());
                let rows = filter(&query, arches, usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
            PickerKind::Project => {
                let titles = self
                    .choosing
                    .iter()
                    .flat_map(|choosing| &choosing.rows)
                    .map(|row| row.title.as_str());
                let rows = filter(&query, titles, usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
            PickerKind::Enum | PickerKind::EditEnum => {
                let names = self.enum_choices.iter().map(|(name, _)| enum_label(name));
                let rows = filter(&query, names, usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
            PickerKind::Agent => {
                let names = self.agent_choices.iter().map(|c| c.name.as_str());
                let rows = filter(&query, names, usize::MAX);
                picker.rows = rows.into_iter().map(|(i, m)| (i, m.positions)).collect();
            }
        }
        picker.selected = 0;
    }

    /// How many rows the picker shows (the address row first, if any).
    fn picker_len(&self) -> usize {
        self.picker
            .as_ref()
            .map_or(0, |p| p.rows.len() + usize::from(p.address.is_some()))
    }

    fn confirm_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(picker) = &self.picker else {
            return;
        };
        let selected = picker.selected;
        match picker.kind {
            PickerKind::GoTo => {
                let row = picker.rows.get(selected).map(|(i, _)| *i);
                let target = match picker.shows {
                    Shows::Commands => {
                        let item = row.and_then(|i| Self::palette_items().get(i).copied());
                        if let Some(item) = item {
                            self.palette_run(item, window, cx);
                        }
                        None
                    }
                    Shows::Recent | Shows::Functions => {
                        row.and_then(|i| picker.places.get(i)).map(|c| c.address)
                    }
                    Shows::Names => match (picker.address, selected) {
                        (Some(address), 0) => Some(address),
                        (address, k) => {
                            let k = k - usize::from(address.is_some());
                            picker
                                .rows
                                .get(k)
                                .and_then(|(i, _)| self.candidates.get(*i))
                                .map(|c| c.address)
                        }
                    },
                };
                if let Some(target) = target {
                    self.picker = None;
                    let id = self.layout.focused();
                    self.focus_pane(id, window, cx);
                    self.jump(target, cx);
                }
            }
            PickerKind::Recent => {
                let recent = picker
                    .rows
                    .get(selected)
                    .and_then(|(i, _)| self.recent.get(*i))
                    .cloned();
                if let Some(recent) = recent {
                    self.picker = None;
                    self.open_recent(&recent, window, cx);
                }
            }
            PickerKind::Theme => {
                let list = self.themes.list();
                let Some(chosen) = picker
                    .rows
                    .get(selected)
                    .and_then(|(i, _)| list.get(*i))
                    .cloned()
                else {
                    return;
                };
                self.picker = None;
                self.theme_preview = None;
                let key = if chosen.dark {
                    "window.dark_theme"
                } else {
                    "window.light_theme"
                };
                self.set_setting(key, &Setting::Text(chosen.name), window, cx);
                // A dark or light window switches to the kept theme's
                // appearance; the system's keeps following the system.
                if self.settings.theme != Mode::System && self.is_dark() != chosen.dark {
                    let mode = if chosen.dark { "dark" } else { "light" };
                    self.set_setting("window.theme", &Setting::Text(mode.to_owned()), window, cx);
                }
                let id = self.layout.focused();
                self.focus_pane(id, window, cx);
            }
            PickerKind::Slice => self.confirm_slice(window, cx),
            PickerKind::Project => self.confirm_project(window, cx),
            PickerKind::Enum | PickerKind::EditEnum => self.confirm_enum(window, cx),
            PickerKind::Agent => self.confirm_agent(window, cx),
        }
        cx.notify();
    }

    /// The picker's selection one row up (`up`) or down, round its ends,
    /// and shown.
    fn move_picker(&mut self, up: bool, cx: &mut Context<Self>) {
        let n = self.picker_len();
        if let Some(picker) = &mut self.picker
            && n > 0
        {
            picker.selected = if up {
                (picker.selected + n - 1) % n
            } else {
                (picker.selected + 1) % n
            };
        }
        self.preview_theme(cx);
        if let Some(selected) = self.picker.as_ref().map(|p| p.selected) {
            let top = 4.0 + f(selected as u64) * PICKER_ROW;
            let (top, height) = (f32::from(self.z(top)), f32::from(self.z(PICKER_ROW)));
            self.reveal_in_area(Area::Picker, top, height);
        }
        cx.notify();
    }

    /// Enter in a picker without a field ([`PickerKind::typed`]): its row
    /// selected chosen. Whether such a picker was open.
    fn confirm_untyped_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self
            .picker
            .as_ref()
            .is_none_or(|picker| picker.kind.typed())
        {
            return false;
        }
        self.confirm_picker(window, cx);
        true
    }

    /// Opens the binary the project picker asks about in the project
    /// selected.
    fn confirm_project(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(picker) = &self.picker else {
            return;
        };
        let Some(choosing) = self.choosing.take() else {
            return;
        };
        let Some(dir) = picker
            .rows
            .get(picker.selected)
            .and_then(|(i, _)| choosing.rows.get(*i))
            .map(|row| row.dir.clone())
        else {
            self.choosing = Some(choosing);
            return;
        };
        self.picker = None;
        self.open_project(choosing.path, choosing.arch, Some(dir), window, cx);
        let id = self.layout.focused();
        self.focus_pane(id, window, cx);
    }

    /// Opens the slice picker's selected slice of the fat binary, unless
    /// it is the one open.
    fn confirm_slice(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(picker) = &self.picker else {
            return;
        };
        let Some(slicing) = self.slicing.take() else {
            return;
        };
        let Some(arch) = picker
            .rows
            .get(picker.selected)
            .and_then(|(i, _)| slicing.slices.get(*i))
            .map(|slice| slice.arch.clone())
        else {
            self.slicing = Some(slicing);
            return;
        };
        self.picker = None;
        // The slice open already: nothing to do.
        let open = self.session.as_ref().is_some_and(|session| {
            session.slice() == Some(arch.as_str()) && same_file(session.path(), &slicing.path)
        });
        if !open {
            self.open_as(slicing.path, Some(arch), None, window, cx);
        }
        let id = self.layout.focused();
        self.focus_pane(id, window, cx);
    }

    /// Runs the enumeration picker's selected row: the number shown by
    /// that enumeration's constants (Enum…), or its definition opened in
    /// the struct editor (Edit Enum…).
    fn confirm_enum(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(picker) = &self.picker else {
            return;
        };
        let kind = picker.kind;
        let Some(name) = picker
            .rows
            .get(picker.selected)
            .and_then(|(i, _)| self.enum_choices.get(*i))
            .map(|(name, _)| name.clone())
        else {
            return;
        };
        self.picker = None;
        self.enum_choices = Vec::new();
        let id = self.layout.focused();
        self.focus_pane(id, window, cx);
        if kind == PickerKind::Enum {
            if let Some((address, written)) = self.enum_number.take() {
                self.number_form_at(address, written, NumberForm::Enum(name));
            }
        } else {
            self.open_struct(&StructTarget::Definition(name), window, cx);
        }
    }

    /// Runs a palette row: a command (the palette closes), a toggle or a
    /// choice setting changed in place (it stays open), another setting
    /// in the settings pane.
    fn palette_run(&mut self, item: PaletteItem, window: &mut Window, cx: &mut Context<Self>) {
        match item {
            PaletteItem::Command(command) => {
                let toggle = commands::state(command, &self.facts()).checked.is_some();
                if !toggle {
                    self.picker = None;
                    let id = self.layout.focused();
                    self.focus_pane(id, window, cx);
                }
                self.run(command, window, cx);
            }
            PaletteItem::Setting(key) => {
                let Some(info) = binbun_gui_view::settings::info(key) else {
                    return;
                };
                match info.kind {
                    SettingKind::Toggle => {
                        if let Some(Setting::Bool(on)) = self.settings.get(key) {
                            self.set_setting(key, &Setting::Bool(!on), window, cx);
                        }
                    }
                    SettingKind::Choice(_) => self.cycle_setting(key, window, cx),
                    SettingKind::Theme { .. } => self.open_picker(PickerKind::Theme, window, cx),
                    SettingKind::Agent => self.choose_agent(false, window, cx),
                    SettingKind::Number { .. }
                    | SettingKind::Font { .. }
                    | SettingKind::Program
                    | SettingKind::Relay => {
                        self.picker = None;
                        let id = self.layout.focused();
                        self.open_tab(id, TabKind::Settings, window, cx);
                    }
                }
            }
        }
    }

    /// Keys the overlays take before the panes (Esc is taken before
    /// anything: [`Self::intercept_overlay_keys`]): arrows move a picker's
    /// selection, a digit follows a peek card's xref.
    pub fn overlay_keys(&mut self, e: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
        let key = e.keystroke.key.as_str();
        let plain = !e.keystroke.modifiers.modified();
        // A picker without a field has its arrows taken before
        // ([`Self::intercept_overlay_keys`]).
        let typed = self.picker.as_ref().is_some_and(|p| p.kind.typed());
        if typed && plain && matches!(key, "up" | "down") {
            self.move_picker(key == "up", cx);
            return true;
        }
        if let Some(card) = &self.peek
            && plain
            && self.picker.is_none()
            && self.prompt.is_none()
            && self.field.is_none()
            && let Some(k) = key
                .parse::<usize>()
                .ok()
                .filter(|k| (1..=XREFS).contains(k))
            && let Some(xref) = card.peek.xrefs.get(k - 1)
        {
            let from = xref.from;
            self.close_peek();
            self.jump(from, cx);
            return true;
        }
        false
    }

    /// The About card: binbun's version, the fonts' licence.
    fn render_about(&self) -> AnyElement {
        div()
            .id("about")
            .track_focus(&self.overlay_focus)
            .p(self.z(16.0))
            .flex()
            .flex_col()
            .gap(self.z(6.0))
            .child(
                div()
                    .font_weight(FontWeight::BOLD)
                    .child(format!("binbun {}", env!("CARGO_PKG_VERSION"))),
            )
            .child(
                div()
                    .text_color(hsla(self.theme.text_muted))
                    .child("Iosevka, Lilex, IBM Plex Sans: SIL Open Font License 1.1"),
            )
            .into_any_element()
    }

    /// The modal overlay (a prompt or a picker), if one is open.
    pub fn render_modal(&mut self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        if let Some(prompt) = &self.prompt {
            let error = prompt.error;
            let content = div()
                .p(self.z(4.0))
                .child(Input::new(&prompt.input).appearance(false))
                .into_any_element();
            let at = self.prompt_place(window);
            return Some(
                self.modal_card(error, content, cx)
                    .absolute()
                    .left(px(at.x))
                    .top(px(at.y))
                    .w(px(at.w))
                    .into_any_element(),
            );
        }
        if self.about {
            let content = self.render_about();
            return Some(self.modal_frame(420.0, content, cx));
        }
        if let Some(content) = self.render_clear_question(cx) {
            return Some(self.modal_frame(420.0, content, cx));
        }
        if let Some(question) = self.render_terminal_question(window, cx) {
            return Some(question);
        }
        if let Some(content) = self.render_files_and_folders(cx) {
            return Some(self.modal_frame(560.0, content, cx));
        }
        if let Some(content) = self.render_import_question(cx) {
            return Some(self.modal_frame(420.0, content, cx));
        }
        // A collaboration dialog, or Run… or Connect….
        let dialog = self.render_collab_dialog(window, cx);
        if let Some((width, content)) = dialog.or_else(|| self.render_debug_dialog(window, cx)) {
            return Some(self.modal_frame(width, content, cx));
        }
        self.render_picker(cx)
    }

    /// The open picker: its field (go anywhere's saying what else it
    /// takes), its rows (under a header for the places visited), and go
    /// anywhere's keys under them.
    fn render_picker(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = self.theme;
        let picker = self.picker.as_ref()?;
        let input = picker.input.clone();
        let kind = picker.kind;
        let shows = picker.shows;
        let rows = match kind {
            PickerKind::GoTo if shows == Shows::Commands => self.palette_rows(cx),
            PickerKind::GoTo => self.goto_rows(cx),
            PickerKind::Recent => self.recent_rows(cx),
            PickerKind::Theme => self.theme_rows(cx),
            PickerKind::Slice => self.slice_rows(cx),
            PickerKind::Project => self.project_rows(cx),
            PickerKind::Enum | PickerKind::EditEnum => self.enum_rows(cx),
            PickerKind::Agent => self.agent_rows(cx),
        };
        let list = div().flex().flex_col().p(self.z(4.0)).children(rows);
        let list = self
            .scroll_area(Area::Picker, "picker-rows", list, cx)
            .max_h(self.z(PICKER_ROW * f(PICKER_ROWS) + 8.0));
        let ui = self.ui();
        let goto = kind == PickerKind::GoTo;
        // Go anywhere with nothing typed lists the places visited under a
        // header, and says its keys under its rows.
        let header = (goto && shows == Shows::Recent).then(|| {
            ui.section_header("Recent")
                .build()
                .px(self.z(12.0))
                .pt(self.z(space::S8))
        });
        let footer = goto.then(|| {
            div()
                .px(self.z(12.0))
                .py(self.z(space::S6))
                .border_t_1()
                .border_color(hsla(theme.border_variant))
                .text_size(self.z(SMALL))
                .text_color(hsla(theme.text_muted))
                .child("↑↓ select · Enter go · Esc close")
        });
        // What else go anywhere takes, at the field's right.
        let hint = (goto && shows != Shows::Commands).then(|| {
            div()
                .flex_none()
                .pr(self.z(space::S8))
                .text_size(self.z(SMALL))
                .text_color(hsla(theme.text_muted))
                .child("> for commands")
        });
        // A picker not narrowed by typing has no field: its rows only,
        // the keys taken with the focus on them.
        let field = kind.typed().then(|| {
            div()
                .px(self.z(4.0))
                .h(self.z(36.0))
                .flex()
                .items_center()
                .border_b_1()
                .border_color(hsla(theme.border_variant))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&input).appearance(false)),
                )
                .children(hint)
        });
        let content = div()
            .id("picker")
            .when(!kind.typed(), |d| d.track_focus(&self.overlay_focus))
            .flex()
            .flex_col()
            .children(field)
            .children(header)
            .child(list)
            .children(footer)
            .into_any_element();
        let width = match kind {
            PickerKind::Slice => 320.0,
            PickerKind::Project => 480.0,
            PickerKind::GoTo
            | PickerKind::Recent
            | PickerKind::Theme
            | PickerKind::Enum
            | PickerKind::EditEnum
            | PickerKind::Agent => 610.0,
        };
        Some(self.modal_frame(width, content, cx))
    }

    /// A modal card: `content` on the elevated surface, its border the
    /// error's colour if `error`. A press outside it closes the overlays
    /// and goes on to what it landed on ([`Self::dismiss_overlays`]),
    /// unless a menu is open (the press is the menu's, a menu the card
    /// opened lying outside it).
    fn modal_card(
        &self,
        error: bool,
        content: AnyElement,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id("modal")
            .flex()
            .flex_col()
            .bg(hsla(solid(theme.elevated)))
            .border_1()
            .border_color(hsla(if error {
                theme.error
            } else {
                theme.border_variant
            }))
            .rounded(self.z(8.0))
            .shadow_lg()
            .overflow_hidden()
            .occlude()
            .on_any_mouse_down(|_, _, cx| cx.stop_propagation())
            .on_mouse_down_out(cx.listener(|this, _: &MouseDownEvent, window, cx| {
                if this.menu.is_none() && this.context_menu.is_none() {
                    this.dismiss_overlays(window, cx);
                }
            }))
            .child(content)
    }

    /// A modal card `width` wide, centred near the window's top. Nothing
    /// around it takes the pointer: a press beside it closes it and acts
    /// where it lands ([`Self::modal_card`]).
    fn modal_frame(&self, width: f32, content: AnyElement, cx: &mut Context<Self>) -> AnyElement {
        div()
            .absolute()
            .inset_0()
            .pt(self.z(80.0))
            // A card taller than the window stops above its bottom;
            // its content scrolls (Connect an Agent's does).
            .pb(self.z(24.0))
            .flex()
            .items_start()
            .justify_center()
            .child(
                self.modal_card(false, content, cx)
                    .w(self.z(width))
                    .max_h_full(),
            )
            .into_any_element()
    }

    /// Where the prompt shows, in the window: in the content of the pane
    /// it was opened from (below the pane's header and controls), under
    /// the name it is about ([`placement::at_name`]); in the window's
    /// middle without its pane.
    fn prompt_place(&mut self, window: &Window) -> Rect {
        let width = f32::from(self.z(PROMPT_WIDTH));
        let height = f32::from(self.z(PROMPT_HEIGHT));
        let pane = self.prompt.as_ref().map(|p| p.pane);
        let area = pane
            .and_then(|id| self.panes.get(&id))
            .map(|state| state.bounds.get())
            .filter(|b| b.size.width > px(0.0) && b.size.height > px(0.0));
        let Some((id, b)) = pane.zip(area) else {
            let viewport = window.viewport_size();
            let w = width.min(f32::from(viewport.width));
            return Rect {
                x: (f32::from(viewport.width) - w) / 2.0,
                y: f32::from(self.z(80.0)),
                w,
                h: height,
            };
        };
        let area = Rect {
            x: f32::from(b.origin.x),
            y: f32::from(b.origin.y),
            w: f32::from(b.size.width),
            h: f32::from(b.size.height),
        };
        let gap = f32::from(self.z(4.0));
        let name = self.prompt_name(id).map(|n| Name {
            x: n.x - gap,
            top: n.top - gap,
            bottom: n.bottom + gap,
        });
        placement::at_name(name, width, height, area)
    }

    /// Where the name under pane `id`'s cursor shows, in the window: the
    /// listing's token, the C's span (its line's text without one), the
    /// unified listing's row; `None` elsewhere (the graph, the hex view,
    /// the call graph).
    fn prompt_name(&mut self, id: PaneId) -> Option<Name> {
        let cw = self.char_width.unwrap_or(8.0);
        if self.shows_unified(id) {
            let (origin, row_h) = self.unified_type_at(id)?;
            return Some(Name {
                x: f32::from(origin.x),
                top: f32::from(origin.y),
                bottom: f32::from(origin.y) + row_h,
            });
        }
        let state = self.panes.get(&id)?;
        let origin = state.bounds.get().origin;
        let (x, y, row_h) = if self.shows_listing_text(id) {
            let listing = self.listing.as_ref()?;
            let session = self.session.as_ref()?;
            let line = state.listing.cursor;
            let tokens = listing
                .render(session.database()?, line, session.overlay())
                .tokens;
            let row_h = self.row(self.settings.listing_line_height);
            let anchor = state.listing.scroll.anchor;
            let x = self.listing_left()
                + f(u64::from(token_column(&tokens, state.listing.token))) * cw
                - state.listing.side.x;
            let y = f(line.checked_sub(anchor.line)?) * row_h - anchor.offset;
            (x, y, row_h)
        } else if self.shows_c(id) {
            let kind = self.layout.active(id)?;
            let document = self.document(kind)?;
            let line = state.c.line;
            let line_start = document.lines.get(line)?.range.start;
            let start = state
                .c
                .span
                .and_then(|s| document.spans.get(s))
                .map_or(line_start, |span| span.range.start);
            let column = document.text.get(line_start..start)?.chars().count();
            let column = self.c_drawn(document, line, column);
            let row_h = self.row(self.settings.c_line_height);
            let anchor = state.c.scroll.anchor;
            let x = self.c_text_left(id, document) + f(column as u64) * cw - state.c.side.x;
            let row = self.c_shown(id, document).row(line) as u64;
            let y = f(row.checked_sub(anchor.line)?) * row_h - anchor.offset;
            (x, y, row_h)
        } else {
            return None;
        };
        let (left, top) = (f32::from(origin.x), f32::from(origin.y));
        Some(Name {
            x: left + x,
            top: top + y,
            bottom: top + y + row_h,
        })
    }

    /// A picker row: selected or not, clickable to confirm.
    fn picker_row(&self, index: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let theme = self.theme;
        let selected = self.picker.as_ref().is_some_and(|p| p.selected == index);
        div()
            .id(("picker-row", index))
            .h(self.z(PICKER_ROW))
            .px(self.z(8.0))
            .flex()
            .items_center()
            .justify_between()
            .rounded(self.z(4.0))
            .when(selected, |d| d.bg(hsla(theme.element_selected)))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .on_click(cx.listener(move |this, _, window, cx| {
                if let Some(picker) = &mut this.picker {
                    picker.selected = index;
                }
                this.confirm_picker(window, cx);
            }))
    }

    /// `text` with the characters at `positions` (bytes) in the accent.
    fn matched(&self, text: &str, positions: &[usize], base: u32) -> StyledText {
        let theme = self.theme;
        let mut runs = Vec::new();
        let mut at = 0;
        let ui = gpui_kit::font(self.settings.ui_font.clone());
        let mut push = |len: usize, color: u32| {
            if len > 0 {
                runs.push(gpui_kit::TextRun {
                    len,
                    font: ui.clone(),
                    color: hsla(color),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                });
            }
        };
        for &p in positions {
            let Some(c) = text.get(p..).and_then(|s| s.chars().next()) else {
                continue;
            };
            push(p.saturating_sub(at), base);
            push(c.len_utf8(), theme.accent);
            at = p + c.len_utf8();
        }
        push(text.len().saturating_sub(at), base);
        StyledText::new(text.to_owned()).with_runs(runs)
    }

    fn goto_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let muted = |text: String| div().text_color(hsla(theme.text_muted)).child(text);
        // A row's kind as the map's icon (a bare address's a pin), muted
        // but on the selected row.
        let glyph = |kind: Option<Kind>, index: usize| {
            let color = if picker.selected == index {
                theme.text
            } else {
                theme.text_muted
            };
            let name = kind.map_or(IconName::MapPin, |kind| kind_icon(kind, false));
            icon(name, self.z(ICON), hsla(color))
        };
        let mut index = 0;
        if let Some(address) = picker.address {
            let place = self
                .listing
                .as_ref()
                .map(|l| l.describe(address))
                .unwrap_or_default();
            out.push(
                self.picker_row(index, cx)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(self.z(8.0))
                            .child(glyph(None, index))
                            .child(place),
                    )
                    .child(muted(format!("{address:X}")))
                    .into_any_element(),
            );
            index += 1;
        }
        // Which of a row's names matched: its current one, or the former
        // one shown muted after it. With nothing typed, the places.
        let (list, query) = if picker.shows == Shows::Names {
            let query = Query::new(&picker.input.read(cx).value());
            (&self.candidates, Some(query))
        } else {
            (&picker.places, None)
        };
        for (i, _) in &picker.rows {
            let Some(c) = list.get(*i) else {
                continue;
            };
            let hit = query.as_ref().and_then(|query| c.hit(query));
            let (on_name, on_alias) = match &hit {
                Some(hit) if hit.in_alias => (&[][..], hit.matched.positions.as_slice()),
                Some(hit) => (hit.matched.positions.as_slice(), &[][..]),
                None => (&[][..], &[][..]),
            };
            let alias = c.alias.as_ref().map(|alias| {
                let was = "was ";
                let shifted: Vec<usize> = on_alias.iter().map(|p| p + was.len()).collect();
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(self.matched(&format!("{was}{alias}"), &shifted, theme.text_muted))
            });
            out.push(
                self.picker_row(index, cx)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(self.z(8.0))
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .child(glyph(c.kind, index)),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .child(self.matched(&c.name, on_name, theme.text)),
                            )
                            .children(alias),
                    )
                    .child(muted(format!("{:X}", c.address)))
                    .into_any_element(),
            );
            index += 1;
        }
        out
    }

    fn palette_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        let items = Self::palette_items();
        let facts = self.facts();
        let ui = self.ui();
        // Show a window of rows around the selection.
        let shown = 14;
        let start = picker.selected.saturating_sub(shown - 1);
        picker
            .rows
            .iter()
            .enumerate()
            .skip(start)
            .take(shown)
            .filter_map(|(index, (i, positions))| {
                let item = *items.get(*i)?;
                let label = Self::palette_label(item);
                // At the right: why it is off, a check for a toggle that is
                // on (nothing for one that is off), its keys; a setting's
                // value.
                let (note, checked, keys, enabled) = match item {
                    PaletteItem::Command(c) => {
                        let state = commands::state(c, &facts);
                        // Off for a reason the window does not make plain:
                        // the reason, before the key.
                        let why = commands::reason(c, &facts)
                            .filter(|_| !state.enabled)
                            .map(str::to_owned);
                        let keys = key_label(&self.keymap, c);
                        (why, state.checked == Some(true), keys, state.enabled)
                    }
                    PaletteItem::Setting(key) => {
                        if let Some(Setting::Bool(on)) = self.settings.get(key) {
                            (None, on, None, true)
                        } else {
                            let value = self.setting_value(key);
                            ((!value.is_empty()).then_some(value), false, None, true)
                        }
                    }
                };
                let base = if enabled {
                    theme.text
                } else {
                    theme.text_placeholder
                };
                // Its icon: a command's own (none without, its place kept so
                // the names align), a setting's gear; muted but on the
                // selected row.
                let glyph = match item {
                    PaletteItem::Command(c) => commands::icon(c).map(icon_path),
                    PaletteItem::Setting(_) => Some(IconName::Settings.path()),
                };
                let glyph_color = if picker.selected == index {
                    theme.text
                } else {
                    theme.text_muted
                };
                let left = div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S8))
                    .min_w_0()
                    .child(match glyph {
                        Some(glyph) => {
                            icon_at(glyph, ui.z(ICON), hsla(glyph_color)).into_any_element()
                        }
                        None => div().flex_none().size(ui.z(ICON)).into_any_element(),
                    })
                    .child(self.matched(&label, positions, base));
                let right = div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(ui.z(space::S8))
                    .text_color(hsla(theme.text_muted))
                    .children(note)
                    .when(checked, |d| {
                        d.child(icon(IconName::Check, ui.z(ICON), hsla(theme.accent)))
                    })
                    .children(keys.map(|keys| ui.key_label(keys)));
                Some(
                    self.picker_row(index, cx)
                        .child(left)
                        .child(right)
                        .into_any_element(),
                )
            })
            .collect()
    }

    fn recent_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        picker
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, (i, positions))| {
                let path = recent_label(self.recent.get(*i)?);
                Some(
                    self.picker_row(index, cx)
                        .child(self.matched(&path, positions, theme.text))
                        .into_any_element(),
                )
            })
            .collect()
    }

    /// Setting `key`'s value as the palette shows it.
    pub fn setting_value(&self, key: &str) -> String {
        match self.settings.get(key) {
            Some(Setting::Bool(true)) => "on".to_owned(),
            Some(Setting::Bool(false)) => "off".to_owned(),
            Some(Setting::Number(n)) => format_number(n),
            Some(Setting::Text(t)) => t,
            None => String::new(),
        }
    }

    /// Select Theme's rows: each theme's name, whether it is dark or
    /// light, and whether it is the user's.
    fn theme_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        let list = self.themes.list();
        picker
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, (i, positions))| {
                let listed = list.get(*i)?;
                let kind = match (listed.dark, listed.user) {
                    (true, false) => "dark",
                    (false, false) => "light",
                    (true, true) => "dark · yours",
                    (false, true) => "light · yours",
                };
                Some(
                    self.picker_row(index, cx)
                        .child(self.matched(&listed.name, positions, theme.text))
                        .child(div().text_color(hsla(theme.text_muted)).child(kind))
                        .into_any_element(),
                )
            })
            .collect()
    }

    /// The enumeration pickers' rows: each name, and how the number reads
    /// by it; a window of rows around the selection (a type library has
    /// thousands).
    fn enum_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        let shown = usize::try_from(PICKER_ROWS).unwrap_or(12);
        let start = picker.selected.saturating_sub(shown - 1);
        picker
            .rows
            .iter()
            .enumerate()
            .skip(start)
            .take(shown)
            .filter_map(|(index, (i, positions))| {
                let (name, spelled) = self.enum_choices.get(*i)?;
                Some(
                    self.picker_row(index, cx)
                        .gap(self.z(16.0))
                        .child(self.matched(enum_label(name), positions, theme.text))
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_color(hsla(theme.text_muted))
                                .child(spelled.clone()),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    /// The agent picker's rows: each agent's mark and name, and muted its
    /// command, "not found" when its program isn't on the user's `PATH`.
    fn agent_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let Some(picker) = &self.picker else {
            return Vec::new();
        };
        picker
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, (i, positions))| {
                let choice = self.agent_choices.get(*i)?;
                let said = match (choice.runnable(), choice.found) {
                    (false, _) => "no command".to_owned(),
                    (true, Some(false)) => format!("{} · not found", choice.command),
                    (true, Some(true) | None) => choice.command.clone(),
                };
                Some(
                    self.picker_row(index, cx)
                        .gap(self.z(16.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(self.z(8.0))
                                .child(
                                    gpui_kit::svg()
                                        .path(choice.icon.clone())
                                        .flex_none()
                                        .size(self.z(ICON))
                                        .text_color(hsla(theme.text)),
                                )
                                .child(self.matched(&choice.name, positions, theme.text)),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_color(hsla(theme.text_muted))
                                .child(said),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    // ---- peek ----

    /// The slice picker's rows: each slice's architecture and its
    /// instruction set.
    fn slice_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let (Some(picker), Some(slicing)) = (&self.picker, &self.slicing) else {
            return Vec::new();
        };
        picker
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, (i, positions))| {
                let slice = slicing.slices.get(*i)?;
                Some(
                    self.picker_row(index, cx)
                        .child(self.matched(&slice.arch, positions, theme.text))
                        .child(
                            div()
                                .text_color(hsla(theme.text_muted))
                                .child(slices::machine(slice)),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    /// The project picker's rows: each project's title ("bash, shared by
    /// Ann") and what it is, used last first.
    fn project_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let (Some(picker), Some(choosing)) = (&self.picker, &self.choosing) else {
            return Vec::new();
        };
        picker
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, (i, positions))| {
                let row = choosing.rows.get(*i)?;
                Some(
                    self.picker_row(index, cx)
                        .child(self.matched(&row.title, positions, theme.text))
                        .child(
                            div()
                                .text_color(hsla(theme.text_muted))
                                .child(row.detail.clone()),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    /// The pointer is on a name naming `target` (or on none) at
    /// `position`: the card opens after the peek delay (saying `note`
    /// above its body, if one), or closes.
    pub fn hover_peek(
        &mut self,
        target: Option<u64>,
        note: Option<String>,
        position: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let showing = self.peek.as_ref().map(|c| c.peek.address);
        if target.is_some() && target == showing {
            self.peek_task = None;
            return;
        }
        let Some(target) = target else {
            if self.peek.is_some() && self.peek_task.is_none() {
                self.peek_task = Some(cx.spawn_in(window, async move |this, cx| {
                    cx.background_executor()
                        .timer(Duration::from_millis(250))
                        .await;
                    let _ = this.update(cx, |this, cx| {
                        this.peek_task = None;
                        if this.peek.as_ref().is_some_and(|c| !c.hovered) {
                            this.peek = None;
                            cx.notify();
                        }
                    });
                }));
            } else if self.peek.is_none() {
                self.peek_task = None;
            }
            return;
        };
        let delay = Duration::from_millis(u64::from(self.settings.peek_delay_ms));
        self.peek_task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |this, cx| {
                this.peek_task = None;
                this.show_peek(target, note, position);
                cx.notify();
            });
        }));
    }

    /// Opens the card for `address` at `position`, saying `note` above
    /// its body if one.
    pub fn show_peek(&mut self, address: u64, note: Option<String>, position: Point<Pixels>) {
        let (Some(listing), Some(session)) = (&self.listing, &self.session) else {
            return;
        };
        let Some(db) = session.database() else {
            return;
        };
        let referenced = self.stage >= Stage::Referenced;
        let mut card = peek(listing, db, session.overlay(), address, referenced);
        // A library function's card says which signature named it.
        card.note = note.or_else(|| {
            session
                .signature(address)
                .map(|identified| provenance(&identified))
        });
        self.peek = Some(PeekCard {
            peek: card,
            position,
            hovered: false,
        });
        self.reset_area(Area::Peek);
        self.ensure_documents();
    }

    /// Closes the card.
    pub fn close_peek(&mut self) {
        self.peek = None;
        self.peek_task = None;
    }

    /// The peek key: the card for the name under the cursor, which takes
    /// the focus (a card the pointer opened leaves it where it is).
    pub fn peek_at_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.target_under_cursor() else {
            return;
        };
        let Some(position) = self.under_cursor_line(self.layout.focused()) else {
            return;
        };
        self.show_peek(target, None, position);
        if self.peek.is_some() {
            window.focus(&self.overlay_focus, cx);
        }
        cx.notify();
    }

    /// Where a card opened from the keyboard goes in pane `id`: under its
    /// cursor's line, past the gutter.
    pub fn under_cursor_line(&self, id: PaneId) -> Option<Point<Pixels>> {
        let state = self.panes.get(&id)?;
        let b = state.bounds.get();
        let height = self.line_height(id);
        let (line, top) = match self.layout.active(id) {
            // The cursor's row: the lines folded above it take none.
            Some(TabKind::C { .. }) => (
                self.c_document(id)
                    .map_or(state.c.line, |d| self.c_shown(id, &d).row(state.c.line))
                    as u64,
                state.c.scroll.anchor.line,
            ),
            _ => (state.listing.cursor, state.listing.scroll.anchor.line),
        };
        let y = f(line.saturating_sub(top) + 1) * self.row(height);
        Some(point(
            b.origin.x + px(self.listing_left()),
            b.origin.y + px(y),
        ))
    }

    /// The peek card, if open.
    #[expect(clippy::too_many_lines, reason = "the card's three parts")]
    pub fn render_peek(&mut self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = self.theme;
        let card = self.peek.as_ref()?;
        let p = &card.peek;
        let session = self.session.as_ref()?;
        let row_h = self.row(self.settings.listing_line_height);
        let name_color = match p.kind {
            PeekKind::Function | PeekKind::Code => theme.function,
            PeekKind::Import => theme.keyword,
            PeekKind::String | PeekKind::Data => theme.constant,
        };
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(self.z(12.0))
            .px(self.z(10.0))
            .h(self.z(30.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(8.0))
                    .child(
                        div()
                            .text_color(hsla(theme.text_muted))
                            .child(p.kind.label()),
                    )
                    .child(
                        div()
                            .font_family(self.settings.code_font.clone())
                            .font_weight(FontWeight::BOLD)
                            .text_color(hsla(name_color))
                            .child(p.name.clone()),
                    ),
            )
            .child(
                div()
                    .font_family(self.settings.code_font.clone())
                    .text_color(hsla(theme.text_muted))
                    .child(format!("{:X}", p.address)),
            );
        let view = self.default_view();
        let body: Vec<AnyElement> = match p.function {
            Some(function) => match session.document(function, view) {
                Some(document) => (document.body_start()..document.lines.len())
                    .take(PEEK_MAX)
                    .map(|n| {
                        let shown = document.shown_line(n, None);
                        let runs = shown
                            .pieces
                            .iter()
                            .map(|piece| {
                                let len = piece.range.len();
                                let color = piece
                                    .span
                                    .and_then(|s| document.spans.get(s))
                                    .map_or(theme.variable, |span| theme.c(span));
                                self.text_run(len, color, None)
                            })
                            .collect::<Vec<_>>();
                        div()
                            .h(px(row_h))
                            .whitespace_nowrap()
                            .child(StyledText::new(shown.text).with_runs(runs))
                            .into_any_element()
                    })
                    .collect(),
                None => vec![
                    div()
                        .h(px(2.0))
                        .w_full()
                        .bg(hsla(theme.accent))
                        .into_any_element(),
                ],
            },
            None => p
                .lines
                .iter()
                .map(|rendered| {
                    let text = rendered.text();
                    let runs = rendered
                        .tokens
                        .iter()
                        .filter(|t| !t.text.is_empty())
                        .map(|t| self.text_run(t.text.len(), theme.token(t), None))
                        .collect::<Vec<_>>();
                    div()
                        .h(px(row_h))
                        .whitespace_nowrap()
                        .child(StyledText::new(text).with_runs(runs))
                        .into_any_element()
                })
                .collect(),
        };
        let xrefs: Vec<AnyElement> = p
            .xrefs
            .iter()
            .enumerate()
            .map(|(k, x)| {
                let from = x.from;
                div()
                    .id(("peek-xref", k))
                    .flex()
                    .gap(self.z(10.0))
                    .px(self.z(10.0))
                    .h(self.z(24.0))
                    .items_center()
                    .rounded(self.z(4.0))
                    .hover(|s| s.bg(hsla(theme.element_hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.close_peek();
                        this.jump(from, cx);
                    }))
                    .child(
                        div()
                            .text_color(hsla(theme.accent))
                            .child(format!("{}", k + 1)),
                    )
                    .child(
                        div()
                            .font_family(self.settings.code_font.clone())
                            .child(x.place.clone()),
                    )
                    .child(div().text_color(hsla(theme.text_muted)).child(x.how))
                    .into_any_element()
            })
            .collect();
        let more = p.total_xrefs.saturating_sub(p.xrefs.len());
        // The note, one paragraph a line, wraps: about 90 characters a
        // line at the card's width.
        let note_lines = p.note.as_ref().map_or(0, |note| {
            note.lines()
                .map(|line| line.chars().count().div_ceil(90).max(1) as u64)
                .sum()
        });
        let note = p.note.as_ref().map(|note| {
            div()
                .flex()
                .flex_col()
                .px(self.z(10.0))
                .py(self.z(4.0))
                .text_color(hsla(theme.text_muted))
                .children(note.lines().map(|line| div().child(line.to_owned())))
        });
        let width = self.z(600.0);
        let viewport = window.viewport_size();
        let x = card
            .position
            .x
            .min(viewport.width - width - self.z(8.0))
            .max(px(0.0));
        // Below the name if it fits, else above it.
        let lines = body.len().clamp(1, PEEK_LINES) as u64;
        let height = self.z(30.0
            + 12.0
            + 8.0
            + 24.0 * f(p.xrefs.len() as u64)
            + if more > 0 { 22.0 } else { 0.0 }
            + if note_lines > 0 {
                8.0 + 20.0 * f(note_lines)
            } else {
                0.0
            })
            + px(f(lines) * row_h);
        let below = card.position.y + self.z(4.0);
        let y = if below + height > viewport.height {
            (card.position.y - px(row_h) - height - self.z(4.0)).max(px(0.0))
        } else {
            below
        };
        // Its C (or bytes), the wheel scrolling through the rest.
        let body = div().px(self.z(10.0)).py(self.z(6.0)).children(body);
        let body = self
            .scroll_area(Area::Peek, "peek-body", body, cx)
            .h(px(f(lines) * row_h) + self.z(12.0))
            .border_t_1()
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .bg(hsla(solid(theme.editor)))
            .font_family(self.settings.code_font.clone())
            .font_features(self.font_features())
            .text_size(px(self.code_size()))
            .line_height(px(row_h));
        Some(
            self.card()
                .id("peek")
                .track_focus(&self.overlay_focus)
                .absolute()
                .left(x)
                .top(y)
                .w(width)
                .text_size(self.z(self.settings.ui_font_size))
                .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                    if let Some(card) = &mut this.peek {
                        card.hovered = *hovered;
                        if !*hovered {
                            this.peek = None;
                        }
                        cx.notify();
                    }
                }))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down_out(cx.listener(|this, _, window, cx| {
                    // The card's focus (opened from the keys) goes with
                    // it: the press gives the focus, if anything does.
                    if this.overlay_focus.is_focused(window) {
                        window.blur(cx);
                    }
                    this.close_peek();
                    cx.notify();
                }))
                .child(header)
                .children(note)
                .child(body)
                .child(div().py(self.z(4.0)).children(xrefs).when(more > 0, |d| {
                    d.child(
                        div()
                            .px(self.z(10.0))
                            .h(self.z(22.0))
                            .text_color(hsla(theme.text_muted))
                            .child(format!("{more} more")),
                    )
                }))
                .into_any_element(),
        )
    }
}

/// A setting's number as shown (no `.0` on whole numbers).
pub fn format_number(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{n:.0}")
    } else {
        format!("{n:.1}")
    }
}

/// A recent file as Open Recent lists it: its path, and for a share's
/// project its title ("/usr/bin/bash — bash, shared by Ann").
fn recent_label(recent: &Recent) -> String {
    let path = recent.path.display().to_string();
    let dir = project::root()
        .zip(recent.project.as_ref())
        .map(|(root, name)| root.join(name))
        .filter(|dir| share_of(dir).is_some());
    match dir {
        Some(dir) => {
            let name = project::file_name(&recent.path);
            format!("{path} — {}", project_title(&name, Some(&dir)))
        }
        None => path,
    }
}

/// An enumeration as its pickers name it: its own name, its tag's
/// namespace (`enum Windows.Win32.Storage.FileSystem.FILE_ACCESS_RIGHTS`:
/// `FILE_ACCESS_RIGHTS`) and `enum` left out; a typedef's as it is.
pub fn enum_label(key: &str) -> &str {
    let tag = key.strip_prefix("enum ").unwrap_or(key);
    tag.rsplit('.').next().unwrap_or(tag)
}

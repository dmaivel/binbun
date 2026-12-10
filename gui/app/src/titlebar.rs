//! The title bar, one row of the interface font (32 px at 13 px): the
//! application menu folded into ≡ (a click or F10 unfolds the menu names
//! in its place, File open; the menus are built from the command
//! registry: every item's keys, states and checks are the registry's;
//! closing the open menu folds them back), the command center in place of
//! the window title (the binary's name in a field, a search icon at its
//! left; a click opens go anywhere), the shared session's participants
//! (their avatars: a click follows them), and the window controls when
//! the platform
//! wants client-side decorations (GPUI Kit's title bar draws them, moves
//! the window on a drag and maximises it on a double click). On macOS the
//! menus are the native application menu instead. Either way the
//! registry's submenus are submenus.
//!
//! While a debugging session shows, the command center narrows and the
//! run controls follow it (ghost icon buttons, their keys in their
//! tooltips, a disabled one saying why), then the state chip; after the
//! end the chip stays until the next run or its ×. In a narrow window the
//! chip shows its icon alone first, then the command center is cut; the
//! controls never shrink.

use std::rc::Rc;

use binbun_gui_view::commands::{self, Command, Facts, Menu};
use binbun_gui_view::debug::{Chip, ChipIcon, Control, Tone as DebugTone};
use binbun_gui_view::session::Session;
use gpui_kit::assets::IconName;
use gpui_kit::component::TitleBar;
use gpui_kit::component::menu::PopupMenu;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, DismissEvent, Div, Entity, Focusable, KeyDownEvent,
    ModifiersChangedEvent, MouseButton, SharedString, Stateful, Window, anchored, deferred, div,
    px,
};

use crate::collab::Tab;
use crate::popup::{self, ItemOf};
use crate::right_dock::Panel;
use crate::theme::hsla;
use crate::ui::scale::{GROUP_GAP, ICON_BUTTON, space};
use crate::ui::status::Status;
use crate::ui::tag::Tone;
use crate::workspace::{OpenMenu, TITLE_PAD, Workspace, titled_file};

/// A menu title's height (logical).
const MENU_TITLE: f32 = 22.0;

/// The command center's widest (logical), and while a debugging session
/// shows beside it.
const CENTER_WIDE: f32 = 560.0;
const CENTER_NARROWED: f32 = 320.0;

/// Roughly how wide the command center needs to be read (logical): a
/// narrower window shows the chip's icon alone first.
const CENTER_READABLE: f32 = 220.0;

/// What the bar's right side takes at least (logical): the avatars and
/// the window's controls.
const RIGHT_SIDE: f32 = 140.0;

impl Workspace {
    /// Opens `menu`'s popup under its title.
    pub fn open_menu(&mut self, menu: Menu, window: &mut Window, cx: &mut Context<Self>) {
        let facts = self.facts();
        // Undo names the agent's change it would undo.
        let undo =
            commands::undo_title(self.session.as_ref().and_then(Session::next_undo).as_ref());
        // Below the title bar (`menu_title` puts the popup's top there).
        let top = self.bar(TITLE_PAD);
        // The menu's actions go where the focus returns: the start page or
        // the focused pane.
        let focus = if self.shows_start() {
            Some(self.start_focus.clone())
        } else {
            self.panes
                .get(&self.layout.focused())
                .map(|s| s.focus.clone())
        };
        let keymap = Rc::new(self.keymap.clone());
        let ui = self.ui();
        let popup = PopupMenu::build(window, cx, move |mut m, window, cx| {
            if let Some(focus) = focus {
                m = m.action_context(focus);
            }
            let item: ItemOf = Rc::new(move |c| {
                let state = commands::state(c, &facts);
                let title = match &undo {
                    Some(undo) if c == Command::Undo => undo.clone().into(),
                    _ => SharedString::from(commands::title(c, &facts)),
                };
                popup::command_item(title, c, state.enabled, &keymap, ui)
                    .checked(state.checked.unwrap_or(false))
            });
            let entries = commands::menu_for(menu, &facts);
            let m = popup::with_entries(m, &entries, &item, None, window, cx);
            popup::capped(m, &entries, window, top).min_w(px(240.0))
        });
        let sub = cx.subscribe_in(&popup, window, |this, _, _: &DismissEvent, window, cx| {
            this.menu = None;
            this.menu_closed(window, cx);
        });
        popup.update(cx, |p, cx| {
            let handle = p.focus_handle(cx);
            window.focus(&handle, cx);
        });
        self.menu = Some(OpenMenu {
            menu,
            popup,
            _sub: sub,
        });
        cx.notify();
    }

    /// Gives the focus back once the open menu closed (the names fold back
    /// into ≡ as `menu` is none).
    fn menu_closed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // An overlay the menu opened keeps the focus it took.
        if self.about || self.files_and_folders.is_open() {
            window.focus(&self.overlay_focus, cx);
        } else if self.picker.is_none() && self.prompt.is_none() && self.field.is_none() {
            let id = self.layout.focused();
            self.focus_pane(id, window, cx);
        }
        cx.notify();
    }

    /// The menu left or right of the open one (arrows in a menu).
    pub fn neighbour_menu(&mut self, right: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(open) = self.menu.as_ref().map(|m| m.menu) else {
            return;
        };
        self.open_menu(open.beside(right), window, cx);
    }

    /// F10 unfolds the menus, File open (and leaves an open one as it is);
    /// Alt+letter opens a menu (its title's first letter); a lone Alt tap
    /// opens the first. Whether the key was taken.
    pub fn menu_keys(
        &mut self,
        e: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        self.alt_tap = false;
        if cfg!(target_os = "macos") {
            return false;
        }
        let m = e.keystroke.modifiers;
        if e.keystroke.key == "f10" && !m.modified() {
            if self.menu.is_none() {
                self.open_menu(Menu::File, window, cx);
            }
            return true;
        }
        if !m.alt || m.control || m.shift || m.platform {
            return false;
        }
        let menu = Menu::ALL.into_iter().find(|menu| {
            menu.title()
                .chars()
                .next()
                .is_some_and(|c| c.to_ascii_lowercase().to_string() == e.keystroke.key)
        });
        match menu {
            Some(menu) => {
                self.open_menu(menu, window, cx);
                true
            }
            None => false,
        }
    }

    /// Tracks a lone Alt tap, and Ctrl (the chat's word links).
    pub fn alt_changed(
        &mut self,
        e: &ModifiersChangedEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let m = e.modifiers;
        // Ctrl draws the chat's ordinary words that are names as links.
        if self.right_dock.shows(Panel::Session(Tab::Chat)) {
            cx.notify();
        }
        let only_alt = m.alt && !m.control && !m.shift && !m.platform;
        if only_alt {
            self.alt_tap = true;
        } else if self.alt_tap && !m.modified() {
            self.alt_tap = false;
            if self.menu.is_none() && !cfg!(target_os = "macos") {
                self.open_menu(Menu::File, window, cx);
            }
        } else {
            self.alt_tap = false;
        }
    }

    /// The title bar.
    pub fn render_titlebar(&mut self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        // gpui-component's `TitleBar` pads its items by 0.75rem more while
        // the window is fullscreen: taken back, so the menus stay snug at
        // the left edge as in a window.
        let mut menus = div()
            .flex()
            .flex_none()
            .items_center()
            .h_full()
            .when(window.is_fullscreen(), |d| {
                d.ml(-(window.rem_size() * 0.75))
            });
        // On macOS the menus are the native application menu.
        if !cfg!(target_os = "macos") {
            match self.menu.as_ref().map(|m| (m.menu, m.popup.clone())) {
                None => menus = menus.child(self.menu_button(cx)),
                Some((open, popup)) => {
                    for menu in Menu::ALL {
                        let popup = (menu == open).then(|| popup.clone());
                        menus = menus.child(self.menu_title(menu, popup, cx));
                    }
                }
            }
        }
        let avatars = self.collab_titlebar(cx);
        let debug = self.debug_bar(window, cx);
        let narrowed = debug.is_some();
        // The command center is centred on the window, as macOS's titles:
        // the two sides share what is left equally (each at least
        // as wide as its content), so the title moves off the centre only
        // as far as the menus or the right side push it, and is cut with an
        // ellipsis before it would overlap them.
        TitleBar::new()
            .h(self.bar(TITLE_PAD))
            .pl(self.z(4.0))
            // Its items centred on the bar as drawn, its bottom line in it.
            .pt(px(1.0))
            .bg(hsla(theme.background))
            .border_color(hsla(theme.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .w_full()
                    .h_full()
                    .child(div().flex_1().h_full().flex().items_center().child(menus))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_center()
                            // Controls side by side keep 6 between them.
                            .gap(self.z(space::S6))
                            .child(self.command_center(narrowed, cx))
                            .children(debug),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_end()
                            // Controls side by side keep 6 between them.
                            .gap(self.z(6.0))
                            .pr(self.z(8.0))
                            .children(avatars),
                    ),
            )
            .into_any_element()
    }

    /// ≡, the menus folded: a press unfolds them, File open.
    fn menu_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let ui = self.ui();
        let f10 = commands::stroke_labels("f10").join(" ");
        ui.icon_button("menu", IconName::Menu)
            .build()
            .tooltip(ui.tooltip("Menu", Some(f10)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    this.open_menu(Menu::File, window, cx);
                }),
            )
    }

    fn menu_title(
        &self,
        menu: Menu,
        open: Option<Entity<PopupMenu>>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let is_open = open.is_some();
        let below = (self.ui_line() + TITLE_PAD + MENU_TITLE) / 2.0;
        div()
            .id(menu.title())
            .relative()
            .h(self.z(MENU_TITLE))
            .px(self.z(6.0))
            .flex()
            .items_center()
            .rounded(self.z(4.0))
            .text_color(hsla(theme.text))
            .when(is_open, |d| d.bg(hsla(theme.element_selected)))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    if this.menu.as_ref().is_some_and(|m| m.menu == menu) {
                        this.menu = None;
                        this.menu_closed(window, cx);
                    } else {
                        this.open_menu(menu, window, cx);
                    }
                }),
            )
            .on_hover(cx.listener(move |this, hovered: &bool, window, cx| {
                if *hovered && this.menu.as_ref().is_some_and(|m| m.menu != menu) {
                    this.open_menu(menu, window, cx);
                }
            }))
            .child(menu.title())
            .when_some(open, |d, popup| {
                d.child(deferred(
                    anchored()
                        .snap_to_window_with_margin(px(popup::MARGIN))
                        .child(popup::framed(popup, theme, cx).mt(self.z(below))),
                ))
            })
            .into_any_element()
    }

    /// The command center: the binary's name (of a universal file, its
    /// slice after the file) in a field; a click opens go anywhere.
    /// `narrowed` while the debugger's controls follow it.
    fn command_center(&self, narrowed: bool, cx: &mut Context<Self>) -> AnyElement {
        let Some(session) = &self.session else {
            return div().into_any_element();
        };
        self.ui()
            .search_button("command-center", titled_file(session))
            .w(self.z(if narrowed {
                CENTER_NARROWED
            } else {
                CENTER_WIDE
            }))
            .tooltip(self.key_tooltip("Go Anywhere…", Command::GoAnywhere))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _, window, cx| this.run(Command::GoAnywhere, window, cx)))
            .into_any_element()
    }

    /// The debugger's run controls and state chip, while a session shows:
    /// Continue (Run once ended, Pause while running), Step Over, Step
    /// Into, Step Out, Run to Cursor; Restart (launched); Terminate
    /// (launched) or Detach (connected); the chip, its × once ended.
    fn debug_bar(&self, window: &Window, cx: &mut Context<Self>) -> Option<Div> {
        let chip = self.debug.chip()?;
        let facts = self.facts();
        let control = |command: Command, glyph: IconName, cx: &mut Context<Self>| {
            self.debug_control(command, glyph, &facts, cx)
        };
        let go = if self.debug.go_control() == Control::Pause {
            control(Command::DebugPause, IconName::Pause, cx)
        } else {
            control(Command::DebugContinue, IconName::Play, cx)
        };
        let group = || {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(space::S6))
        };
        let steps = group()
            .child(go)
            .child(control(Command::StepOver, IconName::RedoDot, cx))
            .child(control(Command::StepInto, IconName::ArrowDownToDot, cx))
            .child(control(Command::StepOut, IconName::ArrowUpFromDot, cx))
            .child(control(
                Command::RunToCursor,
                IconName::ArrowRightToLine,
                cx,
            ));
        let launched = self.debug.launched();
        let restart = launched.then(|| control(Command::DebugRestart, IconName::RotateCcw, cx));
        let end = if launched {
            control(Command::DebugTerminate, IconName::Square, cx)
        } else {
            control(Command::DebugDetach, IconName::Unplug, cx)
        };
        let buttons = 7.0 - if launched { 0.0 } else { 1.0 };
        let controls = buttons * ICON_BUTTON + 4.0 * space::S6 + 2.0 * GROUP_GAP;
        let compact = f32::from(window.viewport_size().width)
            < f32::from(self.z(menu_bar_width()
                + CENTER_READABLE
                + controls
                + chip_width(&chip.text)
                + RIGHT_SIDE));
        Some(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(GROUP_GAP))
                .child(steps)
                .children(restart.map(|restart| group().child(restart)))
                .child(group().child(end))
                .child(self.debug_chip(chip, compact, cx)),
        )
    }

    /// A run control: `command`'s icon `glyph`, its state under `facts`
    /// (a disabled one's tooltip saying why), its keys in its tooltip; a
    /// step's names the thread it steps where that is not the one that
    /// stopped (`Step Over · thread 2`).
    fn debug_control(
        &self,
        command: Command,
        glyph: IconName,
        facts: &Facts,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let ui = self.ui();
        let state = commands::state(command, facts);
        let title = commands::title(command, facts);
        let stepped = matches!(
            command,
            Command::StepOver | Command::StepInto | Command::StepOut | Command::RunToCursor
        )
        .then(|| self.debug.step_thread_said())
        .flatten();
        let title = match stepped {
            Some(thread) => format!("{title} · {thread}"),
            None => title.to_owned(),
        };
        let said = match commands::reason(command, facts).filter(|_| !state.enabled) {
            Some(reason) => format!("{title}: {reason}"),
            None => title,
        };
        let id = commands::lookup(command).map_or("debug-control", |info| info.id);
        ui.icon_button(id, glyph)
            .enabled(state.enabled)
            .build()
            .tooltip(ui.tooltip(said, commands::key_label(&self.keymap, command)))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.run(command, window, cx);
            }))
    }

    /// The state chip (its icon alone where `compact`, its words then in
    /// its tooltip), its × once the program ended.
    fn debug_chip(&self, chip: Chip, compact: bool, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let glyph = match chip.icon {
            ChipIcon::Busy => IconName::LoaderCircle,
            ChipIcon::Running => IconName::Play,
            ChipIcon::Stopped => IconName::Pause,
            ChipIcon::Signal => IconName::Zap,
            ChipIcon::Ended => IconName::CircleStop,
            ChipIcon::Lost => IconName::Unplug,
        };
        let tone = match chip.tone {
            DebugTone::Info => Tone::Of(Status::Open),
            DebugTone::Muted => Tone::Neutral,
            DebugTone::Warning => Tone::Of(Status::Warning),
            DebugTone::Error => Tone::Of(Status::Error),
        };
        let tip = self.debug.tooltip(self.stop_line().as_deref());
        let tip = if compact {
            format!("{}\n{tip}", chip.text)
        } else {
            tip
        };
        let chip_element = div()
            .id("debug-chip")
            .flex_none()
            .child(ui.icon_tag(glyph, (!compact).then(|| chip.text.into()), tone))
            .tooltip(ui.tooltip(tip, None));
        let close = self.debug.state.has_ended().then(|| {
            ui.icon_button("debug-chip-close", IconName::X)
                .small()
                .build()
                .tooltip(ui.tooltip("Close", None))
                .on_mouse_down(MouseButton::Left, |_, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                })
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.debug.dismiss();
                    cx.notify();
                }))
        });
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S4))
            .child(chip_element)
            .children(close)
    }

    /// The stop's C line, as the chip's tooltip says it (`C line 13`),
    /// where its document is printed.
    fn stop_line(&self) -> Option<String> {
        let address = self.debug.pc_address()?;
        let (function, _) = self.listing.as_ref()?.function_of(address)?;
        let document = self
            .session
            .as_ref()?
            .document(function, self.default_view())?;
        let line = document.line_for(address)?;
        Some(format!("C line {}", line + 1))
    }
}

/// How wide the menus are folded (logical): ≡ (on macOS, the window's
/// buttons).
fn menu_bar_width() -> f32 {
    if cfg!(target_os = "macos") {
        return 80.0;
    }
    ICON_BUTTON + 4.0
}

/// Roughly how wide the chip is with its words (logical): the tag's
/// letters, its icon and padding.
fn chip_width(text: &str) -> f32 {
    f(text.chars().count()) * 6.0 + 12.0 + 4.0 + 12.0
}

/// `n` as a width.
#[expect(clippy::cast_precision_loss, reason = "a count of letters")]
fn f(n: usize) -> f32 {
    n as f32
}

/// The native application menu (macOS): the same registry, About and
/// Settings in the application's own menu, as the platform places them;
/// the submenus native submenus. Made whenever the keys are bound
/// ([`crate::actions::bind`]): an item shows the key bound to its action
/// then (Cmd's, `secondary-`).
#[cfg(target_os = "macos")]
pub fn native_menus(cx: &mut gpui_kit::App) {
    use binbun_gui_view::commands::Entry;
    use gpui_kit::{Menu as NativeMenu, MenuItem};

    use crate::actions::action;

    const APP_MENU: [Command; 2] = [Command::About, Command::Settings];

    fn item(c: Command) -> MenuItem {
        let facts = Facts::default();
        MenuItem::Action {
            name: commands::lookup(c).map_or("", |i| i.title).into(),
            action: action(c),
            os_action: None,
            checked: commands::state(c, &facts).checked.unwrap_or(false),
            disabled: false,
        }
    }

    /// `entries` as native items, the application menu's left out (and a
    /// separator left without items before or after it).
    fn native_items(entries: &[Entry]) -> Vec<MenuItem> {
        let mut items: Vec<MenuItem> = Vec::new();
        for entry in entries {
            match entry {
                Entry::Separator => {
                    if !items.is_empty() && !matches!(items.last(), Some(MenuItem::Separator)) {
                        items.push(MenuItem::separator());
                    }
                }
                Entry::Command(c) if APP_MENU.contains(c) => {}
                Entry::Command(c) => items.push(item(*c)),
                Entry::Submenu { label, entries } => {
                    let sub = native_items(entries);
                    if !sub.is_empty() {
                        items.push(MenuItem::submenu(NativeMenu::new(*label).items(sub)));
                    }
                }
            }
        }
        if matches!(items.last(), Some(MenuItem::Separator)) {
            items.pop();
        }
        items
    }

    let own = NativeMenu::new("binbun").items([
        item(Command::About),
        MenuItem::separator(),
        item(Command::Settings),
    ]);
    let menus = Menu::ALL.into_iter().filter_map(|menu| {
        let items = native_items(&commands::menu(menu));
        (!items.is_empty()).then(|| NativeMenu::new(menu.title()).items(items))
    });
    cx.set_menus(core::iter::once(own).chain(menus));
}

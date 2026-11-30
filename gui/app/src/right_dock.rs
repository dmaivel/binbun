//! The right dock: the panels beside the code (Threads, Review, the
//! session's Chat, Conflicts, Refused changes and Your edits, the Origin
//! panel, the Pathfinder, the debugger's Variables, Frames, Registers,
//! Stack, Breakpoints and Modules), one at a time in each of its two
//! halves, as Zed's docks: no tabs. Each panel has a home half (the top,
//! unless moved to the bottom by its status bar button's menu) and opens
//! there, in place of the panel the half showed; a half shown alone fills
//! the dock, two stack with the divider between them dragged. Each half
//! shows its panel under a plain header, its title and ×. The panels'
//! buttons are in the status bar (`panel_buttons`): a click shows the
//! panel, or hides the half of the one shown; the last half closed hides
//! the dock. The dock's width drags at its left edge, and View › Right
//! Dock hides it with its halves kept.
//! The panels that restore from the project alone (Threads, Review, the
//! Pathfinder) and the debugger's are saved with the layout, each half's
//! homed panels and the one it shows; the binary's panels close with it.
//! The debugger's come home on the binary's first debugging session,
//! Variables, Frames and Breakpoints in the top half and Stack, Registers
//! and Modules in the bottom one, Variables and Stack shown, never in
//! place of a panel the person is using; from then on they stay where
//! the person leaves them.

use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;

use binbun_gui_view::layout_file::{SavedHalf, SavedPanel, SavedRight};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Bounds, ClickEvent, Context, MouseButton, Pixels, Window, div, px};

use crate::collab::Tab;
use crate::facts_view::ORIGIN_WIDTH;
use crate::findings_view::Side;
use crate::panes::measured;
use crate::pathfinder_view::PATHFINDER_WIDTH;
use crate::theme::hsla;
use crate::threads_view::DOCK_WIDTH;
use crate::ui::scale::{INSET, space};
use crate::workspace::{EdgeDrag, TAB_PAD, Workspace};

/// The session panels' width, the chat's.
const SESSION_WIDTH: f32 = 320.0;

/// The debugger's panels as its first session lays them out: the top
/// half's, then the bottom's, the first of each shown.
const DEBUGGER_HALVES: [[Panel; 3]; 2] = [
    [Panel::Variables, Panel::Frames, Panel::Breakpoints],
    [Panel::Stack, Panel::Registers, Panel::Modules],
];

/// The panels saved with the layout, in the order they are written.
const SAVED: [Panel; 9] = [
    Panel::Threads,
    Panel::Review,
    Panel::Pathfinder,
    Panel::Variables,
    Panel::Frames,
    Panel::Breakpoints,
    Panel::Stack,
    Panel::Registers,
    Panel::Modules,
];

/// A panel of the right dock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Panel {
    /// The threads and suggestions.
    Threads,
    /// The changes of the program, newest first, to review.
    Review,
    /// The session's chat, or a list of the status bar's counters.
    Session(Tab),
    /// Where a value comes from (or goes).
    Origin,
    /// The paths between two places.
    Pathfinder,
    /// The debugged program's frames at its stop.
    Frames,
    /// The selected frame's variables.
    Variables,
    /// The selected frame's registers.
    Registers,
    /// The stack from the selected frame's stack pointer up.
    Stack,
    /// The breakpoints.
    Breakpoints,
    /// The program's modules and memory map.
    Modules,
}

impl Panel {
    /// Its title.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Threads => "Threads",
            Self::Review => "Review",
            Self::Session(Tab::Chat) => "Chat",
            Self::Session(Tab::Conflicts) => "Conflicts",
            Self::Session(Tab::Refused) => "Refused",
            Self::Session(Tab::Local) => "Your edits",
            Self::Origin => "Origin",
            Self::Pathfinder => "Pathfinder",
            Self::Frames => "Frames",
            Self::Variables => "Variables",
            Self::Registers => "Registers",
            Self::Stack => "Stack",
            Self::Breakpoints => "Breakpoints",
            Self::Modules => "Modules",
        }
    }

    /// Its button's icon.
    pub(crate) fn icon(self) -> IconName {
        match self {
            Self::Threads => IconName::MessageSquareText,
            Self::Review => IconName::ListChecks,
            Self::Session(Tab::Chat) => IconName::MessageSquare,
            Self::Session(Tab::Conflicts) => IconName::GitMergeConflict,
            Self::Session(Tab::Refused) => IconName::Ban,
            Self::Session(Tab::Local) => IconName::Upload,
            Self::Origin => IconName::Waypoints,
            Self::Pathfinder => IconName::Route,
            Self::Frames => IconName::Layers,
            Self::Variables => IconName::Braces,
            Self::Registers => IconName::Cpu,
            Self::Stack => IconName::Rows3,
            Self::Breakpoints => IconName::CircleDot,
            Self::Modules => IconName::Boxes,
        }
    }

    /// The width it asks of the dock (logical) while the dock's edge was
    /// not dragged.
    fn width(self) -> f32 {
        match self {
            Self::Threads
            | Self::Review
            | Self::Frames
            | Self::Variables
            | Self::Registers
            | Self::Stack
            | Self::Breakpoints
            | Self::Modules => DOCK_WIDTH,
            Self::Session(_) => SESSION_WIDTH,
            Self::Origin => ORIGIN_WIDTH,
            Self::Pathfinder => PATHFINDER_WIDTH,
        }
    }

    /// As saved, if it is: one that restores from the project alone, or
    /// the debugger's.
    fn saved(self) -> Option<SavedPanel> {
        match self {
            Self::Threads => Some(SavedPanel::Threads),
            Self::Review => Some(SavedPanel::Review),
            Self::Pathfinder => Some(SavedPanel::Pathfinder),
            Self::Variables => Some(SavedPanel::Variables),
            Self::Frames => Some(SavedPanel::Frames),
            Self::Registers => Some(SavedPanel::Registers),
            Self::Stack => Some(SavedPanel::Stack),
            Self::Breakpoints => Some(SavedPanel::Breakpoints),
            Self::Modules => Some(SavedPanel::Modules),
            Self::Session(_) | Self::Origin => None,
        }
    }

    /// The panel saved as `saved`.
    fn restored(saved: SavedPanel) -> Self {
        match saved {
            SavedPanel::Threads => Self::Threads,
            SavedPanel::Review => Self::Review,
            SavedPanel::Pathfinder => Self::Pathfinder,
            SavedPanel::Variables => Self::Variables,
            SavedPanel::Frames => Self::Frames,
            SavedPanel::Registers => Self::Registers,
            SavedPanel::Stack => Self::Stack,
            SavedPanel::Breakpoints => Self::Breakpoints,
            SavedPanel::Modules => Self::Modules,
        }
    }
}

/// The dock's halves: the panel each shows (the top's, then the bottom's;
/// none while closed), the top's share of the height while both show,
/// and the panels whose home is the bottom half.
#[derive(Debug)]
pub struct RightDock {
    halves: [Option<Panel>; 2],
    split: f32,
    below: HashSet<Panel>,
    /// Whether the debugger's panels were laid out
    /// ([`RightDock::lay_out_debugger`]).
    debugger: bool,
    /// The dock's bounds as drawn (its divider dragged against them).
    bounds: Rc<Cell<Bounds<Pixels>>>,
}

impl Default for RightDock {
    fn default() -> Self {
        Self {
            halves: [None, None],
            split: 0.5,
            below: HashSet::new(),
            debugger: false,
            bounds: Rc::default(),
        }
    }
}

impl RightDock {
    /// Whether both halves are closed.
    pub fn is_empty(&self) -> bool {
        self.halves.iter().all(Option::is_none)
    }

    /// The half showing panel `panel`.
    fn place(&self, panel: Panel) -> Option<usize> {
        self.halves.iter().position(|&shown| shown == Some(panel))
    }

    /// Whether a half shows panel `panel` (the dock shown or not).
    pub fn shows(&self, panel: Panel) -> bool {
        self.place(panel).is_some()
    }

    /// Whether panel `panel` is in the lowest half (its bottom the dock's).
    pub fn lowest(&self, panel: Panel) -> bool {
        self.place(panel).is_some_and(|h| h == 1 || !self.stacked())
    }

    /// Whether both halves show, stacked.
    pub fn stacked(&self) -> bool {
        self.halves.iter().all(Option::is_some)
    }

    /// Panel `panel`'s home half: 0 the top, 1 the bottom.
    pub fn home(&self, panel: Panel) -> usize {
        usize::from(self.below.contains(&panel))
    }

    /// Whether the debugger's panels were laid out: a program ran here.
    pub const fn debugger_laid_out(&self) -> bool {
        self.debugger
    }

    /// Shows panel `panel` in its home half, in place of the one there;
    /// one shown stays where it is.
    pub fn open(&mut self, panel: Panel) {
        if self.shows(panel) {
            return;
        }
        let home = self.home(panel);
        if let Some(half) = self.halves.get_mut(home) {
            *half = Some(panel);
        }
    }

    /// Closes the half showing panel `panel` (the other one takes the
    /// dock); whether one did.
    pub fn close(&mut self, panel: Panel) -> bool {
        let Some(half) = self.place(panel).and_then(|h| self.halves.get_mut(h)) else {
            return false;
        };
        *half = None;
        true
    }

    /// Panel `panel`'s home made half `to` (0 the top, else the bottom);
    /// shown in the other half, it moves there.
    pub fn set_home(&mut self, panel: Panel, to: usize) {
        let to = to.min(1);
        if to == 1 {
            self.below.insert(panel);
        } else {
            self.below.remove(&panel);
        }
        if self.place(panel).is_some_and(|h| h != to) {
            self.close(panel);
            self.open(panel);
        }
    }

    /// The debugger's panels on the binary's first debugging session:
    /// Variables, Frames and Breakpoints homed in the top half, Stack,
    /// Registers and Modules in the bottom one (those shown left where
    /// they are), Variables and Stack shown, but never in place of a panel
    /// the person is using: in a dock shown (`shown`), a half that shows a
    /// panel keeps it. Once only: later sessions leave the panels where
    /// the person left them. Whether the dock is to be shown.
    pub fn lay_out_debugger(&mut self, shown: bool) -> bool {
        if std::mem::replace(&mut self.debugger, true) {
            return false;
        }
        for (h, panels) in DEBUGGER_HALVES.iter().enumerate() {
            for &panel in panels {
                if self.shows(panel) {
                    continue;
                }
                if h == 1 {
                    self.below.insert(panel);
                } else {
                    self.below.remove(&panel);
                }
            }
            let in_use = shown && self.halves.get(h).is_some_and(Option::is_some);
            if let Some(&front) = panels.first()
                && !in_use
                && !self.shows(front)
                && let Some(half) = self.halves.get_mut(h)
            {
                *half = Some(front);
            }
        }
        !shown
    }

    /// Each half showing a panel: its index and its panel.
    fn shown_halves(&self) -> impl Iterator<Item = (usize, Panel)> + '_ {
        self.halves
            .iter()
            .enumerate()
            .filter_map(|(h, panel)| Some((h, (*panel)?)))
    }

    /// The widest of the shown panels' widths (logical).
    fn width(&self) -> Option<f32> {
        self.halves
            .iter()
            .flatten()
            .map(|p| p.width())
            .reduce(f32::max)
    }

    /// The dock as saved, `shown` or not: each half's saved panels homed
    /// in it (the top's are the default, so only the one it shows) and
    /// the one it shows if that is saved; `None` without any.
    pub fn saved(&self, shown: bool) -> Option<SavedRight> {
        let half = |h: usize| {
            let mut panels: Vec<SavedPanel> = SAVED
                .iter()
                .filter(|&&p| h == 1 && self.below.contains(&p))
                .filter_map(|p| p.saved())
                .collect();
            let front = self.halves.get(h).copied().flatten().and_then(Panel::saved);
            let active = front.map(|front| {
                panels.iter().position(|&p| p == front).unwrap_or_else(|| {
                    panels.push(front);
                    panels.len() - 1
                })
            });
            SavedHalf { panels, active }
        };
        let halves = [half(0), half(1)];
        if !self.debugger && halves.iter().all(|half| half.panels.is_empty()) {
            return None;
        }
        Some(SavedRight {
            halves,
            split: self.split,
            shown,
            debugger: self.debugger,
            from_history: false,
        })
    }

    /// The layout `saved` put back: each half's panels homed in it, the
    /// one it shows in place of the half's (a file written while the dock
    /// had tabs: its front tab), its share taken; the debugger's panels
    /// not laid out again if they were.
    fn restore(&mut self, saved: &SavedRight) {
        self.split = saved.split.clamp(0.2, 0.8);
        self.debugger = saved.debugger;
        for (h, half) in saved.halves.iter().enumerate() {
            for panel in half.panels.iter().copied().map(Panel::restored) {
                if h == 1 {
                    self.below.insert(panel);
                } else {
                    self.below.remove(&panel);
                }
            }
            let front = half.active.and_then(|i| half.panels.get(i));
            if let Some(front) = front.copied().map(Panel::restored) {
                self.close(front);
                if let Some(shown) = self.halves.get_mut(h) {
                    *shown = Some(front);
                }
            }
        }
    }
}

impl Workspace {
    /// Whether panel `panel` is on screen: the dock shown, a half showing
    /// it.
    pub fn panel_shown(&self, panel: Panel) -> bool {
        self.right_sidebar && self.right_dock.shows(panel)
    }

    /// Shows panel `panel` in its home half (in place of the one there),
    /// the dock shown. Every way of opening a panel comes here: its
    /// button, its command, its menu item.
    pub fn open_panel(&mut self, panel: Panel) {
        self.right_dock.open(panel);
        self.right_sidebar = true;
        self.panel_opened(panel);
    }

    /// What panel `panel` shows, taken when it opens: the threads, the
    /// findings and the changes from the session, the Pathfinder's
    /// question from the project.
    fn panel_opened(&mut self, panel: Panel) {
        match panel {
            Panel::Threads => self.refresh_talk(),
            Panel::Review => {
                self.take_findings();
                self.review_history();
            }
            Panel::Pathfinder => self.pathfinder_opened(),
            Panel::Session(_)
            | Panel::Origin
            | Panel::Frames
            | Panel::Variables
            | Panel::Registers
            | Panel::Stack
            | Panel::Breakpoints
            | Panel::Modules => {}
        }
    }

    /// The saved panels put back with the binary's layout, each half's
    /// shown; the dock shown if it was, or if it already shows a panel.
    /// The History panel of an older layout opens the Review on its
    /// changes.
    pub fn restore_right_dock(&mut self, saved: &SavedRight) {
        let showing = self.right_sidebar && !self.right_dock.is_empty();
        if saved.from_history {
            self.review.side = Side::Changes;
        }
        self.right_dock.restore(saved);
        let shown: Vec<Panel> = self.right_dock.shown_halves().map(|(_, p)| p).collect();
        for panel in shown {
            self.panel_opened(panel);
        }
        self.right_sidebar = !self.right_dock.is_empty() && (saved.shown || showing);
    }

    /// The binary's panels closed with it (or with its analysis made
    /// again): what they showed is gone. The session's stay. The next
    /// binary's layout says whether its debugger's panels were laid out.
    pub fn close_binary_panels(&mut self) {
        for panel in [
            Panel::Threads,
            Panel::Review,
            Panel::Origin,
            Panel::Pathfinder,
            Panel::Frames,
            Panel::Variables,
            Panel::Registers,
            Panel::Stack,
            Panel::Breakpoints,
            Panel::Modules,
        ] {
            self.close_panel(panel);
        }
        self.right_dock.debugger = false;
    }

    /// Closes the half showing panel `panel`; the dock hidden with its
    /// last.
    pub fn close_panel(&mut self, panel: Panel) {
        if !self.right_dock.close(panel) {
            return;
        }
        match panel {
            Panel::Origin => self.facts.origin = None,
            Panel::Pathfinder => self.pathfinder_closed(),
            Panel::Threads
            | Panel::Review
            | Panel::Session(_)
            | Panel::Frames
            | Panel::Variables
            | Panel::Registers
            | Panel::Stack
            | Panel::Breakpoints
            | Panel::Modules => {}
        }
        if self.right_dock.is_empty() {
            self.right_sidebar = false;
        }
    }

    /// Panel `panel`'s button (and the commands that toggle): its half
    /// closed if it is shown, else the panel shown.
    pub fn toggle_panel(&mut self, panel: Panel) {
        if self.panel_shown(panel) {
            self.close_panel(panel);
        } else {
            self.open_panel(panel);
        }
    }

    /// Panel `panel`'s home made half `half` (its button's menu); shown in
    /// the other half, it moves there.
    pub fn set_panel_home(&mut self, panel: Panel, half: usize) {
        self.right_dock.set_home(panel, half);
    }

    /// View › Right Dock: the dock shown or hidden, its halves kept; with
    /// none, the threads opened (a binary open).
    pub fn toggle_right_dock(&mut self) {
        if !self.right_dock.is_empty() {
            self.right_sidebar = !self.right_sidebar;
        } else if self.session.is_some() {
            self.open_panel(Panel::Threads);
        }
    }

    /// The right dock, if shown: each half's panel under its header, the
    /// halves stacked with a divider between them, its width dragged at
    /// its left edge.
    pub fn render_right_dock(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.right_sidebar || self.right_dock.is_empty() {
            return None;
        }
        let theme = self.theme;
        let width = self
            .layout_ui
            .dock_width
            .or_else(|| self.right_dock.width())
            .unwrap_or(DOCK_WIDTH);
        let stacked = self.right_dock.stacked();
        let split = self.right_dock.split;
        let shown: Vec<(usize, Panel)> = self.right_dock.shown_halves().collect();
        let mut column = div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .min_h_0()
            .child(
                measured(Rc::clone(&self.right_dock.bounds))
                    .absolute()
                    .size_full(),
            );
        for (k, (h, panel)) in shown.into_iter().enumerate() {
            let share = match (stacked, h) {
                (false, _) => 1.0,
                (true, 0) => split,
                (true, _) => 1.0 - split,
            };
            let body = self.panel_body(panel, window, cx);
            let header = self.panel_header(panel, k == 0, cx);
            let half = div()
                .relative()
                .flex()
                .flex_col()
                .flex_1()
                .flex_grow(share)
                .min_h_0()
                .when(k > 0, |d| d.border_t_1().border_color(hsla(theme.border)))
                .child(header)
                .child(div().flex_1().min_h_0().flex().flex_col().child(body))
                .when(k > 0, |d| d.child(Self::dock_divider(cx)));
            column = column.child(half);
        }
        // Its left edge drags its width, as the map's.
        let edge = div()
            .id("dock-edge")
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .w(px(4.0))
            .cursor_col_resize()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.layout_ui.drag = Some(EdgeDrag::Dock);
                    cx.stop_propagation();
                    cx.notify();
                }),
            );
        let island = self
            .panel_island()
            .relative()
            .w(self.z(width))
            .flex_none()
            .when(!self.settings.islands, |d| {
                d.border_l_1().border_color(hsla(theme.border))
            })
            .child(column)
            .child(edge)
            .children(self.island_edge());
        Some(island.into_any_element())
    }

    /// A half's header: panel `panel`'s title and its × (which closes the
    /// half, as the panel's button does), the bar's height; the dock's
    /// top corners on the `first`.
    fn panel_header(&self, panel: Panel, first: bool, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        let ui = self.ui();
        let (tip, keys) = self.panel_tooltip(panel, true);
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(self.z(space::S6))
            .h(self.bar(TAB_PAD))
            .pl(self.z(INSET))
            .pr(self.z(space::S6))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .when(first, |d| d.rounded_t(self.island_corner()))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(panel.title()),
            )
            .child(
                ui.icon_button(("dock-close", self.right_dock.home(panel)), IconName::X)
                    .small()
                    .keeps_focus()
                    .build()
                    .tooltip(ui.tooltip(tip, keys))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.close_panel(panel);
                        cx.notify();
                    })),
            )
            .into_any_element()
    }

    /// The divider over a stacked bottom half: it drags the halves'
    /// share; a double click evens them.
    fn dock_divider(cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("dock-divider")
            .absolute()
            .left_0()
            .right_0()
            .top(px(-2.0))
            .h(px(4.0))
            .cursor_row_resize()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.layout_ui.drag = Some(EdgeDrag::DockSplit);
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .on_click(cx.listener(|this, e: &ClickEvent, _, cx| {
                if e.click_count() == 2 {
                    this.right_dock.split = 0.5;
                    cx.notify();
                }
            }))
            .into_any_element()
    }

    /// The divider between the halves dragged to `y` (window pixels): the
    /// top half's share, each half kept a fifth of the height.
    pub fn drag_dock_split(&mut self, y: Pixels) {
        let bounds = self.right_dock.bounds.get();
        let height = f32::from(bounds.size.height);
        if height <= 0.0 {
            return;
        }
        self.right_dock.split = (f32::from(y - bounds.origin.y) / height).clamp(0.2, 0.8);
    }

    /// Panel `panel`'s content, filling its half.
    fn panel_body(
        &mut self,
        panel: Panel,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match panel {
            Panel::Threads => {
                let reply = self.reply_box(window, cx);
                self.render_threads(&reply, window, cx)
            }
            Panel::Review => {
                let focus = self.findings_focus(cx);
                let reply = self.finding_reply_box(window, cx);
                self.render_review(&focus, &reply, window, cx)
            }
            Panel::Session(tab) => self.render_session_body(tab, window, cx),
            Panel::Origin => self
                .render_origin(cx)
                .unwrap_or_else(|| div().into_any_element()),
            Panel::Pathfinder => self.render_pathfinder(cx),
            Panel::Frames => self.render_frames(cx),
            Panel::Variables => self.render_variables(window, cx),
            Panel::Registers => self.render_registers(window, cx),
            Panel::Stack => self.render_stack(window, cx),
            Panel::Breakpoints => self.render_breakpoints(cx),
            Panel::Modules => self.render_modules(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use binbun_gui_view::layout_file::{SavedHalf, SavedPanel, SavedRight};

    use super::{Panel, RightDock};
    use crate::collab::Tab;

    const CHAT: Panel = Panel::Session(Tab::Chat);

    /// A panel shows in its home half in place of the one there; closing
    /// a half leaves the other one the dock; a panel homed below opens
    /// there, and moved home while shown it moves along.
    #[test]
    fn a_panel_shows_in_its_home_half_in_place_of_the_one_there() {
        let mut dock = RightDock::default();
        assert!(dock.is_empty());
        dock.open(Panel::Threads);
        dock.open(Panel::Review);
        assert_eq!(dock.halves, [Some(Panel::Review), None]);
        // Shown already: where it is.
        dock.open(Panel::Review);
        assert_eq!(dock.halves, [Some(Panel::Review), None]);
        dock.set_home(CHAT, 1);
        dock.open(CHAT);
        assert!(dock.stacked() && dock.lowest(CHAT) && !dock.lowest(Panel::Review));
        assert!(dock.close(Panel::Review));
        assert!(!dock.close(Panel::Review));
        assert_eq!(dock.halves, [None, Some(CHAT)]);
        assert!(dock.lowest(CHAT));
        // Moved home: it moves to the top half.
        dock.set_home(CHAT, 0);
        assert_eq!(dock.halves, [Some(CHAT), None]);
        dock.open(Panel::Threads);
        assert_eq!(dock.halves, [Some(Panel::Threads), None]);
        assert!(dock.close(Panel::Threads));
        assert!(dock.is_empty());
    }

    /// A layout written while the dock had tabs: each half's front tab is
    /// the panel it shows, its other tabs are homed in it; written again,
    /// the bottom half's homed panels are kept and the top's are the
    /// default.
    #[test]
    fn a_layout_with_tabs_loads_its_front_tabs_and_homes_the_others() {
        let saved = SavedRight {
            halves: [
                SavedHalf {
                    panels: vec![SavedPanel::Threads, SavedPanel::Review],
                    active: Some(1),
                },
                SavedHalf {
                    panels: vec![SavedPanel::Pathfinder, SavedPanel::Stack],
                    active: Some(1),
                },
            ],
            split: 0.3,
            shown: true,
            debugger: false,
            from_history: false,
        };
        let mut dock = RightDock::default();
        dock.open(CHAT);
        dock.restore(&saved);
        assert_eq!(dock.halves, [Some(Panel::Review), Some(Panel::Stack)]);
        assert!((dock.split - 0.3).abs() < 1e-6);
        dock.close(Panel::Stack);
        dock.open(Panel::Pathfinder);
        assert_eq!(dock.halves, [Some(Panel::Review), Some(Panel::Pathfinder)]);
        dock.open(Panel::Threads);
        assert_eq!(dock.halves, [Some(Panel::Threads), Some(Panel::Pathfinder)]);

        let written = dock.saved(false).unwrap();
        assert!(!written.shown);
        assert_eq!(
            written.halves,
            [
                SavedHalf {
                    panels: vec![SavedPanel::Threads],
                    active: Some(0),
                },
                SavedHalf {
                    panels: vec![SavedPanel::Pathfinder, SavedPanel::Stack],
                    active: Some(0),
                },
            ]
        );
        // A session's panel shown is not saved: the half is saved closed.
        dock.open(CHAT);
        dock.close(Panel::Pathfinder);
        let written = dock.saved(true).unwrap();
        assert_eq!(written.halves[0].active, None);
        let mut after = RightDock::default();
        after.restore(&written);
        assert!(after.is_empty());
        after.open(Panel::Stack);
        assert_eq!(after.halves, [None, Some(Panel::Stack)]);
    }

    const TOP: [Panel; 3] = [Panel::Variables, Panel::Frames, Panel::Breakpoints];
    const BOTTOM: [Panel; 3] = [Panel::Stack, Panel::Registers, Panel::Modules];

    /// The first session homes the debugger's panels, Variables, Frames
    /// and Breakpoints in the top half and Stack, Registers and Modules in
    /// the bottom one, and shows Variables over Stack in a dock hidden.
    #[test]
    fn the_first_session_homes_the_debuggers_panels() {
        let mut dock = RightDock::default();
        dock.open(Panel::Review);
        assert!(dock.lay_out_debugger(false));
        assert_eq!(dock.halves, [Some(Panel::Variables), Some(Panel::Stack)]);
        for panel in TOP {
            assert_eq!(dock.home(panel), 0);
        }
        for panel in BOTTOM {
            assert_eq!(dock.home(panel), 1);
        }
        dock.open(Panel::Registers);
        assert_eq!(
            dock.halves,
            [Some(Panel::Variables), Some(Panel::Registers)]
        );
    }

    /// In a dock the person is using, a half that shows a panel keeps it;
    /// a closed half shows the debugger's. Laid out once: later sessions
    /// leave the panels where the person left them, also once saved with
    /// every panel closed.
    #[test]
    fn a_session_never_takes_a_half_in_use_and_lays_out_once() {
        let mut dock = RightDock::default();
        dock.open(Panel::Threads);
        assert!(!dock.lay_out_debugger(true));
        assert_eq!(dock.halves, [Some(Panel::Threads), Some(Panel::Stack)]);

        dock.set_home(Panel::Modules, 0);
        dock.close(Panel::Stack);
        assert!(!dock.lay_out_debugger(false));
        assert_eq!(dock.halves, [Some(Panel::Threads), None]);
        assert_eq!(dock.home(Panel::Modules), 0);

        dock.close(Panel::Threads);
        let saved = dock.saved(false).unwrap();
        assert!(saved.debugger);
        let mut after = RightDock::default();
        after.restore(&saved);
        assert!(!after.lay_out_debugger(false));
        assert!(after.is_empty());
        assert_eq!(after.home(Panel::Registers), 1);
        assert_eq!(after.home(Panel::Modules), 0);
    }
}

//! The right dock: the panels beside the code as tabs (Threads, Review,
//! the session's Chat, Conflicts, Refused changes and Your edits, the
//! Origin panel, the Pathfinder, the debugger's Variables, Frames,
//! Registers, Stack, Breakpoints and Modules). One shows at a time, or
//! two stacked: a tab dragged onto the dock's lower part (or
//! Move Below in its menu) makes a half of its own under the first, the
//! divider between them dragged. A panel reopens in the half it was last
//! in. The dock's width drags at its left edge; its › hides it with its
//! panels kept, as View › Right Dock does. Its tabs stay in it (they are
//! panels, not panes); those that do not fit its width are in the » menu
//! at the strip's end, the one shown always on the strip. A tab's menu
//! moves it below (or to the other half), closes it or the others.
//! The panels that restore from the project alone (Threads, Review, the
//! Pathfinder) and the debugger's are saved with the layout, as they were
//! placed; the binary's panels close with it. The debugger's come on the
//! binary's first debugging session, Variables, Frames and Breakpoints
//! over Stack, Registers and Modules, Variables and Stack in front, never
//! in front of a panel the person is using; from then on they stay where
//! the person leaves them.

use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;

use binbun_gui_view::commands::Command;
use binbun_gui_view::layout::TabId;
use binbun_gui_view::layout_file::{SavedHalf, SavedPanel, SavedRight};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Bounds, ClickEvent, Context, Div, MouseButton, MouseDownEvent, Pixels, Point,
    TextRun, Window, div, font, px, relative,
};

use crate::collab::Tab;
use crate::context_menu::OwnItem;
use crate::facts_view::ORIGIN_WIDTH;
use crate::findings_view::Side;
use crate::icons::icon;
use crate::panes::measured;
use crate::pathfinder_view::PATHFINDER_WIDTH;
use crate::tab_drag::{DraggedTab, TabPreview};
use crate::theme::{hsla, with_alpha};
use crate::threads_view::DOCK_WIDTH;
use crate::ui::scale::{ICON_SMALL, space};
use crate::ui::tooltip::Tip;
use crate::workspace::{EdgeDrag, ICON, TAB_PAD, Workspace};

/// The session panels' width, the chat's.
const SESSION_WIDTH: f32 = 320.0;

/// A dock tab's width but its title's (logical): its insets (10 and 4),
/// its icon and the gaps (6 each), its close button (16), its edge (1)
/// and a pixel to spare.
const TAB_FRAME: f32 = 10.0 + ICON + 6.0 + 6.0 + 16.0 + 4.0 + 1.0 + 1.0;

/// A button at the strip's end (the hide button, the overflow's): a
/// small icon button (14) and 6 at each side (logical).
const STRIP_BUTTON: f32 = ICON_SMALL + space::S2 + 2.0 * space::S6;

/// Which of a strip's tabs show, by their `widths`: all, if they fit
/// `room`; else those that fit before the overflow's button (`more`
/// wide), in order, the `active` one among them (in place of those at
/// the end it needs the room of). The others are in the overflow's menu.
fn fitting(widths: &[f32], room: f32, more: f32, active: usize) -> Vec<usize> {
    if widths.iter().sum::<f32>() <= room {
        return (0..widths.len()).collect();
    }
    let room = room - more;
    let width = |i: usize| widths.get(i).copied().unwrap_or(0.0);
    let mut shown = Vec::new();
    let mut used = 0.0;
    for i in 0..widths.len() {
        if used + width(i) > room {
            break;
        }
        used += width(i);
        shown.push(i);
    }
    if active < widths.len() && !shown.contains(&active) {
        while used + width(active) > room {
            let Some(last) = shown.pop() else {
                break;
            };
            used -= width(last);
        }
        shown.push(active);
    }
    shown
}

/// The debugger's panels as its first session lays them out: the top
/// half's, then the bottom's, the first of each in front.
const DEBUGGER_HALVES: [[Panel; 3]; 2] = [
    [Panel::Variables, Panel::Frames, Panel::Breakpoints],
    [Panel::Stack, Panel::Registers, Panel::Modules],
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
    /// Its tab's title.
    fn title(self) -> &'static str {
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

    /// Its tab's icon.
    fn icon(self) -> IconName {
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

/// One half of the dock: its panels in order and the one shown.
#[derive(Debug, Default)]
struct Half {
    panels: Vec<Panel>,
    active: usize,
}

/// The dock's panels: a top half and, stacked under it, a bottom half
/// (none while empty; a bottom half left alone rises), the top's share of
/// the height while stacked, and the panels last put in the bottom half.
#[derive(Debug)]
pub struct RightDock {
    halves: [Half; 2],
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
            halves: [Half::default(), Half::default()],
            split: 0.5,
            below: HashSet::new(),
            debugger: false,
            bounds: Rc::default(),
        }
    }
}

impl RightDock {
    /// Whether no panel is open.
    pub fn is_empty(&self) -> bool {
        self.halves.iter().all(|half| half.panels.is_empty())
    }

    /// Where panel `panel` is: its half and its index there.
    fn place(&self, panel: Panel) -> Option<(usize, usize)> {
        self.halves
            .iter()
            .enumerate()
            .find_map(|(h, half)| Some((h, half.panels.iter().position(|&p| p == panel)?)))
    }

    /// Whether panel `panel` is open (shown or not).
    pub fn is_open(&self, panel: Panel) -> bool {
        self.place(panel).is_some()
    }

    /// Whether panel `panel` is the one its half shows.
    pub fn shows(&self, panel: Panel) -> bool {
        self.place(panel)
            .is_some_and(|(h, i)| self.halves.get(h).is_some_and(|half| half.active == i))
    }

    /// Whether panel `panel` is in the lowest half (its bottom the dock's).
    pub fn lowest(&self, panel: Panel) -> bool {
        self.place(panel)
            .is_some_and(|(h, _)| h == 1 || !self.stacked())
    }

    /// Whether two halves are shown, stacked.
    pub fn stacked(&self) -> bool {
        self.halves.iter().all(|half| !half.panels.is_empty())
    }

    /// Opens panel `panel`, or brings its tab forward: a new one at the
    /// end of the half it was last in (the bottom one only beside a top).
    pub fn open(&mut self, panel: Panel) {
        if let Some((h, i)) = self.place(panel) {
            self.activate(h, i);
            return;
        }
        let home = self.home(panel);
        if let Some(half) = self.halves.get_mut(home) {
            half.panels.push(panel);
            half.active = half.panels.len() - 1;
        }
    }

    /// The half panel `panel` opens in: the one it was last in (the
    /// bottom one only beside a top).
    fn home(&self, panel: Panel) -> usize {
        let top_empty = self
            .halves
            .first()
            .is_none_or(|half| half.panels.is_empty());
        usize::from(self.below.contains(&panel) && !top_empty)
    }

    /// Closes panel `panel` (the tab on its left shown, if it was);
    /// whether it was open.
    pub fn close(&mut self, panel: Panel) -> bool {
        let Some((h, i)) = self.place(panel) else {
            return false;
        };
        self.take(h, i);
        self.settle();
        true
    }

    /// The debugger's panels on the binary's first debugging session:
    /// Variables, Frames and Breakpoints in the top half over Stack,
    /// Registers and Modules in the bottom one (after the panels there),
    /// those already open left where they are. Variables and Stack come
    /// in front, but never of a panel the person is using: in a dock
    /// shown (`shown`), a half that had panels keeps its front. Once only:
    /// later sessions leave the panels where the person left them.
    /// Whether the dock is to be shown.
    pub fn lay_out_debugger(&mut self, shown: bool) -> bool {
        if std::mem::replace(&mut self.debugger, true) {
            return false;
        }
        let in_use = self
            .halves
            .each_ref()
            .map(|half| shown && !half.panels.is_empty());
        for (h, panels) in DEBUGGER_HALVES.iter().enumerate() {
            for &panel in panels {
                if self.is_open(panel) {
                    continue;
                }
                if let Some(half) = self.halves.get_mut(h) {
                    half.panels.push(panel);
                }
                if h == 1 {
                    self.below.insert(panel);
                }
            }
        }
        for (h, panels) in DEBUGGER_HALVES.iter().enumerate() {
            if in_use.get(h).copied().unwrap_or(true) {
                continue;
            }
            if let Some((at, i)) = panels.first().and_then(|&front| self.place(front)) {
                self.activate(at, i);
            }
        }
        self.settle();
        !shown
    }

    /// Moves panel `panel` into half `to` before its tab `at` (at the end
    /// past them), shown there; it reopens there.
    pub fn move_to(&mut self, panel: Panel, to: usize, at: usize) {
        let Some((h, i)) = self.place(panel) else {
            return;
        };
        let to = to.min(1);
        let at = if h == to && at > i { at - 1 } else { at };
        self.take(h, i);
        if let Some(half) = self.halves.get_mut(to) {
            let at = at.min(half.panels.len());
            half.panels.insert(at, panel);
            half.active = at;
        }
        if to == 1 {
            self.below.insert(panel);
        } else {
            self.below.remove(&panel);
        }
        self.settle();
    }

    /// Half `half` shows its tab `index`.
    pub fn activate(&mut self, half: usize, index: usize) {
        if let Some(half) = self.halves.get_mut(half)
            && index < half.panels.len()
        {
            half.active = index;
        }
    }

    /// Each half shown: its index, its panels, its active one.
    fn shown_halves(&self) -> impl Iterator<Item = (usize, &[Panel], usize)> {
        self.halves
            .iter()
            .enumerate()
            .filter(|(_, half)| !half.panels.is_empty())
            .map(|(h, half)| (h, half.panels.as_slice(), half.active))
    }

    /// The widest of the open panels' widths (logical), so that switching
    /// tabs does not move the dock's edge.
    fn width(&self) -> Option<f32> {
        self.halves
            .iter()
            .flat_map(|half| half.panels.iter().map(|p| p.width()))
            .reduce(f32::max)
    }

    /// Takes tab `index` out of half `half`, the one on its left shown if
    /// it was.
    fn take(&mut self, half: usize, index: usize) {
        let Some(half) = self.halves.get_mut(half) else {
            return;
        };
        if index >= half.panels.len() {
            return;
        }
        half.panels.remove(index);
        if index <= half.active {
            half.active = half.active.saturating_sub(1);
        }
        half.active = half.active.min(half.panels.len().saturating_sub(1));
    }

    /// A bottom half left alone rises to the top (its panels no longer
    /// below).
    fn settle(&mut self) {
        let [top, bottom] = &mut self.halves;
        if top.panels.is_empty() && !bottom.panels.is_empty() {
            std::mem::swap(top, bottom);
            for panel in &top.panels {
                self.below.remove(panel);
            }
        }
    }

    /// The dock as saved, `shown` or not: its panels that are saved, each
    /// half's front one (the nearest saved one on its left, if it is not
    /// saved); `None` without any.
    pub fn saved(&self, shown: bool) -> Option<SavedRight> {
        let halves = self.halves.each_ref().map(|half| {
            let panels: Vec<SavedPanel> = half.panels.iter().filter_map(|p| p.saved()).collect();
            let before = half
                .panels
                .iter()
                .take(half.active + 1)
                .filter(|p| p.saved().is_some())
                .count();
            SavedHalf {
                panels,
                active: before.saturating_sub(1),
            }
        });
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

    /// The panels of `saved` put back in their halves after those open
    /// (a session's), its front ones in front, its share taken; the
    /// debugger's panels not laid out again if they were.
    fn restore(&mut self, saved: &SavedRight) {
        self.split = saved.split.clamp(0.2, 0.8);
        self.debugger = saved.debugger;
        for (h, half) in saved.halves.iter().enumerate() {
            for panel in half.panels.iter().copied().map(Panel::restored) {
                if self.is_open(panel) {
                    continue;
                }
                if h == 1 {
                    self.below.insert(panel);
                }
                if let Some(to) = self.halves.get_mut(h) {
                    to.panels.push(panel);
                }
            }
            let front = half.panels.get(half.active).copied().map(Panel::restored);
            if let Some((h, i)) = front.and_then(|panel| self.place(panel)) {
                self.activate(h, i);
            }
        }
        self.settle();
    }
}

/// A panel's tab being dragged.
#[derive(Clone, Debug)]
pub struct DraggedPanel {
    panel: Panel,
}

impl Workspace {
    /// Whether panel `panel` is on screen: the dock shown, its tab the one
    /// its half shows.
    pub fn panel_shown(&self, panel: Panel) -> bool {
        self.right_sidebar && self.right_dock.shows(panel)
    }

    /// Opens panel `panel` in the right dock (its tab brought forward if
    /// it is open), the dock shown.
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

    /// The saved panels opened again with the binary's layout, each where
    /// it was; the dock shown if it was, or if it already shows a panel.
    /// The History panel of an older layout opens the Review on its
    /// changes.
    pub fn restore_right_dock(&mut self, saved: &SavedRight) {
        let showing = self.right_sidebar && !self.right_dock.is_empty();
        if saved.from_history {
            self.review.side = Side::Changes;
        }
        self.right_dock.restore(saved);
        for half in &saved.halves {
            for &panel in &half.panels {
                self.panel_opened(Panel::restored(panel));
            }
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

    /// Closes panel `panel`; the dock hidden with its last.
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

    /// Panel `panel` closed if it is shown, else opened (its command).
    pub fn toggle_panel(&mut self, panel: Panel) {
        if self.panel_shown(panel) {
            self.close_panel(panel);
        } else {
            self.open_panel(panel);
        }
    }

    /// View › Right Dock: the dock shown or hidden, its panels kept; with
    /// none, the threads opened (a binary open).
    pub fn toggle_right_dock(&mut self) {
        if !self.right_dock.is_empty() {
            self.right_sidebar = !self.right_sidebar;
        } else if self.session.is_some() {
            self.open_panel(Panel::Threads);
        }
    }

    /// The right dock, if shown: each half's tabs over its panel, the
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
        let shown: Vec<(usize, Panel)> = self
            .right_dock
            .shown_halves()
            .filter_map(|(h, panels, active)| Some((h, *panels.get(active)?)))
            .collect();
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
        for (h, panel) in shown {
            let share = match (stacked, h) {
                (false, _) => 1.0,
                (true, 0) => split,
                (true, _) => 1.0 - split,
            };
            let body = self.panel_body(panel, window, cx);
            let strip = self.dock_strip(h, width, window, cx);
            let half = div()
                .relative()
                .flex()
                .flex_col()
                .flex_1()
                .flex_grow(share)
                .min_h_0()
                .when(h > 0, |d| d.border_t_1().border_color(hsla(theme.border)))
                .child(strip)
                .child(div().flex_1().min_h_0().flex().flex_col().child(body))
                .when(h > 0, |d| d.child(Self::dock_divider(cx)));
            column = column.child(half);
        }
        // A panel's tab dragged onto the lower part stacks it below.
        if !stacked && cx.has_active_drag() {
            column = column.child(
                div()
                    .id("dock-stack")
                    .absolute()
                    .left_0()
                    .right_0()
                    .bottom_0()
                    .h(relative(0.45))
                    .drag_over::<DraggedPanel>(move |style, _, _, _| {
                        style
                            .bg(hsla(with_alpha(theme.accent, 0x33)))
                            .border_2()
                            .border_color(hsla(theme.accent))
                    })
                    .on_drop(cx.listener(|this, d: &DraggedPanel, _, cx| {
                        this.right_dock.move_to(d.panel, 1, 0);
                        cx.notify();
                    })),
            );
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

    /// Half `half`'s tabs in a dock `width` wide (logical): each its
    /// panel's icon (the chat's and the threads' unread dot on it while
    /// another tab shows), title and close button, dragged along the bar,
    /// to the other half or below; a right-click's menu moves it between
    /// the halves or closes it or the others. Those that do not fit are in
    /// the » menu after them. The top's ends with the dock's hide button.
    #[expect(clippy::too_many_lines, reason = "each tab's parts, then the bar's")]
    fn dock_strip(
        &self,
        half: usize,
        width: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let Some((_, panels, active)) = self.right_dock.shown_halves().find(|(h, ..)| *h == half)
        else {
            return div().into_any_element();
        };
        let count = panels.len();
        let (scale, text) = (self.settings.ui_scale, self.settings.ui_font_size);
        // Each tab's width, its title measured in the UI font.
        let run = |len| TextRun {
            len,
            font: font(self.settings.ui_font.clone()),
            color: hsla(theme.text),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let widths: Vec<f32> = panels
            .iter()
            .map(|panel| {
                let title = panel.title();
                let line = window.text_system().shape_line(
                    title.into(),
                    px(text * scale),
                    &[run(title.len())],
                    None,
                );
                f32::from(line.width) / scale + TAB_FRAME
            })
            .collect();
        let ends = if half == 0 { STRIP_BUTTON } else { 0.0 };
        let shown = fitting(&widths, width - ends, STRIP_BUTTON, active);
        let hidden: Vec<Panel> = panels
            .iter()
            .enumerate()
            .filter(|(i, _)| !shown.contains(i))
            .map(|(_, &panel)| panel)
            .collect();
        // As a pane's bar: each part paints the bar's colour itself, a
        // pixel on top centring what is in it.
        let edge = |d: Div| {
            d.h_full()
                .pt(px(1.0))
                .bg(hsla(theme.tab_bar))
                .border_b_1()
                .border_color(hsla(theme.border))
        };
        let mut tabs = div()
            .id(("dock-tabs", half))
            .flex()
            .flex_initial()
            .h_full()
            .min_w_0()
            .overflow_hidden();
        // The chat's and the threads' unread dot.
        let dot_of = |panel: Panel| match panel {
            Panel::Session(Tab::Chat) => self.collab.unread.dot(),
            Panel::Threads => self.threads.unread.dot(),
            Panel::Review
            | Panel::Session(_)
            | Panel::Origin
            | Panel::Pathfinder
            | Panel::Frames
            | Panel::Variables
            | Panel::Registers
            | Panel::Stack
            | Panel::Breakpoints
            | Panel::Modules => None,
        };
        for index in shown {
            let Some(&panel) = panels.get(index) else {
                continue;
            };
            let on = index == active;
            let group = format!("dock-tab-{half}-{index}");
            let dot = dot_of(panel).filter(|_| !on).map(|dot| {
                self.notification_dot(dot)
                    .top(self.z(-3.0))
                    .right(self.z(-4.0))
            });
            tabs = tabs.child(
                div()
                    .id(("dock-tab", half * 100 + index))
                    .group(group.clone())
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(self.z(6.0))
                    .h_full()
                    .pl(self.z(10.0))
                    .pr(self.z(4.0))
                    .relative()
                    .border_r_1()
                    .border_color(hsla(theme.border))
                    .when(on, |d| d.bg(hsla(theme.panel)))
                    .when(!on, |d| {
                        d.bg(hsla(theme.tab_bar)).child(
                            div()
                                .absolute()
                                .left_0()
                                .right_0()
                                .bottom_0()
                                .h(px(1.0))
                                .bg(hsla(theme.border)),
                        )
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.open_panel(panel);
                        cx.notify();
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                            this.panel_menu(panel, half, e.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .on_drag(DraggedPanel { panel }, move |dragged, _, _, cx| {
                        let panel = dragged.panel;
                        cx.new(|_| TabPreview {
                            tab: DraggedTab {
                                tab: TabId(u64::MAX),
                                label: panel.title().to_owned(),
                                icon: panel.icon(),
                            },
                            theme,
                            scale,
                            text,
                        })
                    })
                    .drag_over::<DraggedPanel>(move |style, _, _, _| {
                        style.bg(hsla(theme.element_selected))
                    })
                    .on_drop(cx.listener(move |this, d: &DraggedPanel, _, cx| {
                        this.right_dock.move_to(d.panel, half, index);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .relative()
                            .flex()
                            .child(icon(panel.icon(), self.z(ICON), hsla(theme.text_muted)))
                            .children(dot),
                    )
                    .child(
                        div()
                            .whitespace_nowrap()
                            .text_color(hsla(if on { theme.text } else { theme.text_muted }))
                            .child(panel.title()),
                    )
                    .child(
                        div()
                            .id(("dock-close", half * 100 + index))
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(self.z(16.0))
                            .rounded(self.z(3.0))
                            .when(!on, |d| d.invisible().group_hover(group, Styled::visible))
                            .hover(|s| s.bg(hsla(theme.element_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.close_panel(panel);
                                cx.notify();
                            }))
                            .child(icon(IconName::X, self.z(12.0), hsla(theme.text_muted))),
                    ),
            );
        }
        // The bar past the tabs: a tab dropped there goes last.
        let rest = edge(div())
            .flex_1()
            .min_w_0()
            .drag_over::<DraggedPanel>(move |style, _, _, _| style.bg(hsla(theme.element_selected)))
            .on_drop(cx.listener(move |this, d: &DraggedPanel, _, cx| {
                this.right_dock.move_to(d.panel, half, count);
                cx.notify();
            }));
        // The tabs that do not fit: », their menu (the dot of one of
        // theirs on it).
        let more = (!hidden.is_empty()).then(|| {
            let opener = format!("dock-more-{half}");
            let open = self.menu_opened_by(&opener);
            let dot = hidden
                .iter()
                .find_map(|&panel| dot_of(panel))
                .map(|dot| self.notification_dot(dot));
            edge(div())
                .flex()
                .flex_none()
                .items_center()
                .relative()
                .px(self.z(space::S6))
                .child(
                    self.ui()
                        .icon_button(("dock-more", half), IconName::ChevronsRight)
                        .small()
                        .selected(open)
                        .build()
                        .tip(
                            open,
                            self.ui()
                                .tooltip(format!("{} More Panels", hidden.len()), None),
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                                window.prevent_default();
                                cx.stop_propagation();
                                let items = hidden
                                    .iter()
                                    .map(|&panel| OwnItem {
                                        icon: Some(panel.icon().path()),
                                        ..OwnItem::new(panel.title(), move |this, _, cx| {
                                            this.open_panel(panel);
                                            cx.notify();
                                        })
                                    })
                                    .collect();
                                this.toggle_own_menu(opener.clone(), e.position, items, window, cx);
                            }),
                        ),
                )
                .children(dot)
        });
        // Beside the », 6 from it (its own inset), not twice that.
        let after_more = more.is_some();
        let hide = (half == 0).then(|| {
            edge(div())
                .flex()
                .flex_none()
                .items_center()
                .px(self.z(space::S6))
                .when(after_more, Styled::pl_0)
                .rounded_tr(self.island_corner())
                .child(
                    self.ui()
                        .icon_button("dock-hide", IconName::ChevronRight)
                        .small()
                        .keeps_focus()
                        .build()
                        .tooltip(self.key_tooltip("Hide Right Dock", Command::ToggleRightSidebar))
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.run(Command::ToggleRightSidebar, window, cx);
                        })),
                )
        });
        div()
            .flex()
            .flex_none()
            .h(self.bar(TAB_PAD))
            .bg(hsla(theme.under(theme.tab_bar)))
            .when(half == 0, |d| d.rounded_t(self.island_corner()))
            .child(tabs)
            .child(rest)
            .children(more)
            .children(hide)
            .into_any_element()
    }

    /// A panel tab's menu: Move Below (a lone half: stacks it under), or
    /// Move to Other Half (two halves); Close, and Close Other Panels
    /// (every other panel of the dock).
    fn panel_menu(
        &mut self,
        panel: Panel,
        half: usize,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut items = Vec::new();
        let to = usize::from(half == 0);
        let others: Vec<Panel> = self
            .right_dock
            .halves
            .iter()
            .flat_map(|h| h.panels.iter().copied())
            .filter(|&p| p != panel)
            .collect();
        if self.right_dock.stacked() {
            items.push(OwnItem {
                icon: Some(IconName::Rows2.path()),
                ..OwnItem::new("Move to Other Half", move |this, _, cx| {
                    this.right_dock.move_to(panel, to, usize::MAX);
                    cx.notify();
                })
            });
        } else {
            // A lone panel has nothing to stack under.
            items.push(OwnItem {
                enabled: !others.is_empty(),
                icon: Some(IconName::ArrowDown.path()),
                ..OwnItem::new("Move Below", move |this, _, cx| {
                    this.right_dock.move_to(panel, 1, usize::MAX);
                    cx.notify();
                })
            });
        }
        items.push(OwnItem::separator());
        items.push(OwnItem {
            icon: Some(IconName::X.path()),
            ..OwnItem::new("Close", move |this, _, cx| {
                this.close_panel(panel);
                cx.notify();
            })
        });
        items.push(OwnItem {
            enabled: !others.is_empty(),
            ..OwnItem::new("Close Other Panels", move |this, _, cx| {
                for &other in &others {
                    this.close_panel(other);
                }
                cx.notify();
            })
        });
        self.toggle_own_menu("dock-panel", at, items, window, cx);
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
    use binbun_gui_view::layout_file::SavedPanel;

    use super::{Panel, RightDock, fitting};
    use crate::collab::Tab;

    /// Tabs that fit all show; past the room, those that fit before the
    /// overflow's button, the active one always among them in order, in
    /// place of the last ones it needs the room of.
    #[test]
    fn tabs_past_the_room_overflow_but_the_active_one_shows() {
        let widths = [100.0, 90.0, 110.0, 80.0];
        assert_eq!(fitting(&widths, 380.0, 30.0, 3), [0, 1, 2, 3]);
        // 379 less the button: the first three fit, not the fourth.
        assert_eq!(fitting(&widths, 379.0, 30.0, 0), [0, 1, 2]);
        assert_eq!(fitting(&widths, 320.0, 30.0, 1), [0, 1]);
        // The active one past them takes the place of the last.
        assert_eq!(fitting(&widths, 320.0, 30.0, 3), [0, 1, 3]);
        assert_eq!(fitting(&widths, 250.0, 30.0, 2), [0, 2]);
        // Too narrow for it beside any: alone.
        assert_eq!(fitting(&widths, 100.0, 30.0, 2), [2]);
    }

    fn halves(dock: &RightDock) -> Vec<(Vec<Panel>, usize)> {
        dock.halves
            .iter()
            .map(|half| (half.panels.clone(), half.active))
            .collect()
    }

    const CHAT: Panel = Panel::Session(Tab::Chat);

    /// Panels open as tabs of the top half, the one opened or brought
    /// forward shown; a closed one's left neighbour is shown after it.
    #[test]
    fn panels_open_as_tabs_and_close_to_their_left() {
        let mut dock = RightDock::default();
        assert!(dock.is_empty());
        dock.open(Panel::Threads);
        dock.open(CHAT);
        dock.open(Panel::Pathfinder);
        assert!(dock.shows(Panel::Pathfinder) && !dock.shows(Panel::Threads));
        dock.open(Panel::Threads);
        assert!(dock.shows(Panel::Threads));
        dock.open(CHAT);
        assert!(dock.close(CHAT));
        assert!(dock.shows(Panel::Threads));
        assert!(!dock.close(Panel::Origin));
        assert_eq!(
            halves(&dock)[0],
            (vec![Panel::Threads, Panel::Pathfinder], 0)
        );
        assert!(!dock.stacked());
    }

    /// The saved panels come back in their halves with the front ones in
    /// front; one not saved in front leaves its saved neighbour on the
    /// left in front, and panels already open stay before them.
    #[test]
    fn saved_panels_come_back_where_they_were() {
        let mut dock = RightDock::default();
        assert_eq!(dock.saved(true), None);
        dock.open(Panel::Threads);
        dock.open(CHAT);
        dock.open(Panel::Pathfinder);
        dock.open(Panel::Origin);
        dock.open(Panel::Review);
        dock.move_to(Panel::Review, 1, 0);
        dock.open(CHAT);
        dock.split = 0.3;
        let saved = dock.saved(false).unwrap();
        assert!(!saved.shown);
        let names = |h: usize| (saved.halves[h].panels.clone(), saved.halves[h].active);
        assert_eq!(
            names(0),
            (vec![SavedPanel::Threads, SavedPanel::Pathfinder], 0)
        );
        assert_eq!(names(1), (vec![SavedPanel::Review], 0));

        let mut after = RightDock::default();
        after.open(CHAT);
        after.restore(&saved);
        assert_eq!(
            halves(&after),
            vec![
                (vec![CHAT, Panel::Threads, Panel::Pathfinder], 1),
                (vec![Panel::Review], 0),
            ]
        );
        assert!((after.split - 0.3).abs() < 1e-6);
        // Review reopens below.
        after.close(Panel::Review);
        after.open(Panel::Review);
        assert!(after.stacked());
    }

    /// A panel moved below stacks a half of its own, reopens there while
    /// a top half is beside it, and a bottom half left alone rises.
    #[test]
    fn a_panel_moved_below_stacks_and_reopens_there() {
        let mut dock = RightDock::default();
        dock.open(Panel::Threads);
        dock.open(CHAT);
        dock.move_to(CHAT, 1, 0);
        assert!(dock.stacked());
        assert!(dock.shows(Panel::Threads) && dock.shows(CHAT));
        assert!(dock.lowest(CHAT) && !dock.lowest(Panel::Threads));
        dock.close(CHAT);
        assert!(!dock.stacked());
        dock.open(CHAT);
        assert_eq!(halves(&dock)[1], (vec![CHAT], 0));
        // The top half closed: the bottom one rises, no longer below.
        dock.close(Panel::Threads);
        assert_eq!(halves(&dock)[0], (vec![CHAT], 0));
        assert!(!dock.stacked());
        dock.open(Panel::Threads);
        dock.close(CHAT);
        dock.open(CHAT);
        assert_eq!(halves(&dock)[0], (vec![Panel::Threads, CHAT], 1));
        // Moved along its own bar.
        dock.move_to(CHAT, 0, 0);
        assert_eq!(halves(&dock)[0], (vec![CHAT, Panel::Threads], 0));
        // A lone panel moved below stays on top.
        dock.close(Panel::Threads);
        dock.move_to(CHAT, 1, 0);
        assert_eq!(halves(&dock)[0], (vec![CHAT], 0));
        assert!(!dock.stacked());
    }

    const TOP: [Panel; 3] = [Panel::Variables, Panel::Frames, Panel::Breakpoints];
    const BOTTOM: [Panel; 3] = [Panel::Stack, Panel::Registers, Panel::Modules];

    /// The first session lays the debugger's panels out in an empty dock:
    /// Variables, Frames and Breakpoints over Stack, Registers and
    /// Modules, Variables and Stack in front, the dock shown.
    #[test]
    fn the_first_session_lays_out_the_debuggers_panels() {
        let mut dock = RightDock::default();
        assert!(dock.lay_out_debugger(false));
        assert_eq!(halves(&dock), vec![(TOP.to_vec(), 0), (BOTTOM.to_vec(), 0)]);
        // A panel closed reopens in its half.
        dock.close(Panel::Registers);
        dock.open(Panel::Registers);
        assert_eq!(
            halves(&dock)[1],
            (vec![Panel::Stack, Panel::Modules, Panel::Registers], 2)
        );
    }

    /// In a dock the person is using, the panel in front stays in front
    /// (the debugger's go behind it); a half it did not have comes with
    /// Stack in front. A hidden dock is not in use: Variables comes in
    /// front there, the dock shown.
    #[test]
    fn a_session_never_takes_the_front_from_a_panel_in_use() {
        let mut dock = RightDock::default();
        dock.open(Panel::Threads);
        dock.open(Panel::Review);
        assert!(!dock.lay_out_debugger(true));
        let mut top = vec![Panel::Threads, Panel::Review];
        top.extend(TOP);
        assert_eq!(halves(&dock), vec![(top, 1), (BOTTOM.to_vec(), 0)]);

        // Both halves in use: both fronts kept.
        let mut stacked = RightDock::default();
        stacked.open(Panel::Threads);
        stacked.open(CHAT);
        stacked.move_to(CHAT, 1, 0);
        assert!(!stacked.lay_out_debugger(true));
        assert!(stacked.shows(Panel::Threads) && stacked.shows(CHAT));
        let mut bottom = vec![CHAT];
        bottom.extend(BOTTOM);
        assert_eq!(halves(&stacked)[1], (bottom, 0));

        let mut hidden = RightDock::default();
        hidden.open(Panel::Review);
        assert!(hidden.lay_out_debugger(false));
        assert!(hidden.shows(Panel::Variables) && hidden.shows(Panel::Stack));
    }

    /// Laid out once: later sessions leave the panels where the person
    /// left them (moved, closed), and a panel open before the first
    /// session stays where it was. The layout saved says so, even with
    /// every panel closed.
    #[test]
    fn later_sessions_leave_the_panels_where_the_person_left_them() {
        let mut dock = RightDock::default();
        dock.open(Panel::Threads);
        dock.open(Panel::Frames);
        dock.move_to(Panel::Frames, 1, 0);
        assert!(!dock.lay_out_debugger(true));
        assert_eq!(
            halves(&dock)[0],
            (
                vec![Panel::Threads, Panel::Variables, Panel::Breakpoints],
                0
            )
        );
        assert_eq!(halves(&dock)[1].0[0], Panel::Frames);

        dock.close(Panel::Breakpoints);
        dock.move_to(Panel::Modules, 0, 0);
        let before = halves(&dock);
        assert!(!dock.lay_out_debugger(false));
        assert_eq!(halves(&dock), before);

        // Saved and restored with every panel closed: not again.
        for panel in TOP.into_iter().chain(BOTTOM).chain([Panel::Threads]) {
            dock.close(panel);
        }
        let saved = dock.saved(false).unwrap();
        assert!(saved.debugger);
        let mut after = RightDock::default();
        after.restore(&saved);
        assert!(!after.lay_out_debugger(false));
        assert!(after.is_empty());
    }
}

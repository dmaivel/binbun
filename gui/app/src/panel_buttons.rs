//! The right dock's panel buttons, at the status bar's right end as
//! Zed's: one for each panel that applies, in groups (the conversation,
//! the changes, the questions, the debugger's) parted by a 1x16 line. A
//! panel shown has its icon in the accent on the selected fill. A click
//! shows the panel in its home half (the dock shown, in place of the
//! panel the half showed); on the panel shown, it closes that half (the
//! last one hides the dock). A right click chooses the panel's home half.
//! Conflicts, Refused and Your edits carry their count in its meaning's
//! colour while there are any, and apply then even outside a session;
//! Chat and Threads are the conversation's notification places: their
//! dot (red for a mention not seen, else the accent for what is unread),
//! and a click goes to the newest mention (or, for Threads, thread with
//! news) before it shows the panel.

use binbun_gui_view::collab::count_text;
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::sharing::pending_text;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, ClickEvent, Context, MouseButton, MouseDownEvent, Window, div, px};

use crate::collab::Tab;
use crate::context_menu::{Beside, OwnItem};
use crate::icons::icon;
use crate::right_dock::Panel;
use crate::theme::hsla;
use crate::ui::scale::{ICON, ICON_BUTTON, RADIUS, space};
use crate::ui::tooltip::Tip;
use crate::workspace::Workspace;

/// The buttons' groups, in order.
const GROUPS: [&[Panel]; 4] = [
    &[Panel::Threads, Panel::Session(Tab::Chat)],
    &[
        Panel::Review,
        Panel::Session(Tab::Conflicts),
        Panel::Session(Tab::Refused),
        Panel::Session(Tab::Local),
    ],
    &[Panel::Origin, Panel::Pathfinder],
    &[
        Panel::Variables,
        Panel::Frames,
        Panel::Breakpoints,
        Panel::Stack,
        Panel::Registers,
        Panel::Modules,
    ],
];

/// What the session's lists hold: the status bar's counts.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    /// Conflicts.
    conflicts: usize,
    /// Changes refused.
    refused: usize,
    /// This window's edits not yet shared.
    pending: usize,
    /// This window's edits not in this project.
    apart: usize,
}

/// What a count means: its colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meaning {
    /// Edits left with two values.
    Conflict,
    /// Changes that failed.
    Error,
    /// Edits kept apart.
    Warning,
    /// Edits that wait.
    Muted,
}

impl Counts {
    /// The count panel `panel`'s button carries and its meaning: Your
    /// edits' not in this project while there are any, else those not
    /// yet shared; none while zero.
    fn of(self, panel: Panel) -> Option<(usize, Meaning)> {
        let (n, meaning) = if panel == Panel::Session(Tab::Conflicts) {
            (self.conflicts, Meaning::Conflict)
        } else if panel == Panel::Session(Tab::Refused) {
            (self.refused, Meaning::Error)
        } else if panel == Panel::Session(Tab::Local) && self.apart > 0 {
            (self.apart, Meaning::Warning)
        } else if panel == Panel::Session(Tab::Local) {
            (self.pending, Meaning::Muted)
        } else {
            (0, Meaning::Muted)
        };
        (n > 0).then_some((n, meaning))
    }
}

/// What decides which buttons apply.
#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts, one per group"
)]
struct Applies {
    /// In a shared session: the session's panels.
    shared: bool,
    /// The Origin panel has a value's origins.
    origin: bool,
    /// The Pathfinder has a question (an end set) or is shown.
    pathfinder: bool,
    /// The debugger's panels were laid out (a program ran here).
    debugger: bool,
    /// The session's lists' counts: their panels apply while non-zero.
    counts: Counts,
}

impl Applies {
    /// Whether panel `panel` has a button.
    const fn applies(self, panel: Panel) -> bool {
        let counts = self.counts;
        match panel {
            Panel::Threads | Panel::Review => true,
            Panel::Session(Tab::Chat) => self.shared,
            Panel::Session(Tab::Conflicts) => self.shared || counts.conflicts > 0,
            Panel::Session(Tab::Refused) => self.shared || counts.refused > 0,
            Panel::Session(Tab::Local) => self.shared || counts.pending > 0 || counts.apart > 0,
            Panel::Origin => self.origin,
            Panel::Pathfinder => self.pathfinder,
            Panel::Frames
            | Panel::Variables
            | Panel::Registers
            | Panel::Stack
            | Panel::Breakpoints
            | Panel::Modules => self.debugger,
        }
    }

    /// The groups of the buttons that apply, in order, none empty.
    fn groups(self) -> Vec<Vec<Panel>> {
        GROUPS
            .iter()
            .map(|group| {
                group
                    .iter()
                    .copied()
                    .filter(|&p| self.applies(p))
                    .collect::<Vec<_>>()
            })
            .filter(|group| !group.is_empty())
            .collect()
    }
}

/// Panel `panel`'s command and whether it toggles the panel (else it
/// only shows it).
const fn command(panel: Panel) -> Option<(Command, bool)> {
    match panel {
        Panel::Threads => Some((Command::Threads, true)),
        Panel::Review => Some((Command::Review, true)),
        Panel::Session(Tab::Chat) => Some((Command::SessionPanel, true)),
        Panel::Pathfinder => Some((Command::Pathfinder, true)),
        Panel::Session(Tab::Conflicts) => Some((Command::Conflicts, false)),
        Panel::Variables => Some((Command::Variables, false)),
        Panel::Frames => Some((Command::Frames, false)),
        Panel::Registers => Some((Command::Registers, false)),
        Panel::Stack => Some((Command::Stack, false)),
        Panel::Breakpoints => Some((Command::Breakpoints, false)),
        Panel::Modules => Some((Command::Modules, false)),
        Panel::Session(Tab::Refused | Tab::Local) | Panel::Origin => None,
    }
}

impl Workspace {
    /// What decides which buttons apply, as of now.
    fn applies(&self) -> Applies {
        let question = &self.calls.pathfinder.question;
        Applies {
            shared: self.collab.live(),
            origin: self.facts.origin.is_some(),
            pathfinder: question.from.is_some()
                || question.to.is_some()
                || self.right_dock.shows(Panel::Pathfinder),
            debugger: self.right_dock.debugger_laid_out(),
            counts: Counts {
                conflicts: self.session.as_ref().map_or(0, |s| s.conflicts().len()),
                refused: self.refused().len(),
                pending: self.collab.local.pending.len(),
                apart: self.collab.local.apart.len(),
            },
        }
    }

    /// Panel `panel`'s tooltip, `shown` or not: its name (Hide and its
    /// name while shown), what its count counts, and its command's keys
    /// where the command does what a click does.
    pub(crate) fn panel_tooltip(&self, panel: Panel, shown: bool) -> (String, Option<String>) {
        let title = panel.title();
        let local = &self.collab.local;
        let said = if panel == Panel::Session(Tab::Local) {
            [
                pending_text(local.pending.len()),
                (!local.apart.is_empty()).then(|| {
                    count_text(
                        local.apart.len(),
                        "edit not in this project",
                        "edits not in this project",
                    )
                }),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
        } else {
            match self.applies().counts.of(panel) {
                Some((n, _)) if panel == Panel::Session(Tab::Conflicts) => {
                    count_text(n, "conflict", "conflicts")
                }
                Some((n, _)) => count_text(n, "change refused", "changes refused"),
                None => String::new(),
            }
        };
        let name = if shown {
            format!("Hide {title}")
        } else {
            title.to_owned()
        };
        let text = if said.is_empty() {
            name
        } else {
            format!("{name}: {said}")
        };
        let keys = command(panel)
            .filter(|&(_, toggles)| toggles || !shown)
            .and_then(|(c, _)| commands::key_label(&self.keymap, c));
        (text, keys)
    }

    /// The panel buttons that apply, their groups parted by a line, with
    /// a binary open.
    pub fn panel_buttons(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        if self.session.is_none() {
            return Vec::new();
        }
        let theme = self.theme;
        let ui = self.ui();
        let applies = self.applies();
        let mut out = Vec::new();
        for (g, group) in applies.groups().into_iter().enumerate() {
            if g > 0 {
                out.push(
                    div()
                        .flex_none()
                        .w(px(1.0))
                        .h(self.z(space::S16))
                        .mx(self.z(space::S4))
                        .bg(hsla(theme.border))
                        .into_any_element(),
                );
            }
            for panel in group {
                let shown = self.panel_shown(panel);
                let count = applies.counts.of(panel);
                let colour = |meaning| match meaning {
                    Meaning::Conflict => theme.conflict,
                    Meaning::Error => theme.error,
                    Meaning::Warning => theme.warning,
                    Meaning::Muted => theme.text_muted,
                };
                let glyph = match count {
                    _ if shown => theme.accent,
                    Some((_, meaning)) => colour(meaning),
                    None => theme.text_muted,
                };
                let dot = if panel == Panel::Session(Tab::Chat) {
                    self.collab.unread.dot()
                } else if panel == Panel::Threads {
                    self.threads.unread.dot()
                } else {
                    None
                };
                let opener = format!("panel-button-{}", panel.title());
                let open = self.menu_opened_by(&opener);
                let (tip, keys) = self.panel_tooltip(panel, shown);
                out.push(
                    div()
                        .id(opener.clone())
                        .relative()
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .gap(self.z(space::S4))
                        .h(self.z(ICON_BUTTON))
                        .min_w(self.z(ICON_BUTTON))
                        .when(count.is_some(), |d| d.px(self.z(space::S6)))
                        .rounded(self.z(RADIUS))
                        .cursor_pointer()
                        .when(shown || open, |d| d.bg(hsla(theme.element_selected)))
                        .hover(|s| s.bg(hsla(theme.element_hover)))
                        .tip(open, ui.tooltip(tip, keys))
                        .child(self.menu_trigger(opener.clone()))
                        .on_mouse_down(MouseButton::Left, |_, window, cx| {
                            window.prevent_default();
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.panel_button_click(panel, window, cx);
                            cx.notify();
                        }))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                                this.panel_button_menu(panel, &opener, window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(icon(panel.icon(), self.z(ICON), hsla(glyph)))
                        .children(count.map(|(n, meaning)| {
                            div().text_color(hsla(colour(meaning))).child(n.to_string())
                        }))
                        .children(dot.map(|dot| self.notification_dot(dot)))
                        .into_any_element(),
                );
            }
        }
        out
    }

    /// A click on panel `panel`'s button: the chat goes to the newest
    /// mention not seen, the threads to the thread of the newest mention
    /// or news; otherwise the panel is shown, or its half closed if it
    /// is.
    fn panel_button_click(&mut self, panel: Panel, window: &mut Window, cx: &mut Context<Self>) {
        if panel == Panel::Session(Tab::Chat)
            && let Some(id) = self.collab.unread.newest()
        {
            self.jump_to_chat(id, cx);
        } else if panel == Panel::Threads
            && let Some(thread) = self.threads.unread.newest()
        {
            self.open_thread(thread, window, cx);
        } else {
            self.toggle_panel(panel);
        }
    }

    /// Panel `panel`'s button's menu, over the status bar: its home half,
    /// Top Half or Bottom Half (checked).
    fn panel_button_menu(
        &mut self,
        panel: Panel,
        opener: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let home = self.right_dock.home(panel);
        let items = [(0, "Top Half"), (1, "Bottom Half")]
            .into_iter()
            .map(|(half, label)| OwnItem {
                checked: home == half,
                ..OwnItem::new(label, move |this, _, cx| {
                    this.set_panel_home(panel, half);
                    cx.notify();
                })
            })
            .collect();
        self.toggle_menu_beside(opener.to_owned(), Beside::OverStatusBar, items, window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::{Applies, Counts, Meaning, Panel};
    use crate::collab::Tab;

    const CONFLICTS: Panel = Panel::Session(Tab::Conflicts);
    const REFUSED: Panel = Panel::Session(Tab::Refused);
    const LOCAL: Panel = Panel::Session(Tab::Local);

    const DEBUGGER: [Panel; 6] = [
        Panel::Variables,
        Panel::Frames,
        Panel::Breakpoints,
        Panel::Stack,
        Panel::Registers,
        Panel::Modules,
    ];

    /// Threads and Review always; the session's panels in a shared
    /// session, and Conflicts, Refused and Your edits outside one while
    /// they hold something; Origin and Pathfinder once they have
    /// something; the debugger's once laid out; groups left empty are not
    /// drawn (no line for them).
    #[test]
    fn the_buttons_that_apply_in_their_groups() {
        assert_eq!(
            Applies::default().groups(),
            [vec![Panel::Threads], vec![Panel::Review]]
        );
        let shared = Applies {
            shared: true,
            ..Applies::default()
        };
        assert_eq!(
            shared.groups(),
            [
                vec![Panel::Threads, Panel::Session(Tab::Chat)],
                vec![Panel::Review, CONFLICTS, REFUSED, LOCAL],
            ]
        );
        // Left with a conflict and edits kept apart after the session.
        let left = Applies {
            counts: Counts {
                conflicts: 1,
                apart: 2,
                ..Counts::default()
            },
            pathfinder: true,
            debugger: true,
            ..Applies::default()
        };
        assert_eq!(
            left.groups(),
            [
                vec![Panel::Threads],
                vec![Panel::Review, CONFLICTS, LOCAL],
                vec![Panel::Pathfinder],
                DEBUGGER.to_vec(),
            ]
        );
        let origin = Applies {
            origin: true,
            counts: Counts {
                refused: 1,
                ..Counts::default()
            },
            ..Applies::default()
        };
        assert_eq!(
            origin.groups(),
            [
                vec![Panel::Threads],
                vec![Panel::Review, REFUSED],
                vec![Panel::Origin],
            ]
        );
    }

    /// Each list's button carries its count in its meaning while non-zero;
    /// Your edits the edits not in this project while there are any, else
    /// those not yet shared.
    #[test]
    fn a_button_carries_its_count_in_its_meaning() {
        let counts = Counts {
            conflicts: 3,
            refused: 0,
            pending: 4,
            apart: 0,
        };
        assert_eq!(counts.of(CONFLICTS), Some((3, Meaning::Conflict)));
        assert_eq!(counts.of(REFUSED), None);
        assert_eq!(counts.of(LOCAL), Some((4, Meaning::Muted)));
        assert_eq!(counts.of(Panel::Threads), None);
        let apart = Counts { apart: 2, ..counts };
        assert_eq!(apart.of(LOCAL), Some((2, Meaning::Warning)));
        let none = Counts::default();
        assert_eq!(none.of(LOCAL), None);
    }
}

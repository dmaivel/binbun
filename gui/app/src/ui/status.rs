//! A status: a meaning that keeps its colour in every theme and
//! its own shape, so it never rests on colour alone. A
//! finding's status, a check that agreed, a conflict, a warning, each
//! drawn as its icon in its colour, alone or before its word.
//!
//! A dot marks what is new where an icon is too much: unread (the
//! accent: it asks to be looked at), a mention (the error's red), someone
//! online (the success's green); ringed in its surface's colour where it
//! sits on a button's or an avatar's corner.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, Svg, div};

use super::Ui;
use super::scale::{DOT, RING, space};
use crate::icons::icon;
use crate::theme::{Theme, hsla};

/// What a dot marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    /// Something unread.
    Unread,
    /// A mention of this person.
    Mention,
    /// Someone online.
    Online,
}

/// What a status means. Each has one colour role and one shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Open, to be looked at: information (blue).
    Open,
    /// Done, confirmed (green).
    Success,
    /// A check that agreed: reviewed (its own green).
    Agreed,
    /// Rejected, refused, failed (red).
    Error,
    /// Stale, view-only, kept apart (amber).
    Warning,
    /// Conflicting edits.
    Conflict,
    /// Closed, settled: no longer asks anything (muted).
    Closed,
}

impl Status {
    /// Every status.
    pub const ALL: [Self; 7] = [
        Self::Open,
        Self::Success,
        Self::Agreed,
        Self::Error,
        Self::Warning,
        Self::Conflict,
        Self::Closed,
    ];

    /// Its colour in `theme`: its meaning's role.
    pub const fn color(self, theme: &Theme) -> u32 {
        match self {
            Self::Open => theme.info,
            Self::Success => theme.success,
            Self::Agreed => theme.agreed,
            Self::Error => theme.error,
            Self::Warning => theme.warning,
            Self::Conflict => theme.conflict,
            Self::Closed => theme.text_muted,
        }
    }

    /// Its shape: a circle marked by what it means.
    pub const fn icon(self) -> IconName {
        match self {
            Self::Open => IconName::CircleDot,
            Self::Success | Self::Agreed => IconName::CircleCheck,
            Self::Error => IconName::CircleX,
            Self::Warning => IconName::CircleAlert,
            Self::Conflict => IconName::GitMergeConflict,
            Self::Closed => IconName::CircleMinus,
        }
    }
}

impl Ui {
    /// `status`'s icon in its colour, `size` square (`ICON` in a row's
    /// lead, `ICON_SMALL` in a meta line).
    pub fn status_icon(self, status: Status, size: f32) -> Svg {
        icon(status.icon(), self.z(size), hsla(status.color(self.theme)))
    }

    /// `dot` ringed in `surface`'s colour (none: on a row, unringed).
    pub fn dot(self, dot: Dot, surface: Option<u32>) -> Div {
        let color = match dot {
            Dot::Unread => self.theme.accent,
            Dot::Mention => self.theme.error,
            Dot::Online => self.theme.success,
        };
        div()
            .flex_none()
            .size(self.z(DOT))
            .rounded_full()
            .bg(hsla(color))
            .when_some(surface, |d, surface| {
                d.border(self.z(RING)).border_color(hsla(surface))
            })
    }

    /// `status`'s icon and `word` in its colour, as a property says it.
    pub fn status_label(self, status: Status, size: f32, word: &str) -> Div {
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S4))
            .text_color(hsla(status.color(self.theme)))
            .child(self.status_icon(status, size))
            .child(word.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::Status;
    use crate::theme::derive::Meaning;
    use crate::theme::{contrast, solid};
    use crate::ui::tests::every_theme;

    /// The meaning `status` is drawn in, if any (closed is grey).
    const fn meaning(status: Status) -> Option<Meaning> {
        match status {
            Status::Open => Some(Meaning::Blue),
            Status::Success | Status::Agreed => Some(Meaning::Green),
            Status::Error => Some(Meaning::Red),
            Status::Warning | Status::Conflict => Some(Meaning::Amber),
            Status::Closed => None,
        }
    }

    #[test]
    fn a_status_is_its_meanings_colour_and_reads_in_every_theme() {
        let mut found = Vec::new();
        for (name, t) in every_theme() {
            for status in Status::ALL {
                let c = solid(status.color(t));
                let holds = [Meaning::Red, Meaning::Amber, Meaning::Green, Meaning::Blue]
                    .into_iter()
                    .filter(|m| m.holds(c))
                    .collect::<Vec<_>>();
                let wanted: Vec<Meaning> = meaning(status).into_iter().collect();
                if holds != wanted {
                    found.push(format!("{name}: {status:?} is {holds:?}, not {wanted:?}"));
                }
                for ground in [t.panel, t.editor, t.elevated] {
                    let ratio = contrast(c, solid(ground));
                    if ratio < 3.0 {
                        found.push(format!(
                            "{name}: {status:?} at {ratio:.2}:1 on {ground:08x}"
                        ));
                    }
                }
            }
        }
        assert!(found.is_empty(), "{}", found.join("\n"));
    }

    #[test]
    fn statuses_of_different_meanings_differ_in_shape() {
        // Two share a shape only if they mean the same (Success and Agreed
        // are both a check that held): the rest are told apart without
        // their colour.
        for a in Status::ALL {
            for b in Status::ALL {
                if a != b && a.icon() == b.icon() {
                    assert_eq!(meaning(a), meaning(b), "{a:?} and {b:?} share a shape");
                }
            }
        }
    }
}

//! binbun's own components: the controls, rows, cards and floating
//! surfaces every panel draws with, on binbun's scales
//! ([`scale`]) and the theme's roles. A surface builds from these and
//! never sizes, rounds or colours one of them itself.
//!
//! Each takes a [`Ui`] (the theme and the zoom) and returns GPUI's own
//! element, so a caller adds what only it knows (its click, its tooltip)
//! the way it would on any `div`.

pub mod avatar;
pub mod breakpoint;
pub mod button;
pub mod card;
pub mod code_frame;
pub mod code_mark;
pub mod composer;
pub mod empty_state;
pub mod field;
pub mod filter_field;
pub mod gallery;
pub mod key_label;
pub mod list_row;
pub mod menu;
pub mod popover;
pub mod radio;
pub mod scale;
pub mod section_header;
pub mod status;
pub mod stepper;
pub mod switch;
pub mod tag;
pub mod tooltip;
pub mod tree_row;
pub mod value;

use gpui_kit::{Pixels, px};

use crate::theme::Theme;
use crate::workspace::Workspace;

/// What every component draws with: the window's theme and its zoom.
#[derive(Clone, Copy, Debug)]
pub struct Ui {
    /// The theme's roles.
    pub theme: &'static Theme,
    /// The window's zoom (`ui_scale`).
    scale: f32,
}

impl Ui {
    /// `v` logical pixels (a [`scale`] constant) at the window's zoom.
    pub fn z(self, v: f32) -> Pixels {
        px(v * self.scale)
    }

    /// The components at `by` times the window's zoom (a graph's zoom).
    pub fn scaled(self, by: f32) -> Self {
        Self {
            scale: self.scale * by,
            ..self
        }
    }
}

impl Workspace {
    /// The components' theme and zoom, as this window has them.
    pub fn ui(&self) -> Ui {
        Ui {
            theme: self.theme,
            scale: self.settings.ui_scale,
        }
    }
}

#[cfg(test)]
pub mod tests {
    use crate::theme::{Theme, Themes};

    /// Every bundled theme by name, as the window draws it.
    pub fn every_theme() -> Vec<(String, &'static Theme)> {
        let themes = Themes::new(None);
        themes
            .list()
            .into_iter()
            .map(|listed| {
                let theme = themes.load(&listed.name, listed.dark).theme;
                (listed.name, theme)
            })
            .collect()
    }
}

//! Toggles and the rows that hold them.
//!
//! - A switch turns a setting on or off at once: 28 by 16, its knob 12,
//!   the accent's track when on (GPUI Kit's, in the theme's switch
//!   colours: `Theme::switch_off`).
//! - A checkbox picks items for an action still to come (the edits a
//!   revert takes): drawn as an icon, the muted text's square, the
//!   accent's checked square.
//! - A setting's row: its label (and description under it) at the left,
//!   its control at the right; a gap between a section's rows, never a
//!   line.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{
    CONTROL_INSET, ICON, RADIUS, SETTING_ROW, SETTING_ROW_TWO, SMALL, SMALL_LINE, space,
};
use crate::icons::icon;
use crate::theme::hsla;

/// A switch, `on` or not, for its caller's click.
pub fn switch(id: impl Into<ElementId>, on: bool) -> Switch {
    Switch::new(id).checked(on).small()
}

impl Ui {
    /// A checkbox, `on` or not, for its caller's click.
    pub fn checkbox(self, id: impl Into<ElementId>, on: bool) -> Stateful<Div> {
        let theme = self.theme;
        div().id(id).flex().flex_none().cursor_pointer().child(icon(
            if on {
                IconName::SquareCheck
            } else {
                IconName::Square
            },
            self.z(ICON),
            hsla(if on { theme.accent } else { theme.text_muted }),
        ))
    }

    /// A setting's row: `label` over `description` (if any) at the left,
    /// `control` at the right.
    pub fn setting_row(
        self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        description: Option<SharedString>,
        control: impl IntoElement,
    ) -> Stateful<Div> {
        let muted = self.theme.text_muted;
        self.described_row(id, label, description.map(|d| (d, muted)), control)
    }

    /// A setting's row whose value is refused: `label` over `error` (why,
    /// in the error's colour, where the description goes), `control` at
    /// the right.
    pub fn setting_row_refused(
        self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        error: SharedString,
        control: impl IntoElement,
    ) -> Stateful<Div> {
        let red = self.theme.error;
        self.described_row(id, label, Some((error, red)), control)
    }

    /// A setting's row, its description in its colour.
    fn described_row(
        self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        description: Option<(SharedString, u32)>,
        control: impl IntoElement,
    ) -> Stateful<Div> {
        let theme = self.theme;
        let height = if description.is_some() {
            SETTING_ROW_TWO
        } else {
            SETTING_ROW
        };
        div()
            .id(id)
            .flex()
            .items_center()
            .justify_between()
            .gap(self.z(space::S16))
            .min_h(self.z(height))
            .px(self.z(space::S8))
            // Its control 6 or more from the row's top and bottom, a
            // description wrapped past one line too.
            .py(self.z(CONTROL_INSET))
            .rounded(self.z(RADIUS))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(label.into()),
                    )
                    .children(description.map(|(d, color)| {
                        div()
                            .text_size(self.z(SMALL))
                            .line_height(self.z(SMALL_LINE))
                            .text_color(hsla(color))
                            .child(d)
                    })),
            )
            .child(div().flex_none().child(control))
    }
}

//! Radios and the rows that hold them: one of a few exclusive choices,
//! each a row of its own (its icon, its title and description, the radio
//! at its right), where a segmented control would have no room to say
//! what each choice means. The radio is drawn as an icon, as the
//! checkbox: the muted text's circle, the accent's dotted circle when
//! chosen (its edge its only cue: at least 3:1, as the checkbox's).

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, SharedString, Stateful, div};

use super::Ui;
use super::scale::{
    ICON, ICON_GAP, RADIUS, ROW_INSIDE, SETTING_ROW_TWO, SMALL, SMALL_LINE, STACK_GAP,
};
use crate::icons::icon;
use crate::theme::hsla;

impl Ui {
    /// A radio, chosen (`on`) or not.
    pub fn radio(self, on: bool) -> Div {
        let theme = self.theme;
        div().flex().flex_none().child(icon(
            if on {
                IconName::CircleDot
            } else {
                IconName::Circle
            },
            self.z(ICON),
            hsla(if on { theme.accent } else { theme.text_muted }),
        ))
    }

    /// A choice's row: `glyph`, `title` over `description`, its radio
    /// (`on`) at the right; the hovered fill under the pointer. Its
    /// caller's click chooses it.
    pub fn radio_row(
        self,
        id: impl Into<ElementId>,
        glyph: IconName,
        title: impl Into<SharedString>,
        description: impl Into<SharedString>,
        on: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(self.z(ICON_GAP))
            .min_h(self.z(SETTING_ROW_TWO))
            .px(self.z(ROW_INSIDE))
            .rounded(self.z(RADIUS))
            .cursor_pointer()
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .child(icon(glyph, self.z(ICON), hsla(theme.text_muted)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap(self.z(STACK_GAP))
                    .child(title.into())
                    .child(
                        div()
                            .text_size(self.z(SMALL))
                            .line_height(self.z(SMALL_LINE))
                            .text_color(hsla(theme.text_muted))
                            .child(description.into()),
                    ),
            )
            .child(self.radio(on))
    }
}

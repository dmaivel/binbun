//! A form's text field (a name, a ticket, an identity card): GPUI Kit's
//! input, borderless, in the editor's fill and the panes' edge, the
//! focus ring while it has the keys; a control's height, its text at the
//! row's inset.

use gpui_kit::component::Sizable as _;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::prelude::*;
use gpui_kit::{App, Div, Entity, Focusable as _, Window, div};

use super::Ui;
use super::scale::{ICON_BUTTON, RADIUS, space};
use crate::theme::{hsla, solid};

impl Ui {
    /// A field holding `input`, its focus ring drawn while `window` gives
    /// it the keys. Its width is its caller's (`flex_1`, `w`).
    pub fn field(self, input: &Entity<InputState>, window: &Window, cx: &App) -> Div {
        let theme = self.theme;
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        div()
            .flex()
            .items_center()
            .min_w_0()
            .h(self.z(ICON_BUTTON))
            .px(self.z(space::S4))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(if focused {
                theme.border_focused
            } else {
                theme.border_control
            }))
            .bg(hsla(solid(theme.editor)))
            .child(Input::new(input).appearance(false).small())
    }
}

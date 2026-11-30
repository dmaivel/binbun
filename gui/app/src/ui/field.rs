//! A form's text field (a name, a ticket, an identity card): GPUI Kit's
//! input, borderless, in the editor's fill and the panes' edge, the
//! focus ring while it has the keys; a control's height, its text at the
//! row's inset. And a button that looks like a search field (the command
//! center).

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::prelude::*;
use gpui_kit::{App, Div, ElementId, Entity, Focusable as _, SharedString, Stateful, Window, div};

use super::Ui;
use super::scale::{ICON, ICON_BUTTON, ICON_GAP, RADIUS, space};
use crate::icons::icon;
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

    /// A button that opens a search, looking like a field: the search icon
    /// and `label` centred (cut with an ellipsis), in the muted text, on
    /// the control fill in the panes' edge; the hovered fill and the text
    /// under the pointer. Its width is its caller's.
    pub fn search_button(
        self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .items_center()
            .justify_center()
            .gap(self.z(ICON_GAP))
            .min_w_0()
            .h(self.z(ICON_BUTTON))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(theme.border_control))
            .bg(hsla(theme.element))
            .text_color(hsla(theme.text_muted))
            .cursor_pointer()
            .hover(|s| s.bg(hsla(theme.element_hover)).text_color(hsla(theme.text)))
            .child(icon(IconName::Search, self.z(ICON), hsla(theme.text_muted)))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(label.into()),
            )
    }
}

//! A panel's message box (a thread's reply, a finding's comment, the
//! chat): pinned under the panel, its text growing a line at a time, its
//! buttons (icon buttons kept off the focus: `Button::keeps_focus`, send
//! lit once there is something to send) at the right of the text's last
//! line, the `@` completion over it. The placeholder is its only label.

use gpui_kit::base::Textarea;
use gpui_kit::component::input::TextareaState;
use gpui_kit::prelude::*;
use gpui_kit::{Div, Entity, Stateful, div};

use super::Ui;
use super::scale::{INSET, space};
use crate::theme::{hsla, solid};

impl Ui {
    /// The message box of `input`, `buttons` at its right, `completion`
    /// over it.
    pub fn composer(
        self,
        input: &Entity<TextareaState>,
        completion: Option<Div>,
        buttons: impl IntoIterator<Item = Stateful<Div>>,
    ) -> Div {
        let theme = self.theme;
        let field = div().flex_1().min_w_0().child(Textarea::new(input));
        div()
            .flex_none()
            .border_t_1()
            .border_color(hsla(theme.border))
            .bg(hsla(solid(theme.editor)))
            .px(self.z(INSET))
            .py(self.z(space::S6))
            .children(completion)
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(self.z(space::S2))
                    .child(field.pb(self.z(space::S2)))
                    .children(buttons),
            )
    }
}

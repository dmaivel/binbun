//! A panel's message box (a thread's reply, a finding's comment, the
//! chat): a field framed as one (the editor's fill, the control's edge,
//! the focus ring while it has the keys, radius 6), its text growing a
//! line at a time, its tools (`@`, a location) at the left of its footer
//! and its send at the right after the key that sends; pinned under the
//! panel, or in place (a thread being started, under the line it is
//! about). Its buttons are icon buttons kept off the focus
//! (`Button::keeps_focus`), send lit once there is something to send. The
//! placeholder is its only label.
//!
//! The `@` completion is a menu over it ([`Ui::completion_menu`]): who may
//! be meant, each by their avatar, name and what they are (`agent ·
//! online`), the one Enter takes on the selected fill.

use gpui_kit::base::Textarea;
use gpui_kit::component::input::TextareaState;
use gpui_kit::prelude::*;
use gpui_kit::{Div, Entity, MouseButton, SharedString, Stateful, div};

use super::Ui;
use super::scale::{
    AVATAR_GAP, INSET, MENU_ITEM, RADIUS, RADIUS_CARD, RADIUS_ELEVATED, ROW_INSIDE, SMALL, space,
};
use crate::theme::{hsla, solid};

/// A message box being built ([`Ui::composer`]).
#[must_use = "a composer is drawn by `build`"]
pub struct Composer {
    ui: Ui,
    input: Entity<TextareaState>,
    focused: bool,
    pinned: bool,
    completion: Option<Div>,
    tools: Vec<Stateful<Div>>,
    send: Option<(Stateful<Div>, SharedString)>,
}

impl std::fmt::Debug for Composer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Composer")
            .field("focused", &self.focused)
            .field("pinned", &self.pinned)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// The message box of `input`, pinned under its panel;
    /// [`Composer::build`] draws it.
    pub fn composer(self, input: &Entity<TextareaState>) -> Composer {
        Composer {
            ui: self,
            input: input.clone(),
            focused: false,
            pinned: true,
            completion: None,
            tools: Vec::new(),
            send: None,
        }
    }

    /// The `@` completion's menu: `rows` ([`Ui::completion_row`]) on the
    /// elevated surface.
    pub fn completion_menu(self, rows: impl IntoIterator<Item = Stateful<Div>>) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_col()
            .p(self.z(space::S4))
            .bg(hsla(solid(theme.elevated)))
            .border_1()
            .border_color(hsla(theme.border))
            .rounded(self.z(RADIUS_ELEVATED))
            .shadow(theme.card_shadow())
            .occlude()
            .children(rows)
    }

    /// One of the completion's rows: `avatar` (drawn at
    /// [`super::scale::face::POST`]), `name`, `meta` at its right; on the selected fill
    /// if it is the one Enter takes. A press takes it (its caller's
    /// click) and leaves the focus in the box.
    pub fn completion_row(
        self,
        id: impl Into<gpui_kit::ElementId>,
        avatar: Div,
        name: impl Into<SharedString>,
        meta: impl Into<SharedString>,
        selected: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        let meta: SharedString = meta.into();
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(self.z(AVATAR_GAP))
            .h(self.z(MENU_ITEM))
            .px(self.z(ROW_INSIDE))
            .rounded(self.z(RADIUS))
            .cursor_pointer()
            .when(selected, |d| d.bg(hsla(theme.element_selected)))
            .when(!selected, |d| d.hover(|s| s.bg(hsla(theme.element_hover))))
            .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
            .child(avatar.flex_none())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(name.into()),
            )
            .when(!meta.is_empty(), |d| {
                d.child(
                    div()
                        .flex_none()
                        .text_size(self.z(SMALL))
                        .text_color(hsla(theme.text_placeholder))
                        .child(meta),
                )
            })
    }
}

impl Composer {
    /// Its field has the keys: the focus ring.
    pub const fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    /// In place in its panel's content (a thread being started) rather
    /// than pinned under it.
    pub const fn in_place(mut self) -> Self {
        self.pinned = false;
        self
    }

    /// The `@` completion over it, if open ([`Ui::completion_menu`]).
    pub fn completion(mut self, completion: Option<Div>) -> Self {
        self.completion = completion;
        self
    }

    /// A tool at its footer's left (`@`, a location): an icon button.
    pub fn tool(mut self, tool: Stateful<Div>) -> Self {
        self.tools.push(tool);
        self
    }

    /// Its send button, at its footer's right after `keys` (what sends).
    pub fn send(mut self, send: Stateful<Div>, keys: impl Into<SharedString>) -> Self {
        self.send = Some((send, keys.into()));
        self
    }

    /// The box.
    pub fn build(self) -> Div {
        let Self {
            ui,
            input,
            focused,
            pinned,
            completion,
            tools,
            send,
        } = self;
        let theme = ui.theme;
        let field = input.clone();
        let frame = div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S4))
            // Its buttons 6 from its edges; its text 2 further in.
            .p(ui.z(space::S6))
            .rounded(ui.z(RADIUS_CARD))
            .border_1()
            .border_color(hsla(if focused {
                theme.border_focused
            } else {
                theme.border_control
            }))
            .bg(hsla(solid(theme.editor)))
            .cursor_text()
            // A press on the frame around the text puts the caret in it.
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                field.update(cx, |s, cx| s.focus(window, cx));
            })
            .child(
                div()
                    .min_w_0()
                    .px(ui.z(space::S2))
                    .child(Textarea::new(&input)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S6))
                    .children(tools)
                    .child(div().flex_1())
                    .children(send.map(|(send, keys)| {
                        div()
                            .flex()
                            .items_center()
                            .gap(ui.z(space::S6))
                            .child(ui.key_label(keys))
                            .child(send)
                    })),
            );
        let inset = if pinned { INSET } else { 0.0 };
        div()
            .relative()
            .flex_none()
            .when(pinned, |d| {
                // The panel's inset on every side.
                d.p(ui.z(INSET)).bg(hsla(theme.panel))
            })
            .child(frame)
            .children(completion.map(|menu| {
                div()
                    .absolute()
                    .bottom_full()
                    .left(ui.z(inset))
                    .right(ui.z(inset))
                    .pb(ui.z(space::S4))
                    .child(menu)
            }))
    }
}

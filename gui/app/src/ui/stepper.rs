//! A number's stepper: its value in a field (typed in: the caller's
//! input), and − and + stepping it, framed as one field (the editor's
//! fill, the control's edge, the focus ring while its field has the
//! keys). A step past the number's bound is off: the placeholder's icon,
//! no hover, no pointer.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, App, ClickEvent, Div, ElementId, MouseButton, Stateful, Window, div};

use super::Ui;
use super::scale::{ICON_BUTTON, ICON_SMALL, RADIUS, space};
use crate::icons::icon;
use crate::theme::{hsla, solid};

/// What a step's click runs.
type Step = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// The field's width (logical): a zoom's `0.85`, a delay's `5000`.
const FIELD: f32 = 44.0;

/// A step's square, inside the field's edge.
const STEP: f32 = 16.0;

/// A stepper being built ([`Ui::stepper`]).
#[must_use = "a stepper is drawn by `build`"]
pub struct Stepper {
    ui: Ui,
    id: ElementId,
    field: AnyElement,
    focused: bool,
    down: Option<Step>,
    up: Option<Step>,
}

impl std::fmt::Debug for Stepper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stepper")
            .field("id", &self.id)
            .field("focused", &self.focused)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// A stepper holding `field` (the number's input, its text at the
    /// right); [`Stepper::build`] draws it.
    pub fn stepper(self, id: impl Into<ElementId>, field: impl IntoElement) -> Stepper {
        Stepper {
            ui: self,
            id: id.into(),
            field: field.into_any_element(),
            focused: false,
            down: None,
            up: None,
        }
    }
}

impl Stepper {
    /// Its field has the keys: the focus ring.
    pub const fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    /// What − runs; none: the number is at its least, − is off.
    pub fn on_down(
        mut self,
        step: Option<impl Fn(&ClickEvent, &mut Window, &mut App) + 'static>,
    ) -> Self {
        self.down = step.map(|s| Box::new(s) as Step);
        self
    }

    /// What + runs; none: the number is at its most, + is off.
    pub fn on_up(
        mut self,
        step: Option<impl Fn(&ClickEvent, &mut Window, &mut App) + 'static>,
    ) -> Self {
        self.up = step.map(|s| Box::new(s) as Step);
        self
    }

    /// The stepper, for its caller's wheel and keys.
    pub fn build(self) -> Stateful<Div> {
        let Self {
            ui,
            id,
            field,
            focused,
            down,
            up,
        } = self;
        let theme = ui.theme;
        let step = |id: &'static str, glyph: IconName, run: Option<Step>| {
            let on = run.is_some();
            div()
                .id(id)
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(ui.z(STEP))
                .rounded(ui.z(RADIUS))
                // A step leaves the keys where they are (its field's).
                .on_mouse_down(MouseButton::Left, |_, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                })
                .child(icon(
                    glyph,
                    ui.z(ICON_SMALL),
                    hsla(if on {
                        theme.text_muted
                    } else {
                        theme.text_placeholder
                    }),
                ))
                .when_some(run, |d, run| {
                    d.cursor_pointer()
                        .hover(|s| s.bg(hsla(theme.element_hover)))
                        .on_click(move |e, window, cx| run(e, window, cx))
                })
        };
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(ui.z(space::S2))
            .h(ui.z(ICON_BUTTON))
            .pl(ui.z(space::S4))
            .pr(ui.z(space::S2))
            .rounded(ui.z(RADIUS))
            .border_1()
            .border_color(hsla(if focused {
                theme.border_focused
            } else {
                theme.border_control
            }))
            .bg(hsla(solid(theme.editor)))
            .child(div().w(ui.z(FIELD)).min_w_0().child(field))
            .child(step("down", IconName::Minus, down))
            .child(step("up", IconName::Plus, up))
    }
}

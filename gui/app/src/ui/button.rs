//! Buttons, by family: what each kind is for, how it
//! looks at rest (a fill a step off its surface, or the accent's: a
//! control looks like one before the pointer reaches it, its label says
//! what it is, and its edge is as quiet as the panes'), and disabled (a
//! faint edge or none, no fill, the placeholder's text, no hover, no
//! pointer).
//!
//! - [`Kind::Primary`]: the one action a dialog or form is for.
//! - [`Kind::Secondary`]: every other action in dialogs, forms and cards.
//! - [`Kind::Ghost`]: toolbars, rows and headers, an icon (and a label)
//!   with no edge where the row or bar is the hit area; lit while what it
//!   toggles is on ([`Button::selected`]).
//! - [`Kind::Danger`]: what destroys: a solid red fill and white text, as
//!   macOS's and Windows' destructive buttons.
//! - Choices ([`Ui::segmented`]): exclusive choices joined in one edge.
//! - Links ([`Ui::link`]): navigation in text.
//! - Dropdowns ([`Ui::dropdown`]): a label and a chevron opening a menu.
//!   Among a filter bar's controls, borderless; as a form's value (a
//!   font, a theme), framed as a field ([`Ui::dropdown_field`]).

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, MouseButton, SharedString, Stateful, div};

use super::Ui;
use super::scale::{CONTROL, ICON, ICON_BUTTON, ICON_SMALL, RADIUS, SMALL, space};
use crate::icons::icon;
use crate::theme::{ON_DANGER, hsla, solid};

/// A button's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The accent's fill, its label on it.
    Primary,
    /// The resting fill (`--element`), the panes' edge, a text label.
    Secondary,
    /// No edge: an icon (and a label) in the muted text.
    Ghost,
    /// The danger's red fill ([`crate::theme::Theme::danger`]), white text
    /// and icon ([`ON_DANGER`]).
    Danger,
}

/// How strongly a primary button shows under the pointer.
const PRIMARY_HOVER: f32 = 0.85;

/// A small icon button's square ([`Button::small`]).
const SMALL_SQUARE: f32 = ICON_SMALL + space::S2;

/// A button being built ([`Ui::button`]).
#[derive(Debug)]
#[must_use = "a button is drawn by `build`"]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a button's independent states, not a state machine"
)]
pub struct Button {
    ui: Ui,
    id: ElementId,
    kind: Kind,
    icon: Option<IconName>,
    label: Option<SharedString>,
    selected: bool,
    lit: bool,
    enabled: bool,
    keeps_focus: bool,
    tall: bool,
    small: bool,
}

impl Ui {
    /// A button of `kind`; [`Button::build`] draws it.
    pub fn button(self, id: impl Into<ElementId>, kind: Kind) -> Button {
        Button {
            ui: self,
            id: id.into(),
            kind,
            icon: None,
            label: None,
            selected: false,
            lit: false,
            enabled: true,
            keeps_focus: false,
            tall: false,
            small: false,
        }
    }

    /// A ghost button of `glyph` alone, the icon button's square.
    pub fn icon_button(self, id: impl Into<ElementId>, glyph: IconName) -> Button {
        self.button(id, Kind::Ghost).icon(glyph)
    }

    /// One choice of a [`Ui::segmented`] control: `label`, then `count` in
    /// the placeholder's colour; the chosen one (`on`) in the selected
    /// fill and the text, the others muted on the resting fill.
    pub fn segment(
        self,
        id: impl Into<ElementId>,
        label: &str,
        count: Option<usize>,
        on: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_1()
            .items_center()
            .justify_center()
            .gap(self.z(space::S4))
            .h_full()
            .px(self.z(space::S8))
            .whitespace_nowrap()
            .cursor_pointer()
            .text_color(hsla(if on { theme.text } else { theme.text_muted }))
            .when(on, |d| d.bg(hsla(theme.element_selected)))
            .when(!on, |d| {
                d.bg(hsla(theme.element))
                    .hover(|s| s.bg(hsla(theme.element_hover)))
            })
            .child(label.to_owned())
            .children(count.map(|n| {
                div()
                    .text_size(self.z(SMALL))
                    .text_color(hsla(theme.text_placeholder))
                    .child(n.to_string())
            }))
    }

    /// Exclusive choices ([`Ui::segment`]) joined in one edge, the
    /// panes'.
    pub fn segmented(self, segments: impl IntoIterator<Item = Stateful<Div>>) -> Div {
        div()
            .flex()
            .flex_none()
            .h(self.z(CONTROL))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(self.theme.border_control))
            .overflow_hidden()
            .children(segments)
    }

    /// A segmented control the icon button's height, to sit beside icon
    /// buttons in a bar at one inset from its edges.
    pub fn segmented_tall(self, segments: impl IntoIterator<Item = Stateful<Div>>) -> Div {
        self.segmented(segments).h(self.z(ICON_BUTTON))
    }

    /// `text` as a link: the accent's text, underlined under the pointer.
    pub fn link(self, id: impl Into<ElementId>, text: impl Into<SharedString>) -> Stateful<Div> {
        div()
            .id(id)
            .text_color(hsla(self.theme.text_accent))
            .cursor_pointer()
            .hover(Styled::underline)
            .child(text.into())
    }

    /// A dropdown: `label` and a chevron on the resting fill, lit while
    /// its menu is `open`.
    pub fn dropdown(self, id: impl Into<ElementId>, label: &str, open: bool) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S2))
            .h(self.z(CONTROL))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .whitespace_nowrap()
            .cursor_pointer()
            .bg(hsla(if open {
                theme.element_selected
            } else {
                theme.element
            }))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .child(label.to_owned())
            .child(icon(
                IconName::ChevronDown,
                self.z(ICON_SMALL),
                hsla(theme.text_muted),
            ))
    }

    /// A dropdown framed as a form's field: the editor's fill, the panes'
    /// edge (the focus ring's while its menu is `open`), its value and the
    /// chevron at the field's ends.
    pub fn dropdown_field(
        self,
        id: impl Into<ElementId>,
        value: &str,
        open: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(self.z(space::S6))
            .h(self.z(ICON_BUTTON))
            .px(self.z(space::S6))
            .rounded(self.z(RADIUS))
            .border_1()
            .border_color(hsla(if open {
                theme.border_focused
            } else {
                theme.border_control
            }))
            .bg(hsla(solid(theme.editor)))
            .whitespace_nowrap()
            .cursor_pointer()
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(value.to_owned()),
            )
            .child(icon(
                IconName::ChevronDown,
                self.z(ICON_SMALL),
                hsla(theme.text_muted),
            ))
    }
}

impl Button {
    /// Its icon, before its label.
    pub const fn icon(mut self, glyph: IconName) -> Self {
        self.icon = Some(glyph);
        self
    }

    /// Its label (none: an icon button).
    pub fn label(mut self, label: impl Into<SharedString>) -> Self {
        let label = label.into();
        self.label = (!label.is_empty()).then_some(label);
        self
    }

    /// A ghost button lit: what it toggles is on (the text on the
    /// selected fill).
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// A ghost button's icon in the accent: it is ready to act (a message
    /// typed, its send).
    pub const fn lit(mut self, lit: bool) -> Self {
        self.lit = lit;
        self
    }

    /// Off unless `enabled`: a faint edge or none, the placeholder's text,
    /// no hover, no pointer.
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// A press leaves the focus where it is (a field's own buttons).
    pub const fn keeps_focus(mut self) -> Self {
        self.keeps_focus = true;
        self
    }

    /// A ghost button with a label the icon button's height, to sit beside
    /// icon buttons and dialog buttons at one inset from a bar's edges.
    pub const fn tall(mut self) -> Self {
        self.tall = true;
        self
    }

    /// A ghost icon button 14 square, its icon 12: for a 28 px tab bar,
    /// 6 from each line it sits between.
    pub const fn small(mut self) -> Self {
        self.small = true;
        self
    }

    /// The button, for its caller's click and tooltip.
    pub fn build(self) -> Stateful<Div> {
        let Self {
            ui,
            id,
            kind,
            icon: glyph,
            label,
            selected,
            lit,
            enabled,
            keeps_focus,
            tall,
            small,
        } = self;
        let theme = ui.theme;
        let text = match (enabled, kind) {
            (false, _) => theme.text_placeholder,
            (true, Kind::Primary) => theme.on_accent,
            (true, Kind::Secondary) => theme.text,
            (true, Kind::Danger) => ON_DANGER,
            (true, Kind::Ghost) if selected => theme.text,
            (true, Kind::Ghost) => theme.text_muted,
        };
        let glyph_color = if enabled && lit { theme.accent } else { text };
        let square = kind == Kind::Ghost && label.is_none();
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap(ui.z(space::S4))
            .rounded(ui.z(RADIUS))
            .whitespace_nowrap()
            .text_color(hsla(text))
            .map(|d| match kind {
                Kind::Ghost if square && small => d.size(ui.z(SMALL_SQUARE)),
                Kind::Ghost if square => d.size(ui.z(ICON_BUTTON)),
                Kind::Ghost if tall => d.h(ui.z(ICON_BUTTON)).px(ui.z(space::S6)),
                Kind::Ghost => d.h(ui.z(CONTROL)).px(ui.z(space::S6)),
                Kind::Primary | Kind::Secondary | Kind::Danger => {
                    d.h(ui.z(ICON_BUTTON)).px(ui.z(space::S8)).border_1()
                }
            })
            .map(|d| match (enabled, kind) {
                (false, Kind::Ghost) => d,
                (false, Kind::Primary | Kind::Secondary | Kind::Danger) => {
                    d.border_color(hsla(theme.border_variant))
                }
                (true, Kind::Primary) => d
                    .bg(hsla(theme.accent))
                    .border_color(hsla(theme.accent))
                    .hover(|s| s.opacity(PRIMARY_HOVER)),
                (true, Kind::Secondary) => d
                    .bg(hsla(theme.element))
                    .border_color(hsla(theme.border_control))
                    .hover(|s| s.bg(hsla(theme.element_hover))),
                (true, Kind::Danger) => d
                    .bg(hsla(theme.danger))
                    .border_color(hsla(theme.danger))
                    .hover(|s| {
                        s.bg(hsla(theme.danger_hover))
                            .border_color(hsla(theme.danger_hover))
                    }),
                (true, Kind::Ghost) => d
                    .when(selected, |d| d.bg(hsla(theme.element_selected)))
                    .hover(|s| s.bg(hsla(theme.element_hover)).text_color(hsla(theme.text))),
            })
            .when(enabled, Styled::cursor_pointer)
            .when(keeps_focus, |d| {
                d.on_mouse_down(MouseButton::Left, |_, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                })
            })
            .children(glyph.map(|g| {
                let size = if small { ICON_SMALL } else { ICON };
                icon(g, ui.z(size), hsla(glyph_color))
            }))
            .children(label)
    }
}

//! A list's filter field, typed into from its list (the sidebar's map):
//! the search icon, the query (else the placeholder), the caret while the
//! list has the keys and is filtering, and at the right in the
//! placeholder's colour what it says at rest (its keys) or while
//! filtering (how many match). A field at rest: the editor's fill and the
//! control edge; with the caret, the focus ring. It sits in a toolbar at
//! its list's top, a separator under it, the same inset from the
//! toolbar's every edge (`CONTROL_INSET`).
//!
//! A field typed into itself (the settings' search) holds its caller's
//! input instead ([`FilterField::input`]): the focus ring while it has
//! the keys.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, SharedString, div, px};

use super::Ui;
use super::scale::{CONTROL_INSET, ICON, ICON_GAP, RADIUS, ROW, ROW_INSIDE, SMALL};
use crate::icons::icon;
use crate::theme::hsla;

/// A filter field being built ([`Ui::filter_field`]).
#[must_use = "a field is drawn by `build`"]
pub struct FilterField {
    ui: Ui,
    query: SharedString,
    placeholder: SharedString,
    caret: bool,
    end: Option<SharedString>,
    input: Option<AnyElement>,
}

impl std::fmt::Debug for FilterField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterField")
            .field("query", &self.query)
            .field("caret", &self.caret)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// A filter field holding `query`, `placeholder` while it is empty.
    pub fn filter_field(
        self,
        query: impl Into<SharedString>,
        placeholder: impl Into<SharedString>,
    ) -> FilterField {
        FilterField {
            ui: self,
            query: query.into(),
            placeholder: placeholder.into(),
            caret: false,
            end: None,
            input: None,
        }
    }
}

impl FilterField {
    /// It has the caret (its list has the keys and is filtering): the
    /// focus ring.
    pub const fn caret(mut self, caret: bool) -> Self {
        self.caret = caret;
        self
    }

    /// What it says at its right: its keys at rest, how many match while
    /// filtering.
    pub fn end(mut self, end: Option<impl Into<SharedString>>) -> Self {
        self.end = end.map(Into::into);
        self
    }

    /// The field is `input`, typed into itself (its own placeholder and
    /// caret), not the query drawn; [`FilterField::caret`] while it has the
    /// keys.
    pub fn input(mut self, input: impl IntoElement) -> Self {
        self.input = Some(input.into_any_element());
        self
    }

    /// The toolbar holding the field, for its caller's click.
    pub fn build(self) -> Div {
        let Self {
            ui,
            query,
            placeholder,
            caret,
            end,
            input,
        } = self;
        let theme = ui.theme;
        let ring = if caret {
            theme.border_focused
        } else {
            theme.border_control
        };
        let caret = caret.then(|| {
            div()
                .flex_none()
                .w(px(1.0))
                .h(ui.z(ICON))
                .bg(hsla(theme.accent))
        });
        let text = div()
            .flex()
            .flex_1()
            .min_w_0()
            .items_center()
            .overflow_hidden()
            .whitespace_nowrap();
        let text = if let Some(input) = input {
            text.child(div().flex_1().min_w_0().child(input))
        } else if query.is_empty() {
            text.children(caret).child(
                div()
                    .text_color(hsla(theme.text_placeholder))
                    .child(placeholder),
            )
        } else {
            text.child(div().text_color(hsla(theme.text)).child(query))
                .children(caret)
        };
        let field = div()
            .flex()
            .flex_1()
            .min_w_0()
            .items_center()
            .gap(ui.z(ICON_GAP))
            .h(ui.z(ROW))
            .px(ui.z(ROW_INSIDE - 1.0))
            .rounded(ui.z(RADIUS))
            .border_1()
            .border_color(hsla(ring))
            .bg(hsla(theme.editor))
            .child(icon(IconName::Search, ui.z(ICON), hsla(theme.text_muted)))
            .child(text)
            .children(end.map(|end| {
                div()
                    .flex_none()
                    .whitespace_nowrap()
                    .text_size(ui.z(SMALL))
                    .text_color(hsla(theme.text_placeholder))
                    .child(end)
            }));
        div()
            .flex()
            .flex_none()
            .items_center()
            .p(ui.z(CONTROL_INSET))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .child(field)
    }
}

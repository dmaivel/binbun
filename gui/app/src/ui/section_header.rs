//! A section's header: over a part of a list (a day, Open, Resolved) or
//! of a detail (Comments, Activity). Its title small and semibold in the
//! muted text, its count after it in the placeholder's, a chevron before
//! it if the section folds, an action at its right.

use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div, FontWeight, SharedString, div};

use super::Ui;
use super::scale::{HEADER_ABOVE, HEADER_BELOW, ICON_SMALL, ROW_INSIDE, SMALL, space};
use crate::icons::icon;
use crate::theme::hsla;

/// A header being built ([`Ui::section_header`]).
#[must_use = "a header is drawn by `build`"]
pub struct SectionHeader {
    ui: Ui,
    title: SharedString,
    count: Option<usize>,
    open: Option<bool>,
    action: Option<AnyElement>,
    in_list: bool,
}

impl std::fmt::Debug for SectionHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SectionHeader")
            .field("title", &self.title)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl Ui {
    /// The header titled `title`; [`SectionHeader::build`] draws it.
    pub fn section_header(self, title: impl Into<SharedString>) -> SectionHeader {
        SectionHeader {
            ui: self,
            title: title.into(),
            count: None,
            open: None,
            action: None,
            in_list: false,
        }
    }
}

impl SectionHeader {
    /// How many its section holds.
    pub const fn count(mut self, count: usize) -> Self {
        self.count = Some(count);
        self
    }

    /// Its section folds, and is `open` or not: a chevron before it.
    pub const fn folds(mut self, open: bool) -> Self {
        self.open = Some(open);
        self
    }

    /// An action at its right (a ghost button).
    pub fn action(mut self, action: impl IntoElement) -> Self {
        self.action = Some(action.into_any_element());
        self
    }

    /// Over a part of a list: inset as its rows, 12 above and 4 below.
    pub const fn in_list(mut self) -> Self {
        self.in_list = true;
        self
    }

    /// The header.
    pub fn build(self) -> Div {
        let Self {
            ui,
            title,
            count,
            open,
            action,
            in_list,
        } = self;
        let theme = ui.theme;
        div()
            .flex()
            .items_center()
            .gap(ui.z(space::S4))
            .text_size(ui.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .when(in_list, |d| {
                d.px(ui.z(ROW_INSIDE))
                    .pt(ui.z(HEADER_ABOVE))
                    .pb(ui.z(HEADER_BELOW))
            })
            .children(open.map(|open| {
                icon(
                    if open {
                        IconName::ChevronDown
                    } else {
                        IconName::ChevronRight
                    },
                    ui.z(ICON_SMALL),
                    hsla(theme.text_muted),
                )
            }))
            .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
            .children(count.map(|n| {
                div()
                    .text_color(hsla(theme.text_placeholder))
                    .child(n.to_string())
            }))
            .children(action.map(|a| div().ml_auto().child(a)))
    }
}

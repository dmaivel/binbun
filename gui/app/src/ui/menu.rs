//! A menu's items. GPUI Kit's popup menu hosts them (its keys, its
//! submenus, its dismissal, its 1.625 rem rows: 24 px at binbun's 13 px
//! rem); each item is drawn here: the icon slot (14 px, kept empty for
//! alignment in a menu where any item has an icon; none in a menu
//! without), the label, its keys at its right in the key label's
//! colour, and the error's colour for what destroys. A header is the
//! small semibold line in the placeholder's colour over a group, from the
//! icon slot's edge. Disabled and checked are the menu's own; separators
//! are its `separator`.

use gpui_kit::component::Icon;
use gpui_kit::component::menu::PopupMenuItem;
use gpui_kit::prelude::*;
use gpui_kit::{Div, FontWeight, SharedString, div};

use super::Ui;
use super::scale::{ICON, MENU_ITEM, SMALL, space};
use crate::theme::hsla;

/// GPUI Kit's gap between an item's icon slot and its content (rems):
/// with the slot's own margin ([`SLOT_MARGIN`]), an icon's 6 to its text.
const SLOT_GAP: f32 = 0.25;

/// The icon slot's right margin, past GPUI Kit's gap.
const SLOT_MARGIN: f32 = space::S2;

impl Ui {
    /// An item titled `label`, `keys` at its right; in the error's colour
    /// if it is `danger`ous (and can run). Its caller sets what it runs.
    pub fn menu_item(
        self,
        label: impl Into<SharedString>,
        keys: Option<String>,
        danger: bool,
    ) -> PopupMenuItem {
        let label = label.into();
        PopupMenuItem::element(move |_, _| self.menu_row(label.clone(), keys.clone(), danger))
    }

    /// An item's icon in the menu's slot: the asset at `path` in the muted
    /// text (the error's for what is `danger`ous, the placeholder's while
    /// it cannot run, as its label); none, the slot kept empty.
    pub fn menu_icon(self, path: Option<SharedString>, danger: bool, enabled: bool) -> Icon {
        let theme = self.theme;
        let color = if !enabled {
            theme.text_placeholder
        } else if danger {
            theme.error
        } else {
            theme.text_muted
        };
        // GPUI Kit draws a slot's icon at 0.75 rem; at least the icon's
        // size here.
        let size = self.z(ICON);
        path.map_or_else(Icon::empty, |path| Icon::default().path(path))
            .min_w(size)
            .min_h(size)
            .mr(self.z(SLOT_MARGIN))
            .text_color(hsla(color))
    }

    /// A header over a group of items: `label`, small and semibold in the
    /// placeholder's colour, not an item to pick; in a menu with `icons`,
    /// from the icon slot's edge.
    pub fn menu_header(self, label: impl Into<SharedString>, icons: bool) -> PopupMenuItem {
        let label = label.into();
        let theme = self.theme;
        let item = PopupMenuItem::element(move |window, _| {
            let slot = self.z(ICON + SLOT_MARGIN) + window.rem_size() * SLOT_GAP;
            div()
                .when(icons, |d| d.ml(-slot))
                .text_size(self.z(SMALL))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(hsla(theme.text_placeholder))
                .child(label.clone())
        })
        .disabled(true);
        if icons {
            item.icon(self.menu_icon(None, false, true))
        } else {
            item
        }
    }

    /// An item's content: its label, its keys at its right.
    fn menu_row(self, label: SharedString, keys: Option<String>, danger: bool) -> Div {
        div()
            .flex()
            .w_full()
            .min_h(self.z(MENU_ITEM))
            .gap(self.z(space::S12))
            .items_center()
            .justify_between()
            .child(
                div()
                    .when(danger, |d| d.text_color(hsla(self.theme.error)))
                    .child(label),
            )
            .children(keys.map(|keys| self.key_label(keys)))
    }
}

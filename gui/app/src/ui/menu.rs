//! A menu's items. GPUI Kit's popup menu hosts them (its keys, its
//! submenus, its dismissal, its 1.625 rem rows: 24 px at binbun's 13 px
//! rem); each item is drawn here: an icon slot kept for alignment (the
//! menu's), the label, its keys at its right in the key label's colour,
//! and the error's colour for what destroys. Disabled and checked are the
//! menu's own; separators are its `separator`.

use gpui_kit::component::menu::PopupMenuItem;
use gpui_kit::prelude::*;
use gpui_kit::{Div, SharedString, div};

use super::Ui;
use super::scale::{MENU_ITEM, space};
use crate::theme::hsla;

impl Ui {
    /// An item titled `label`, `keys` at its right; in the error's colour
    /// if it is `danger`ous. Its caller sets what it runs.
    pub fn menu_item(
        self,
        label: impl Into<SharedString>,
        keys: Option<String>,
        danger: bool,
    ) -> PopupMenuItem {
        let label = label.into();
        PopupMenuItem::element(move |_, _| self.menu_row(label.clone(), keys.clone(), danger))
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

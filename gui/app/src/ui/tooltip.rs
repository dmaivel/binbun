//! A tooltip: what a control does (or a time in full), and its keys at
//! its right ([`Ui::key_label`]), on GPUI Kit's tooltip surface. Never
//! drawn over the menu or popover its own control opened: the control
//! says whether that is open ([`Tip::tip`]), and while it is, has none.

use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{AnyView, App, SharedString, Window, div};

use super::Ui;
use super::scale::space;

impl Ui {
    /// A tooltip saying `title`, and `keys` at its right if any.
    pub fn tooltip(
        self,
        title: impl Into<SharedString>,
        keys: Option<String>,
    ) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
        let title = title.into();
        move |window, cx| {
            let (title, keys) = (title.clone(), keys.clone());
            Tooltip::element(move |_, _| {
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(space::S12))
                    .child(title.clone())
                    .children(keys.clone().map(|keys| self.key_label(keys)))
            })
            .build(window, cx)
        }
    }
}

/// A control's tooltip, kept off what the control opened.
pub trait Tip: StatefulInteractiveElement + Sized {
    /// `tooltip` while what this control opens is not `open`; none while
    /// it is (the tooltip would cover it).
    fn tip(self, open: bool, tooltip: impl Fn(&mut Window, &mut App) -> AnyView + 'static) -> Self {
        if open { self } else { self.tooltip(tooltip) }
    }
}

impl<E: StatefulInteractiveElement> Tip for E {}

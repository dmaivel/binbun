//! What the registry's popup menus share (the menu bar's, the context
//! menus, the feature map's): its entries as items, its submenus as GPUI
//! Kit's submenus; and a height capped at what the window has room for,
//! the rest scrolled, so no menu runs past the window, however small.
//!
//! An item shows its command's keys as the registry writes them
//! ([`commands::key_label`]): a sequence whole (`Ctrl-K S`), where GPUI
//! Kit's own key hint shows only its first keystroke; a command that
//! destroys is in the error's colour. A menu that shows icons (the
//! context menus) gives each item its command's icon from the registry
//! ([`commands::icon`]), each submenu one too ([`IconOf`]).
//!
//! A menu the window opens itself is framed by it ([`framed`]): the edge
//! of what floats over GPUI Kit's hairline ring. Its submenus are Kit's,
//! ringed by Kit.

use std::rc::Rc;

use binbun_gui_view::commands::{self, Binding, Command, Entry};
use gpui_kit::component::menu::{PopupMenu, PopupMenuItem};
use gpui_kit::component::{Icon, Theme as KitTheme};
use gpui_kit::prelude::*;
use gpui_kit::{App, Context, Div, Entity, Pixels, SharedString, Window, div, px};

use crate::actions::action;
use crate::theme::{Theme, hsla};
use crate::ui::Ui;

/// The gap a menu keeps from the window's edges (logical).
pub const MARGIN: f32 = 8.0;
/// A menu's frame around its items (padding and border, both sides).
const FRAME: f32 = 10.0;
/// The least room a menu is given: a few items, however small the window.
const LEAST: f32 = 80.0;
/// An item's height in rems (GPUI Kit draws 26 px at a 16 px rem; a
/// little more, so a menu that fits is never taken to).
const ROW: f32 = 1.75;
/// A separator's height in rems (8 px at a 16 px rem).
const SEPARATOR: f32 = 0.5;
/// A submenu's least width (logical).
const SUBMENU_WIDTH: f32 = 200.0;

/// `menu` (GPUI Kit's popup) as the window frames a menu it opens:
/// occluding, the edge of what floats ([`Theme::border_elevated`]) drawn
/// in the pixel just outside its fill, over the hairline ring Kit draws
/// there.
pub fn framed(menu: Entity<PopupMenu>, theme: &Theme, cx: &App) -> Div {
    let edge = px(1.0);
    div().relative().occlude().child(menu).child(
        div()
            .absolute()
            .top(-edge)
            .left(-edge)
            .right(-edge)
            .bottom(-edge)
            .border_1()
            .border_color(hsla(theme.border_elevated))
            .rounded(KitTheme::global(cx).radius + edge),
    )
}

/// Makes a command's item.
pub type ItemOf = Rc<dyn Fn(Command) -> PopupMenuItem>;

/// Makes a submenu's icon in a menu that shows icons (of its entry).
pub type IconOf = Rc<dyn Fn(&Entry) -> Icon>;

/// Command `command`'s item ([`Ui::menu_item`]), titled `title`, its keys
/// under `keymap` whole at its right, in the error's colour if it
/// destroys ([`commands::destroys`]) and can run; it runs the command's
/// action, unless not `enabled`.
pub fn command_item(
    title: impl Into<SharedString>,
    command: Command,
    enabled: bool,
    keymap: &[Binding],
    ui: Ui,
) -> PopupMenuItem {
    let danger = enabled && commands::destroys(command);
    ui.menu_item(title, commands::key_label(keymap, command), danger)
        .action(action(command))
        .disabled(!enabled)
}

/// The asset path of the registry's icon `name` (a Lucide icon's,
/// [`commands::icon`]).
pub fn icon_path(name: &str) -> SharedString {
    format!("icons/{name}.svg").into()
}

/// The height a menu's items have below `top` (the window's y of the
/// menu's top edge), the margin and the frame left out.
pub fn room(window: &Window, top: Pixels) -> Pixels {
    (window.viewport_size().height - top - px(MARGIN + FRAME)).max(px(LEAST))
}

/// `m`, holding `entries`, capped at the window's height below `top`
/// (the window's y of its top edge) less the margin, scrolling past it.
/// A menu with room is left as it is: GPUI Kit's scrollable menu scrolls
/// by its padding even when all of it shows.
pub fn capped(m: PopupMenu, entries: &[Entry], window: &Window, top: Pixels) -> PopupMenu {
    let separators = entries.iter().filter(|e| **e == Entry::Separator).count();
    let rows = entries.len() - separators;
    #[expect(clippy::cast_precision_loss, reason = "a menu's entries")]
    let rems = ROW * rows as f32 + SEPARATOR * separators as f32;
    let room = room(window, top);
    if window.rem_size() * rems + px(FRAME) > room {
        m.max_h(room).scrollable(true)
    } else {
        m
    }
}

/// `m`, holding `entries`, capped at the window's whole height less the
/// margins: for a menu that moves into the window to fit (a context menu,
/// a submenu).
pub fn capped_anywhere(m: PopupMenu, entries: &[Entry], window: &Window) -> PopupMenu {
    capped(m, entries, window, px(MARGIN))
}

/// `m` with `entries` added: each command the item `item` makes of it,
/// each submenu a submenu of its own (capped too), its icon `icon`'s if
/// the menu shows icons.
pub fn with_entries(
    mut m: PopupMenu,
    entries: &[Entry],
    item: &ItemOf,
    icon: Option<&IconOf>,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    for entry in entries {
        m = match entry {
            Entry::Separator => m.separator(),
            Entry::Command(c) => m.item(item(*c)),
            Entry::Submenu {
                label,
                entries: inside,
            } => {
                let inside = inside.clone();
                let item = Rc::clone(item);
                let shown = icon.map(|of| of(entry));
                let icon = icon.map(Rc::clone);
                m.submenu_with_icon(shown, *label, window, cx, move |sub, window, cx| {
                    let sub = with_entries(sub, &inside, &item, icon.as_ref(), window, cx);
                    capped_anywhere(sub, &inside, window).min_w(px(SUBMENU_WIDTH))
                })
            }
        };
    }
    m
}

#[cfg(test)]
mod tests {
    use binbun_gui_view::commands::{COMMANDS, icon};
    use gpui_kit::AssetSource;

    use super::icon_path;
    use crate::icons::AppAssets;

    /// Every icon the registry names is one the window has.
    #[test]
    fn every_registry_icon_is_embedded() {
        for info in COMMANDS {
            if let Some(name) = icon(info.command) {
                let path = icon_path(name);
                assert!(
                    AppAssets.load(&path).ok().flatten().is_some(),
                    "{:?}: no {path}",
                    info.command
                );
            }
        }
    }
}

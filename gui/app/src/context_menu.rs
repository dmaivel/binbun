//! The context menus (a right click on the C, the listing, the graph, the
//! map, the strings and cross-references): the commands of the registry
//! for what is under the pointer (`binbun_gui_view::context`), each with
//! its key and state as the menu bar shows it. The right click moves the
//! cursor to the clicked item first (a row's address becomes the menu's
//! subject), so the commands act on it; and what the commands themselves
//! need of the item under the cursor: its kind, its number (for the
//! number conversions), opening it in a new pane. Things that are no command of
//! the registry (a bookmark's, a chat message's, a post's) have menus of
//! their own items ([`OwnItem`]: items, headers, separators, submenus).
//! Every menu draws its items alike ([`crate::ui::menu`]): the context
//! menus give each its command's icon from the registry; a menu of its
//! own items with icons keeps the slot for those without, a checked one
//! without an icon of its own showing its check there.
//!
//! A control's menu (a dropdown's, a status bar button's) opens beside
//! the control, aligned to its bounds as last painted (measured by
//! [`Workspace::menu_trigger`]), never over it ([`Beside`]).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use binbun_gui_view::CTokenKind;
use binbun_gui_view::NumberForm;
use binbun_gui_view::commands;
use binbun_gui_view::context::{self, Surface, Target};
use binbun_gui_view::layout::Axis;
use binbun_gui_view::listing::{Overlay, Role};
use binbun_gui_view::map::Kind;
use binbun_gui_view::number::{Radix, Written, parse, same};
use gpui_kit::assets::IconName;
use gpui_kit::component::Side;
use gpui_kit::component::menu::PopupMenu;
use gpui_kit::prelude::*;
use gpui_kit::{
    Anchor, AnyElement, App, Bounds, Canvas, Context, DismissEvent, Entity, Focusable, Pixels,
    Point, SharedString, Subscription, WeakEntity, Window, anchored, canvas, deferred, point, px,
};

use crate::overlays::enum_label;
use crate::popup::{self, IconOf, ItemOf, MARGIN};
use crate::ui::Ui;
use crate::ui::scale::space;
use crate::workspace::{PickerKind, TabKind, Workspace};

/// The bounds of the controls whose menus open beside them, by their
/// opener's key, as last painted ([`Workspace::menu_trigger`]).
pub type Triggers = Rc<RefCell<HashMap<SharedString, Bounds<Pixels>>>>;

/// The status bar's key among the measured controls: a status-bar
/// control's menu opens over it.
pub const STATUS_BAR: &str = "status-bar";

/// The air between a control and the menu it opened beside it.
const BESIDE_GAP: f32 = space::S4;

/// Where a control's menu opens beside the control, never over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Beside {
    /// Under it, their left edges aligned: a dropdown's.
    Under,
    /// Over the status bar it sits in, its left edge aligned to the
    /// control's: a status-bar button's.
    OverStatusBar,
}

/// An open context menu.
pub struct ContextMenu {
    /// Where it opened (the window's coordinates of the click).
    position: Point<Pixels>,
    /// Its corner at `position` (a bar's menu opens above it).
    anchor: Anchor,
    /// The menu.
    popup: Entity<PopupMenu>,
    /// The control that opened it (a button's, a chip's key), if one did:
    /// pressed again, it closes the menu rather than opening it anew.
    opener: Option<SharedString>,
    _sub: Subscription,
}

/// What an item of a menu of the window's own runs.
pub type Run = Rc<dyn Fn(&mut Workspace, &mut Window, &mut Context<Workspace>)>;

/// What an entry of a menu of the window's own is.
#[derive(Clone)]
pub enum Shape {
    /// An item that runs.
    Item,
    /// A header over a group (its label alone).
    Header,
    /// A separator between groups.
    Separator,
    /// A submenu of these items (its label and icon).
    Submenu(Vec<OwnItem>),
}

/// An item of a menu of the window's own.
#[derive(Clone)]
pub struct OwnItem {
    /// Its title.
    pub label: SharedString,
    /// Whether it can run.
    pub enabled: bool,
    /// Whether it is checked (what is chosen now).
    pub checked: bool,
    /// Its keys, shown muted at its right.
    pub key: Option<String>,
    /// Its icon's asset path (an agent's mark), at its left; a menu with
    /// icons shows its checks at the right.
    pub icon: Option<SharedString>,
    /// Whether it destroys (in the error's colour).
    pub danger: bool,
    /// What it runs.
    pub run: Run,
    /// What it is: an item, unless made otherwise.
    pub shape: Shape,
}

impl OwnItem {
    /// `label`, running `run`.
    pub fn new(
        label: impl Into<SharedString>,
        run: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
    ) -> Self {
        Self {
            label: label.into(),
            enabled: true,
            checked: false,
            key: None,
            icon: None,
            danger: false,
            run: Rc::new(run),
            shape: Shape::Item,
        }
    }

    /// A header, `label`, over the items after it.
    pub fn header(label: impl Into<SharedString>) -> Self {
        Self {
            shape: Shape::Header,
            ..Self::new(label, |_, _, _| {})
        }
    }

    /// A separator.
    pub fn separator() -> Self {
        Self {
            shape: Shape::Separator,
            ..Self::new("", |_, _, _| {})
        }
    }

    /// A submenu titled `label`, of `items`.
    pub fn submenu(label: impl Into<SharedString>, items: Vec<Self>) -> Self {
        Self {
            shape: Shape::Submenu(items),
            ..Self::new(label, |_, _, _| {})
        }
    }
}

/// `m` with `items` added (a submenu's, a submenu of its own), each
/// running on `this`. With icons among them, every item and submenu has
/// the icon slot, a check of one without an icon of its own in it.
fn with_own_items(
    mut m: PopupMenu,
    items: &Rc<Vec<OwnItem>>,
    this: &WeakEntity<Workspace>,
    ui: Ui,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let icons = items.iter().any(|item| item.icon.is_some());
    if icons {
        m = m.check_side(Side::Right);
    }
    for item in items.iter() {
        let icon = |checked: bool| {
            let path = item
                .icon
                .clone()
                .or_else(|| (checked && item.checked).then(|| IconName::Check.path()));
            ui.menu_icon(path, item.danger, item.enabled)
        };
        m = match &item.shape {
            Shape::Separator => m.separator(),
            Shape::Header => m.item(ui.menu_header(item.label.clone(), icons)),
            Shape::Submenu(inside) => {
                let inside = Rc::new(inside.clone());
                let this = this.clone();
                let shown = icons.then(|| icon(false));
                m.submenu_with_icon(
                    shown,
                    item.label.clone(),
                    window,
                    cx,
                    move |sub, window, cx| {
                        with_own_items(sub, &inside, &this, ui, window, cx).min_w(px(200.0))
                    },
                )
            }
            Shape::Item => {
                let run = Rc::clone(&item.run);
                let this = this.clone();
                let entry = ui.menu_item(
                    item.label.clone(),
                    item.key.clone(),
                    item.danger && item.enabled,
                );
                let entry = if icons {
                    entry
                        .icon(icon(true))
                        .checked(item.checked && item.icon.is_some())
                } else {
                    entry.checked(item.checked)
                };
                m.item(
                    entry
                        .disabled(!item.enabled)
                        .on_click(move |_, window, cx| {
                            let _ = this.update(cx, |this, cx| {
                                run(this, window, cx);
                                cx.notify();
                            });
                        }),
                )
            }
        };
    }
    m
}

impl Workspace {
    /// What is under the focused pane's cursor (or the menu's subject).
    pub fn cursor_target(&self) -> Target {
        if let Some(subject) = self.menu_subject {
            return self.address_target(subject);
        }
        let id = self.layout.focused();
        let (Some(state), Some(listing), Some(session)) = (
            self.panes.get(&id),
            self.listing.as_ref(),
            self.session.as_ref(),
        ) else {
            return Target::Line;
        };
        match self.layout.active(id) {
            Some(kind @ TabKind::C { .. }) => {
                let (Some(document), Some(s)) = (self.document(kind), state.c.span) else {
                    return Target::Line;
                };
                if document.variable(s).is_some() {
                    return Target::Variable;
                }
                if document.member(s).is_some() {
                    return Target::Member;
                }
                let kind = document.spans.get(s).map(|span| span.kind);
                if kind.is_some_and(CTokenKind::is_name) {
                    self.c_name_address(document, s)
                        .map_or(Target::Line, |a| self.address_target(a))
                } else if document.number(s).is_some() {
                    Target::Number
                } else {
                    Target::Line
                }
            }
            Some(TabKind::Listing) => {
                let Some(db) = session.database() else {
                    return Target::Line;
                };
                let rendered = listing.render(db, state.listing.cursor, session.overlay());
                let Some(token) = state.listing.token.and_then(|i| rendered.tokens.get(i)) else {
                    return Target::Line;
                };
                if matches!(
                    token.role,
                    Role::CodeName | Role::DataName | Role::ImportName
                ) {
                    token
                        .target
                        .map_or(Target::Line, |a| self.address_target(a))
                } else if token.role == Role::Number && parse(&token.text).is_some() {
                    Target::Number
                } else {
                    Target::Line
                }
            }
            Some(
                TabKind::Settings
                | TabKind::Console
                | TabKind::Log
                | TabKind::Terminal(_)
                | TabKind::Strings
                | TabKind::Xrefs { .. }
                | TabKind::Struct(_)
                | TabKind::Found(_)
                | TabKind::Folder(_),
            )
            | None => Target::Line,
        }
    }

    /// A function's name if a function starts at `address`, else another
    /// name.
    fn address_target(&self, address: u64) -> Target {
        if self
            .functions
            .binary_search_by_key(&address, |&(entry, _)| entry)
            .is_ok()
        {
            Target::Function
        } else {
            Target::Name
        }
    }

    /// The number under the focused pane's cursor: an instruction it came
    /// from, and the number as written. A C literal has no provenance of
    /// its own: of its line's instructions, the one whose listing line
    /// writes the same number, else the first (the session writes a
    /// literal by its line's instructions). A C literal's sign is the `-`
    /// right before it, on either token ([`CDocument::number`]).
    /// A number an enumeration's form shows (its constants' names, in the
    /// C and the listing) is the binary's number it spells.
    ///
    /// [`CDocument::number`]: binbun_gui_view::cdoc::CDocument::number
    pub fn number_under_cursor(&self) -> Option<(u64, Written)> {
        if self.menu_subject.is_some() {
            return None;
        }
        let id = self.layout.focused();
        let state = self.panes.get(&id)?;
        let listing = self.listing.as_ref()?;
        let session = self.session.as_ref()?;
        let db = session.database()?;
        match self.layout.active(id)? {
            kind @ TabKind::C { .. } => {
                let document = self.document(kind)?;
                let s = state.c.span?;
                let Some((literal, written)) = document.number(s) else {
                    // An enumeration's names: the line's instruction
                    // whose number its form spells so.
                    let line = document.lines.get(document.line_of_span(s)?)?;
                    let shown = document.span_text(s);
                    let overlay = session.overlay();
                    return line.addresses.iter().find_map(|&address| {
                        let bare =
                            listing.render(db, listing.line_of(address), &Overlay::default());
                        bare.tokens
                            .iter()
                            .filter(|t| t.role == Role::Number)
                            .filter_map(|t| parse(&t.text))
                            .find(|&written| {
                                overlay
                                    .number(address, written.bits)
                                    .filter(|form| matches!(form, NumberForm::Enum(_)))
                                    .and_then(|form| overlay.spell(&form, written, Radix::C))
                                    .is_some_and(|spelled| spelled == shown)
                            })
                            .map(|written| (address, written))
                    });
                };
                let line = document.lines.get(document.line_of_span(literal)?)?;
                let writes = |address: u64| {
                    let rendered = listing.render(db, listing.line_of(address), session.overlay());
                    rendered.tokens.iter().any(|t| {
                        t.role == Role::Number
                            && parse(&t.text).is_some_and(|n| same(n.bits, written.bits))
                    })
                };
                let address = line
                    .addresses
                    .iter()
                    .copied()
                    .find(|&a| writes(a))
                    .or_else(|| line.addresses.first().copied())?;
                Some((address, written))
            }
            TabKind::Listing => {
                // As shown, else (an enumeration's names) as the binary
                // writes it.
                let k = state.listing.token?;
                let number = |overlay: &Overlay| {
                    let rendered = listing.render(db, state.listing.cursor, overlay);
                    let token = rendered.tokens.get(k)?;
                    (token.role == Role::Number)
                        .then(|| parse(&token.text))
                        .flatten()
                };
                let written = number(session.overlay()).or_else(|| number(&Overlay::default()))?;
                Some((listing.line(state.listing.cursor)?.address, written))
            }
            TabKind::Settings
            | TabKind::Console
            | TabKind::Log
            | TabKind::Terminal(_)
            | TabKind::Strings
            | TabKind::Xrefs { .. }
            | TabKind::Struct(_)
            | TabKind::Found(_)
            | TabKind::Folder(_) => None,
        }
    }

    /// Writes the number under the cursor in `form` (`H`, `R`): in
    /// the listing and the C, saved with the edits, undoable.
    pub fn convert_number(&mut self, form: NumberForm) {
        let Some((address, written)) = self.number_under_cursor() else {
            return;
        };
        self.number_form_at(address, written, form);
    }

    /// Writes number `written` of the instruction at `address` in `form`
    /// (saved with the edits, undoable), the focused pane kept where it is.
    pub fn number_form_at(&mut self, address: u64, written: Written, form: NumberForm) {
        if let Some(session) = &mut self.session {
            session.number(address, written.bits, Some(form));
        }
        let id = self.layout.focused();
        self.pin_active(id);
        self.ensure_documents();
    }

    /// `M`: a picker of the enumerations (the type library's, the user's)
    /// with a constant equal to the number under the cursor, or flags it
    /// holds, each with how the number reads by it; the one picked is the
    /// number's form.
    pub fn open_enum_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((address, written)) = self.number_under_cursor() else {
            return;
        };
        let Some(session) = &self.session else {
            return;
        };
        self.enum_choices = session.enumerations_of(written);
        self.enum_choices
            .sort_by(|(a, _), (b, _)| enum_label(a).cmp(enum_label(b)));
        if self.enum_choices.is_empty() {
            self.fail(format!("No enum names {:#x}", written.bits));
            return;
        }
        self.enum_number = Some((address, written));
        self.open_picker(PickerKind::Enum, window, cx);
    }

    /// Opens what the name under the cursor names in a new pane on the
    /// right (the same view as the focused pane's, a code view), its
    /// cursor there; the other panes stay where they are.
    pub fn open_in_new_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.target_under_cursor() else {
            return;
        };
        let id = self.layout.focused();
        let content = match self.layout.active(id) {
            Some(kind @ (TabKind::Listing | TabKind::C { .. })) => kind.clone(),
            _ => TabKind::Listing,
        };
        if let Some(new) = self.layout.split(id, Axis::Row, content) {
            self.ensure_pane(new, cx);
            self.set_cursor(new, target, true);
            self.focus_pane(new, window, cx);
            self.ensure_documents();
        }
    }

    /// Opens the context menu of `surface` at `position` for what is under
    /// the cursor (or the menu's subject).
    pub fn open_context_menu(
        &mut self,
        surface: Surface,
        position: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_peek();
        self.facts.card = None;
        let target = self.cursor_target();
        let facts = self.facts();
        let selected = facts.selection;
        let focus = self
            .panes
            .get(&self.layout.focused())
            .map(|s| s.focus.clone());
        let keymap = Rc::new(self.keymap.clone());
        let ui = self.ui();
        let popup = PopupMenu::build(window, cx, move |mut m, window, cx| {
            if let Some(focus) = focus {
                m = m.action_context(focus);
            }
            let entries = context::menu(surface, target, selected);
            // The icons: each command's, the slot kept for one without;
            // none in a menu without any (the feature map's).
            let icons = entries.iter().any(|e| context::icon(e).is_some());
            let item: ItemOf = Rc::new(move |c| {
                let enabled = commands::state(c, &facts).enabled;
                let item = popup::command_item(
                    context::title(surface, c, &facts),
                    c,
                    enabled,
                    &keymap,
                    ui,
                );
                if icons {
                    let path = commands::icon(c).map(popup::icon_path);
                    item.icon(ui.menu_icon(path, commands::destroys(c), enabled))
                } else {
                    item
                }
            });
            let icon: IconOf = Rc::new(move |entry| {
                ui.menu_icon(context::icon(entry).map(popup::icon_path), false, true)
            });
            let m = popup::with_entries(m, &entries, &item, icons.then_some(&icon), window, cx);
            popup::capped_anywhere(m, &entries, window).min_w(px(200.0))
        });
        self.show_menu(position, popup, window, cx);
    }

    /// The control `opener` (a button, a chip) pressed: its menu of
    /// `items` opened at `position`, or closed if it is the one open (the
    /// press dismissing a menu does not open it again where it was made).
    pub fn toggle_own_menu(
        &mut self,
        opener: impl Into<SharedString>,
        position: Point<Pixels>,
        items: Vec<OwnItem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_own_menu_anchored(opener, position, Anchor::TopLeft, items, window, cx);
    }

    /// An empty element measuring the control `opener` it fills (put it
    /// in the control, which is `relative`), for the control's menu to
    /// open beside it ([`Self::toggle_menu_beside`]).
    pub fn menu_trigger(&self, opener: impl Into<SharedString>) -> Canvas<()> {
        let triggers = Rc::clone(&self.menu_triggers);
        let opener = opener.into();
        canvas(
            move |bounds, _, _| {
                triggers.borrow_mut().insert(opener, bounds);
            },
            |_, (), _, _| {},
        )
        .absolute()
        .size_full()
    }

    /// The control `opener` pressed: its menu of `items` opened `beside`
    /// it, aligned to its measured bounds ([`Self::menu_trigger`]), or
    /// closed if it is the one open. A control pressed before it was ever
    /// painted (none is) would have its menu at the pointer.
    pub fn toggle_menu_beside(
        &mut self,
        opener: impl Into<SharedString>,
        beside: Beside,
        items: Vec<OwnItem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let opener = opener.into();
        let gap = self.z(BESIDE_GAP);
        let (position, anchor) = {
            let triggers = self.menu_triggers.borrow();
            match (triggers.get(&opener), beside) {
                (Some(control), Beside::Under) => (
                    point(control.left(), control.bottom() + gap),
                    Anchor::TopLeft,
                ),
                (Some(control), Beside::OverStatusBar) => {
                    let top = triggers.get(STATUS_BAR).unwrap_or(control).top();
                    (point(control.left(), top - gap), Anchor::BottomLeft)
                }
                (None, _) => (window.mouse_position(), Anchor::TopLeft),
            }
        };
        self.toggle_own_menu_anchored(opener, position, anchor, items, window, cx);
    }

    /// [`Self::toggle_own_menu`] with the menu's `anchor` corner at
    /// `position`.
    fn toggle_own_menu_anchored(
        &mut self,
        opener: impl Into<SharedString>,
        position: Point<Pixels>,
        anchor: Anchor,
        items: Vec<OwnItem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let opener = opener.into();
        if self
            .context_menu
            .as_ref()
            .is_some_and(|m| m.opener.as_ref() == Some(&opener))
        {
            self.menu_gone(true, window, cx);
            return;
        }
        self.open_own_menu(position, items, window, cx);
        if let Some(menu) = &mut self.context_menu {
            menu.opener = Some(opener);
            menu.anchor = anchor;
        }
    }

    /// Whether the menu open is the one the control `opener` opened.
    pub fn menu_opened_by(&self, opener: &str) -> bool {
        self.context_menu.as_ref().and_then(|m| m.opener.as_deref()) == Some(opener)
    }

    /// The context menu gone (dismissed, or its opener pressed again): its
    /// subject with it, and the focus back to the focused pane if it was
    /// the menu's (`kept`) and nothing the menu ran took it.
    fn menu_gone(&mut self, kept: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.context_menu = None;
        self.menu_subject = None;
        self.menu_folder = None;
        if !self.about
            && kept
            && !self.files_and_folders.is_open()
            && self.picker.is_none()
            && self.prompt.is_none()
            && self.field.is_none()
        {
            let id = self.layout.focused();
            self.focus_pane(id, window, cx);
        }
        cx.notify();
    }

    /// Opens a menu of `items` at `position`.
    pub fn open_own_menu(
        &mut self,
        position: Point<Pixels>,
        items: Vec<OwnItem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_peek();
        let this = cx.entity().downgrade();
        let ui = self.ui();
        let items = Rc::new(items);
        let popup = PopupMenu::build(window, cx, move |m, window, cx| {
            with_own_items(m, &items, &this, ui, window, cx).min_w(px(200.0))
        });
        self.show_menu(position, popup, window, cx);
    }

    /// Shows `popup` at `position`, focused; closed, the focus goes back
    /// to the focused pane, unless what the menu ran took it (a field it
    /// opened, the comment's).
    fn show_menu(
        &mut self,
        position: Point<Pixels>,
        popup: Entity<PopupMenu>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let sub = cx.subscribe_in(
            &popup,
            window,
            |this, menu, _: &DismissEvent, window, cx| {
                // A command the menu ran has run by now (its dispatch comes
                // before the dismissal): the subject was for it alone.
                let kept = window
                    .focused(cx)
                    .is_none_or(|f| menu.focus_handle(cx).contains(&f, window));
                this.menu_gone(kept, window, cx);
            },
        );
        popup.update(cx, |p, cx| {
            let handle = p.focus_handle(cx);
            window.focus(&handle, cx);
        });
        // The click that opened it must not hand the focus back to the
        // pane (GPUI focuses a focusable element under a press after its
        // listeners ran, unless the default is prevented).
        window.prevent_default();
        self.context_menu = Some(ContextMenu {
            position,
            anchor: Anchor::TopLeft,
            popup,
            opener: None,
            _sub: sub,
        });
        cx.notify();
    }

    /// A right click on the map's row `k`: the row selected, its address
    /// the menu's subject; a folder's (but the file's) menu opens it as a
    /// tab.
    pub fn map_context(
        &mut self,
        k: usize,
        position: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(sidebar) = &mut self.sidebar else {
            return;
        };
        sidebar.selected = k;
        let Some(node) = sidebar
            .rows
            .get(k)
            .and_then(|row| sidebar.map.node(row.node))
        else {
            cx.notify();
            return;
        };
        if node.kind.is_folder() && node.kind != Kind::File {
            self.menu_folder = Some(node.key.clone());
            self.open_context_menu(Surface::Folder, position, window, cx);
            return;
        }
        let Some(address) = node.address else {
            cx.notify();
            return;
        };
        if node.kind.is_bookmark() {
            let (kind, author, name) = (node.kind, node.author, node.name.clone());
            let items = self.bookmark_menu(kind, author, address, &name);
            self.open_own_menu(position, items, window, cx);
            return;
        }
        self.menu_subject = Some(address);
        self.open_context_menu(Surface::Row, position, window, cx);
    }

    /// The open context menu, at its click.
    pub fn render_context_menu(&self, cx: &App) -> Option<AnyElement> {
        let menu = self.context_menu.as_ref()?;
        Some(
            deferred(
                anchored()
                    .anchor(menu.anchor)
                    .position(menu.position)
                    .snap_to_window_with_margin(px(MARGIN))
                    .child(popup::framed(menu.popup.clone(), self.theme, cx)),
            )
            .with_priority(2)
            .into_any_element(),
        )
    }
}

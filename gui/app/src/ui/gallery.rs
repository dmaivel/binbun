//! The components side by side, in every state they draw, over the whole
//! window: a debug view, shown only when `BINBUN_UI_GALLERY` is set in
//! the environment (screenshots of the components in each theme; the
//! theme still switches live under it). A press on its menu opens a real
//! menu; its popover closes on Escape or a press outside it.

use std::sync::LazyLock;

use binbun_gui_view::agents::HARNESSES;
use binbun_gui_view::collab::{Avatar, Colours, avatar_rgb};
use binbun_session::journal::PublicKey;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::TextareaState;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, ClickEvent, Context, Div, Entity, FocusHandle, MouseButton, MouseDownEvent,
    SharedString, Window, div, px,
};

use super::breakpoint::{self, Arrow, Breakpoint, Pointer};
use super::button::Kind;
use super::popover::Dismiss;
use super::scale::{
    AVATAR_GAP, GROUP_GAP, ICON, ICON_GAP, INSET, RADIUS, SMALL, UNDER_TITLE, face, space,
};
use super::status::{Dot, Status};
use super::switch::switch;
use super::tag::Tone;
use super::tooltip::Tip;
use super::tree_row::Disclosure;
use super::value::{Size, ValueState};
use crate::context_menu::OwnItem;
use crate::icons::icon;
use crate::theme::{derive, hsla, over, solid};
use crate::workspace::Workspace;

/// Whether the gallery shows (`BINBUN_UI_GALLERY` set).
static SHOWN: LazyLock<bool> = LazyLock::new(|| std::env::var_os("BINBUN_UI_GALLERY").is_some());

/// A column's width (logical).
const COLUMN: f32 = 440.0;

/// A row of the debugging sample: its breakpoint, its wash (the pc's
/// arrow on the debugger's), a note naming the wash.
type Line = (Option<Breakpoint>, Option<u32>, &'static str);

/// The debugging sample's code, a row each: address and instruction.
const DEBUG_CODE: [(&str, &str); 8] = [
    ("14E2", "mov  [rbp-1Ch], eax"),
    ("14E5", "mov  eax, [rbp-1Ch]"),
    ("14ED", "mov  rax, [rbp-18h]"),
    ("14F1", "mov  edi, eax"),
    ("1590", "call describe_request"),
    ("14F6", "add  [rbp-1Ch], eax"),
    ("14F9", "cmp  [rbp-14h], 2"),
    ("14FD", "jle  loc_14C4"),
];

/// The menu's opener.
const MENU: &str = "gallery-menu";

/// The gallery's own state.
#[derive(Debug)]
pub struct Gallery {
    /// Its popover is open.
    popover: bool,
    /// The popover's focus (Escape closes it).
    focus: FocusHandle,
    /// Its composer's text.
    composer: Entity<TextareaState>,
    /// The menu's item chosen last.
    chosen: Option<SharedString>,
}

impl Gallery {
    /// The gallery if the environment asks for it.
    pub fn from_env(window: &mut Window, cx: &mut Context<Workspace>) -> Option<Self> {
        (*SHOWN).then(|| Self {
            popover: true,
            focus: cx.focus_handle(),
            composer: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .auto_grow(1, 4)
                    .placeholder("Comment")
            }),
            chosen: None,
        })
    }
}

/// A gallery menu's item: `label`, noted as chosen when run.
fn noted(label: &'static str) -> OwnItem {
    OwnItem::new(label, move |this, _, _| {
        if let Some(g) = &mut this.gallery {
            g.chosen = Some(label.into());
        }
    })
}

/// A made-up key.
fn key(n: u8) -> PublicKey {
    PublicKey([n; 32])
}

/// Sample avatars: people and agents, by made-up keys, coloured as in one
/// session (the people's keys asking for green, purple, red and cyan, so
/// Codex and Claude Code keep their blue and orange).
fn faces() -> [Avatar; 6] {
    let colours = Colours::of(&[key(8), key(39), key(22), key(1)])
        .with_agents(&[(key(2), "Codex"), (key(4), "Claude Code")]);
    [
        colours.avatar(key(8), "Ann Lee"),
        colours.agent_avatar(key(2), "Codex"),
        colours.avatar(key(39), "Bob"),
        colours.agent_avatar(key(4), "Claude Code"),
        colours.avatar(key(22), "Quinn Ortiz"),
        colours.avatar(key(1), "Dee"),
    ]
}

impl Workspace {
    /// The gallery over the window, if it shows.
    pub fn render_gallery(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let gallery = self.gallery.as_ref()?;
        let ui = self.ui();
        let column = || {
            div()
                .flex()
                .flex_col()
                .flex_none()
                .w(ui.z(COLUMN))
                .gap(ui.z(GROUP_GAP))
        };
        Some(
            div()
                .id("ui-gallery")
                .absolute()
                .inset_0()
                .occlude()
                .overflow_y_scroll()
                .bg(hsla(self.theme.panel))
                .p(ui.z(space::S24))
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(ui.z(space::S24))
                        .child(
                            column()
                                .child(self.gallery_buttons(cx))
                                .child(self.gallery_keys_and_headers()),
                        )
                        .child(column().child(self.gallery_rows()))
                        .child(
                            column()
                                .child(self.gallery_marks())
                                .child(self.gallery_frame())
                                .child(self.gallery_toggles()),
                        )
                        .child(
                            column()
                                .child(self.gallery_surfaces(gallery, cx))
                                .child(self.gallery_debugging()),
                        ),
                )
                .into_any_element(),
        )
    }

    /// A section of the gallery: its title over `body`.
    fn gallery_section(&self, title: &str, body: impl IntoElement) -> Div {
        let ui = self.ui();
        div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S6))
            .child(ui.section_header(title.to_owned()).build())
            .child(body)
    }

    /// Every kind of button, at rest, lit and off; choices, a link, a
    /// dropdown opening a menu.
    #[expect(clippy::too_many_lines, reason = "every kind of button")]
    fn gallery_buttons(&self, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let row = || div().flex().flex_wrap().items_center().gap(ui.z(space::S6));
        let open = self.menu_opened_by(MENU);
        let menu = ui
            .dropdown(MENU, "Menu", open)
            .tip(
                open,
                ui.tooltip("Icons, a header, keys, a submenu, a danger", None),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, e: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    let items = vec![
                        OwnItem::header("Header"),
                        OwnItem {
                            key: Some("N".to_owned()),
                            icon: Some(IconName::Pencil.path()),
                            ..noted("Rename")
                        },
                        OwnItem {
                            checked: true,
                            ..noted("Show Addresses")
                        },
                        OwnItem::separator(),
                        OwnItem {
                            icon: Some(IconName::Braces.path()),
                            ..OwnItem::submenu(
                                "Convert To",
                                vec![
                                    OwnItem {
                                        icon: Some(IconName::CodeXml.path()),
                                        ..noted("Code")
                                    },
                                    OwnItem {
                                        enabled: false,
                                        icon: Some(IconName::CircleDashed.path()),
                                        ..noted("Undefine")
                                    },
                                ],
                            )
                        },
                        OwnItem {
                            danger: true,
                            key: Some("Ctrl-Del".to_owned()),
                            icon: Some(IconName::X.path()),
                            ..noted("Delete Function")
                        },
                    ];
                    this.toggle_own_menu(MENU, e.position, items, window, cx);
                }),
            );
        let body =
            div()
                .flex()
                .flex_col()
                .gap(ui.z(space::S8))
                .child(
                    row()
                        .child(ui.button("g-primary", Kind::Primary).label("Share").build())
                        .child(
                            ui.button("g-secondary", Kind::Secondary)
                                .label("Cancel")
                                .build(),
                        )
                        .child(ui.button("g-danger", Kind::Danger).label("Remove").build())
                        .child(
                            ui.button("g-primary-off", Kind::Primary)
                                .label("Share")
                                .enabled(false)
                                .build(),
                        )
                        .child(
                            ui.button("g-secondary-off", Kind::Secondary)
                                .icon(IconName::Upload)
                                .label("Copy")
                                .enabled(false)
                                .build(),
                        ),
                )
                .child(
                    row()
                        .child(
                            ui.button("g-ghost", Kind::Ghost)
                                .icon(IconName::Undo2)
                                .label("Revert")
                                .build(),
                        )
                        .child(
                            ui.button("g-ghost-on", Kind::Ghost)
                                .icon(IconName::Check)
                                .label("Reviewed")
                                .selected(true)
                                .build(),
                        )
                        .child(
                            ui.button("g-ghost-off", Kind::Ghost)
                                .icon(IconName::RotateCw)
                                .label("Recheck")
                                .enabled(false)
                                .build(),
                        )
                        .child(ui.icon_button("g-icon", IconName::Users).build())
                        .child(
                            ui.icon_button("g-icon-lit", IconName::SendHorizontal)
                                .lit(true)
                                .build(),
                        ),
                )
                .child(
                    ui.segmented([
                        ui.segment("g-seg-all", "All", Some(23), true),
                        ui.segment("g-seg-not", "Not reviewed", Some(18), false),
                        ui.segment("g-seg-mine", "Mine", None, false),
                    ])
                    .w_full(),
                )
                .child(
                    row()
                        .child(menu)
                        .child(ui.dropdown_field("g-field", "IBM Plex Sans", false))
                        .child(
                            ui.search_button("g-search", "program-x86_64.elf")
                                .w(ui.z(200.0)),
                        )
                        .child(ui.link("g-link", "and 3 more"))
                        .child(ui.chip("g-chip", IconName::SquareFunction, "loop_sum"))
                        .child(ui.place("g-place", "checked_add \u{b7} 11EB"))
                        .children(self.gallery.as_ref().and_then(|g| g.chosen.clone()).map(
                            |chosen| {
                                div()
                                    .text_size(ui.z(SMALL))
                                    .text_color(hsla(self.theme.text_muted))
                                    .child(chosen)
                            },
                        )),
                );
        self.gallery_section("Buttons", body)
    }

    /// Key labels and section headers.
    fn gallery_keys_and_headers(&self) -> Div {
        let ui = self.ui();
        let keys = div()
            .flex()
            .items_center()
            .gap(ui.z(space::S12))
            .child(
                div()
                    .flex()
                    .gap(ui.z(space::S12))
                    .child("Go Anywhere")
                    .child(ui.key_label("Ctrl-K S")),
            )
            .child(ui.keycap("Ctrl-K S", self.settings.code_font.clone().into()));
        let headers = div()
            .flex()
            .flex_col()
            .child(ui.section_header("Today").in_list().build())
            .child(ui.section_header("Comments").count(4).in_list().build())
            .child(
                ui.section_header("Resolved")
                    .count(2)
                    .folds(false)
                    .in_list()
                    .build(),
            )
            .child(
                ui.section_header("Open")
                    .count(3)
                    .folds(true)
                    .action(ui.icon_button("g-header-add", IconName::Plus).build())
                    .in_list()
                    .build(),
            );
        div()
            .flex()
            .flex_col()
            .gap(ui.z(GROUP_GAP))
            .child(self.gallery_section("Key labels", keys))
            .child(self.gallery_section("Section headers", headers))
    }

    /// List rows in their states, tree rows, an empty state.
    #[expect(clippy::too_many_lines, reason = "every state of the rows")]
    fn gallery_rows(&self) -> Div {
        let ui = self.ui();
        let [ann, codex, bob, claude, ..] = faces();
        let glyph = |name| icon(name, ui.z(ICON), hsla(self.theme.text_muted));
        let meta = |who: &Avatar, name: &str| {
            div()
                .flex_wrap()
                .child(ui.avatar(who, face::META))
                .child(name.to_owned())
                .child(ui.meta_dot())
                .child("19:42")
                .child(ui.meta_dot())
                .child("4 edits")
        };
        let actions = || {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(ui.z(space::S2))
                .child(
                    ui.button("g-row-revert", Kind::Ghost)
                        .icon(IconName::Undo2)
                        .label("Revert")
                        .build(),
                )
        };
        let list = div()
            .flex()
            .flex_col()
            .child(
                ui.list_row("g-row-one")
                    .leading(glyph(IconName::File))
                    .title("One line: a file")
                    .end(ui.dot(Dot::Unread, None))
                    .build(),
            )
            .child(
                ui.list_row("g-row-two")
                    .leading(glyph(IconName::PencilLine))
                    .title("Two lines, its actions on hover")
                    .meta(meta(&ann, "Ann Lee"))
                    .actions(actions())
                    .build(),
            )
            .child(
                ui.list_row("g-row-selected")
                    .leading(ui.status_icon(Status::Open, ICON))
                    .title("Selected, its list without the keys")
                    .meta(meta(&codex, "Codex"))
                    .selected(true)
                    .build(),
            )
            .child(
                ui.list_row("g-row-focused")
                    .leading(ui.status_icon(Status::Error, ICON))
                    .title("Selected in the list with the keys")
                    .meta(meta(&claude, "Claude"))
                    .actions(actions())
                    .selected(true)
                    .focused(true)
                    .build(),
            )
            .child(
                ui.list_row("g-row-muted")
                    .leading(ui.status_icon(Status::Closed, ICON))
                    .title("Muted: closed or undone")
                    .muted(true)
                    .meta(meta(&bob, "Bob"))
                    .build(),
            )
            .child(
                ui.list_row("g-row-open")
                    .leading(glyph(IconName::Layers))
                    .title("Open, its body under it")
                    .meta(meta(&ann, "Ann Lee"))
                    .actions(actions())
                    .open(true)
                    .body(
                        div()
                            .pl(ui.z(UNDER_TITLE))
                            .pb(ui.z(space::S6))
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(self.theme.text_muted))
                            .child("What the open row shows."),
                    )
                    .build(),
            );
        let guide = Some(0);
        let tree = div()
            .flex()
            .flex_col()
            .child(ui.filter_field("", "Filter").caret(true).build())
            .child(
                ui.filter_field("sum", "Filter")
                    .end(Some("1 of 340"))
                    .on_clear("g-filter-clear", |_, _, _| {})
                    .build(),
            )
            .child(
                ui.tree_row("g-tree-0", 0)
                    .disclosure(Disclosure::Open)
                    .icon(glyph(IconName::FolderOpen))
                    .name("Functions")
                    .end("16")
                    .build(),
            )
            .child(
                ui.tree_row("g-tree-1", 1)
                    .disclosure(Disclosure::Closed)
                    .icon(glyph(IconName::Folder))
                    .name("Imports")
                    .end("4")
                    .guide(guide)
                    .build(),
            )
            .child(
                ui.tree_row("g-tree-2", 1)
                    .icon(glyph(IconName::SquareFunction))
                    .name("loop_sum")
                    .end(
                        div()
                            .font_family(self.settings.code_font.clone())
                            .child("1210"),
                    )
                    .guide(guide)
                    .selected(true)
                    .focused(true)
                    .build(),
            )
            .child(
                ui.tree_row("g-tree-3", 1)
                    .icon(glyph(IconName::SquareFunction))
                    .name("checked_add")
                    .guide(guide)
                    .build(),
            );
        let empty = ui.empty_state(
            IconName::Search,
            "No changes match the filters",
            Some(
                ui.button("g-empty-action", Kind::Secondary)
                    .label("Show all")
                    .build()
                    .into_any_element(),
            ),
        );
        div()
            .flex()
            .flex_col()
            .gap(ui.z(GROUP_GAP))
            .child(self.gallery_section("List rows", list))
            .child(self.gallery_section("Tree rows", tree))
            .child(self.gallery_section("Empty state", empty))
    }

    /// Statuses, tags, avatars and a facepile.
    fn gallery_marks(&self) -> Div {
        let ui = self.ui();
        let faces = faces();
        let [ann, _, _, claude, ..] = &faces;
        let statuses = div().flex().flex_wrap().gap(ui.z(space::S12)).children(
            Status::ALL
                .iter()
                .map(|&status| ui.status_label(status, ICON, &format!("{status:?}"))),
        );
        let tags = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(ui.z(space::S6))
            .child(ui.tag("detached", Tone::Neutral))
            .child(ui.tag("resolved", Tone::Faint))
            .child(ui.tag("Suggested", Tone::Of(Status::Open)))
            .child(ui.tag("confirmed", Tone::Of(Status::Success)))
            .child(ui.tag("stale", Tone::Of(Status::Warning)))
            .child(ui.tag("refused", Tone::Of(Status::Error)));
        let sizes = div()
            .flex()
            .items_end()
            .gap(ui.z(space::S12))
            .children(
                [face::META, face::POST, face::ROW, face::CARD]
                    .into_iter()
                    .map(|size| ui.avatar(ann, size)),
            )
            .children(faces.iter().skip(1).map(|f| ui.avatar(f, face::ROW)));
        // Each harness with a brand hue alone, then two of one harness in
        // a session: hues apart.
        let together =
            Colours::default().with_agents(&[(key(20), "Claude Code"), (key(21), "Claude Code")]);
        let brands =
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(ui.z(space::S12))
                .children(HARNESSES.iter().filter(|h| h.slot().is_some()).map(|h| {
                    ui.avatar(&Colours::default().agent_avatar(key(10), h.name), face::ROW)
                }))
                .children(
                    [key(20), key(21)]
                        .map(|k| ui.avatar(&together.agent_avatar(k, "Claude Code"), face::ROW)),
                );
        let named = div()
            .flex()
            .items_center()
            .gap(ui.z(AVATAR_GAP))
            .child(ui.avatar(claude, face::ROW))
            .child("Claude")
            .child(ui.dot(Dot::Online, Some(self.theme.panel)))
            .child(ui.dot(Dot::Mention, None));
        let piles = div()
            .flex()
            .items_center()
            .gap(ui.z(space::S16))
            .child(ui.facepile(
                faces.get(..3).unwrap_or_default(),
                face::POST,
                self.theme.panel,
            ))
            .child(ui.facepile(&faces, face::ROW, self.theme.panel));
        let body = div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S8))
            .child(statuses)
            .child(tags)
            .child(self.gallery_values())
            .child(self.gallery_code_marks())
            .child(sizes)
            .child(brands)
            .child(named)
            .child(piles);
        self.gallery_section("Statuses, tags, avatars", body)
    }

    /// A value (`ui::value`) in each state, on the panel and in a pane's
    /// size on the editor: as read, changed, the last stop's (plain and
    /// changed), nothing to show.
    fn gallery_values(&self) -> Div {
        let ui = self.ui();
        let font = self.settings.code_font.clone();
        let states = [
            ("98", ValueState::Plain),
            ("150", ValueState::Changed),
            ("98", ValueState::Stale { changed: false }),
            ("150", ValueState::Stale { changed: true }),
            ("not live here", ValueState::Absent),
        ];
        let row = |size: Size| {
            div()
                .flex()
                .items_center()
                .gap(ui.z(space::S12))
                .children(states.map(|(text, state)| ui.value(text, state, font.clone(), size)))
        };
        div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S6))
            .child(row(Size::Panel))
            .child(
                row(Size::Pane(self.settings.code_font_size))
                    .p(ui.z(space::S6))
                    .rounded(ui.z(RADIUS))
                    .bg(hsla(self.theme.editor)),
            )
    }

    /// The code's marks on the code's surface: a thread unread, seen,
    /// resolved; findings by status; a thread with a finding's dot, a
    /// finding with an unread thread's.
    fn gallery_code_marks(&self) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let bubble = IconName::MessageSquareText;
        div()
            .flex()
            .items_center()
            .gap(ui.z(space::S12))
            .p(ui.z(space::S6))
            .rounded(ui.z(RADIUS))
            .bg(hsla(theme.editor))
            .children(
                [theme.accent, theme.text_muted, theme.text_placeholder]
                    .map(|color| ui.code_mark(bubble, color, None, theme.editor)),
            )
            .children(
                [Status::Open, Status::Success, Status::Error, Status::Closed]
                    .map(|s| ui.code_mark(s.icon(), s.color(theme), None, theme.editor)),
            )
            .child(ui.code_mark(
                bubble,
                theme.text_muted,
                Some(Status::Success.color(theme)),
                theme.editor,
            ))
            .child(ui.code_mark(
                Status::Open.icon(),
                Status::Open.color(theme),
                Some(theme.accent),
                theme.editor,
            ))
    }

    /// A function's frame layout on the code's rows: its fold row folded
    /// and open, its slots under the open one.
    fn gallery_frame(&self) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let row_h = self.row(self.settings.listing_line_height);
        let code = |text: &str, color: u32| div().text_color(hsla(color)).child(text.to_owned());
        let fold = |open: bool| {
            div()
                .h(px(row_h))
                .flex()
                .items_center()
                .child(ui.frame_fold(
                    code("Frame · rbp-based · 5 slots · 28h bytes", theme.text_muted),
                    open,
                    row_h,
                ))
        };
        let slot = |text: &str| {
            div()
                .h(px(row_h))
                .flex()
                .items_center()
                .child(ui.frame_slot(code(text, theme.text), row_h))
        };
        let body = div()
            .flex()
            .flex_col()
            .p(ui.z(space::S6))
            .rounded(ui.z(RADIUS))
            .bg(hsla(theme.editor))
            .font_family(self.settings.code_font.clone())
            .text_size(px(self.code_size()))
            .line_height(px(row_h))
            .child(fold(false))
            .child(fold(true))
            .child(slot("-1Ch  4  scale  int32_t           "))
            .child(slot("-18h  8  req    struct request * "))
            .child(slot("0     8  saved rbp               "));
        self.gallery_section("Frame layout", body)
    }

    /// The debugger on the code's rows: the stop line and a caller frame's
    /// among the washes they must not be taken for, each with the muted
    /// text (the address), the text (the code) and the placeholder's (a
    /// comment naming the wash) on it; a breakpoint's glyph in every
    /// state in the debug column.
    fn gallery_debugging(&self) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let row_h = self.row(self.settings.listing_line_height);
        let ink = |text: &str, color: u32| div().text_color(hsla(color)).child(text.to_owned());
        let row = |((mark, wash, note), (address, code)): (Line, (&str, &str))| {
            let ground = wash.map_or(theme.editor, |w| over(w, theme.editor));
            let arrow = match wash {
                Some(w) if w == theme.debug_line => Some(Arrow::Stop),
                Some(w) if w == theme.debug_frame_line => Some(Arrow::Caller),
                _ => None,
            };
            div()
                .h(px(row_h))
                .flex()
                .items_center()
                .when_some(wash, |d, w| d.bg(hsla(w)))
                .child(
                    div()
                        .relative()
                        .flex_none()
                        .w(ui.z(breakpoint::COLUMN))
                        .h(px(row_h))
                        .children(ui.debug_cell(arrow, mark, false, ground, row_h)),
                )
                .child(ink(&format!("{address}  "), theme.text_muted))
                .child(ink(&format!("{code:<22}"), theme.text))
                .child(ink(&format!("; {note}"), theme.text_placeholder))
        };
        let (stop, caller) = (Some(Breakpoint::Enabled), Some(Breakpoint::Conditional));
        let lines: [Line; 8] = [
            (None, None, "the editor"),
            (None, Some(theme.provenance()), "provenance"),
            (stop, Some(theme.debug_line), "--debug-line"),
            (None, Some(theme.lit()), "the lit function"),
            (caller, Some(theme.debug_frame_line), "--debug-frame-line"),
            (None, Some(theme.selection), "selection"),
            (None, Some(theme.search_match), "search match"),
            (None, Some(theme.active_match), "current match"),
        ];
        let rows = div()
            .flex()
            .flex_col()
            .py(ui.z(space::S6))
            .rounded(ui.z(RADIUS))
            .bg(hsla(theme.editor))
            .font_family(self.settings.code_font.clone())
            .text_size(px(self.code_size()))
            .line_height(px(row_h))
            .children(lines.into_iter().zip(DEBUG_CODE).map(row));
        let body = div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S8))
            .child(rows.child(self.gallery_followed_stop(row_h)))
            .child(self.gallery_debug_glyphs());
        self.gallery_section("Debugging", body)
    }

    /// Someone else's stop, followed: its line in their colour (a line
    /// wash of it), the stop's arrow in it with their face, `row_h` tall.
    fn gallery_followed_stop(&self, row_h: f32) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let ink = |text: &str, color: u32| div().text_color(hsla(color)).child(text.to_owned());
        let codex = &faces()[1];
        let theirs = (avatar_rgb(codex.slot, theme.dark) << 8) | 0xff;
        let band = derive::someones_line(theme, solid(theme.editor), theirs);
        div()
            .h(px(row_h))
            .flex()
            .items_center()
            .bg(hsla(band))
            .child(
                div()
                    .relative()
                    .flex_none()
                    .w(ui.z(breakpoint::COLUMN))
                    .h(px(row_h))
                    .children(ui.debug_cell_in(
                        Some(Pointer::Theirs(codex)),
                        None,
                        false,
                        band,
                        row_h,
                    )),
            )
            .child(ink("14ED  ", theme.text_muted))
            .child(ink(&format!("{:<22}", "mov  rax, [rbp-18h]"), theme.text))
            .child(ink("; someone's stop, followed", theme.text_placeholder))
    }

    /// A breakpoint's glyph in every state, and an avatar's debugging
    /// badge.
    fn gallery_debug_glyphs(&self) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let codex = &faces()[1];
        let stopped = div()
            .flex()
            .items_center()
            .gap(ui.z(AVATAR_GAP))
            .child(
                div()
                    .relative()
                    .flex_none()
                    .child(ui.avatar(codex, face::POST))
                    .child(ui.stop_badge_of(codex, face::POST, theme.editor)),
            )
            .child("Stopped");
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(ui.z(space::S12))
            .gap_y(ui.z(space::S4))
            .p(ui.z(space::S6))
            .rounded(ui.z(RADIUS))
            .bg(hsla(theme.editor))
            .text_size(ui.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .children(Breakpoint::ALL.map(|state| {
                div()
                    .flex()
                    .items_center()
                    .child(ui.breakpoint(state, theme.editor))
                    .child(format!("{state:?}"))
            }))
            .child(stopped)
    }

    /// Switches, checkboxes, radios and setting rows.
    fn gallery_toggles(&self) -> Div {
        let ui = self.ui();
        let pair = |id: &'static str, on: bool| {
            div()
                .flex()
                .items_center()
                .gap(ui.z(ICON_GAP))
                .child(ui.checkbox(id, on))
                .child(if on { "Checked" } else { "Unchecked" })
        };
        let body = div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S4))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S16))
                    .child(pair("g-check-on", true))
                    .child(pair("g-check-off", false)),
            )
            .child(ui.radio_row(
                "g-radio-off",
                IconName::Lock,
                "Members only",
                "Added by card; nobody else is asked about",
                false,
            ))
            .child(ui.radio_row(
                "g-radio-on",
                IconName::Users,
                "Anyone with the ticket asks",
                "You admit each one",
                true,
            ))
            .child(ui.setting_row(
                "g-set-on",
                "Show addresses",
                None,
                switch("g-switch-on", true),
            ))
            .child(ui.setting_row(
                "g-set-off",
                "Share history",
                Some("What was done before sharing, for those who join".into()),
                switch("g-switch-off", false),
            ))
            .child(
                ui.setting_row(
                    "g-set-step",
                    "Code font size",
                    Some("At its most: + is off".into()),
                    ui.stepper("g-stepper", div().flex().justify_end().child("40"))
                        .on_down(Some(|_: &ClickEvent, _: &mut Window, _: &mut App| {}))
                        .on_up(None::<fn(&ClickEvent, &mut Window, &mut App)>)
                        .build(),
                ),
            );
        self.gallery_section("Switches, steppers and settings", body)
    }

    /// A card, a popover, a composer.
    fn gallery_surfaces(&self, gallery: &Gallery, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let [ann, codex, ..] = faces();
        let card = ui
            .card_padded(space::S6)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S6))
                    .child(ui.avatar(&codex, face::POST))
                    .child("Codex")
                    .child(ui.tag("agent", Tone::Neutral)),
            )
            .child("A card in a panel: the editor's surface, the faint edge, radius 6.")
            .child(ui.card_separator())
            .child(
                ui.list_row("g-card-row")
                    .leading(ui.status_icon(Status::Success, ICON))
                    .title("A row on the card's surface")
                    .on(self.theme.editor)
                    .build(),
            );
        let weak = cx.entity().downgrade();
        let popover = if gallery.popover {
            ui.popover()
                .track_focus(&gallery.focus)
                .dismissed_by(move |_, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        if let Some(g) = &mut this.gallery {
                            g.popover = false;
                        }
                        cx.notify();
                    });
                })
                .child(
                    ui.popover_header("Ann Lee")
                        .child(ui.icon_button("g-pop-follow", IconName::Users).build()),
                )
                .child(
                    ui.popover_section(true).child(
                        div()
                            .flex()
                            .items_center()
                            .gap(ui.z(AVATAR_GAP))
                            .child(ui.avatar(&ann, face::CARD))
                            .child("Editor, in loop_sum"),
                    ),
                )
                .child(
                    ui.popover_section(false).child(
                        div().flex().justify_end().gap(ui.z(space::S6)).child(
                            ui.button("g-pop-remove", Kind::Danger)
                                .label("Remove\u{2026}")
                                .build(),
                        ),
                    ),
                )
                .into_any_element()
        } else {
            ui.button("g-pop-open", Kind::Secondary)
                .label("Open the popover")
                .build()
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    if let Some(g) = &mut this.gallery {
                        g.popover = true;
                        window.focus(&g.focus, cx);
                    }
                    cx.notify();
                }))
                .into_any_element()
        };
        div()
            .flex()
            .flex_col()
            .gap(ui.z(GROUP_GAP))
            .child(self.gallery_section("Card", card))
            .child(self.gallery_section("Popover", popover))
            .child(self.gallery_section("Composer", self.gallery_composer(gallery)))
            .child(
                div()
                    .px(ui.z(INSET))
                    .text_size(ui.z(SMALL))
                    .text_color(hsla(self.theme.text_placeholder))
                    .child("BINBUN_UI_GALLERY: the components on binbun's scales."),
            )
    }

    /// A reference chip, the `@` completion's menu, a composer.
    fn gallery_composer(&self, gallery: &Gallery) -> Div {
        let ui = self.ui();
        let [ann, codex, ..] = faces();
        let send = ui
            .icon_button("g-send", IconName::SendHorizontal)
            .enabled(false)
            .keeps_focus()
            .build();
        let mention = ui
            .icon_button("g-mention", IconName::AtSign)
            .keeps_focus()
            .build();
        let completion = ui.completion_menu([
            ui.completion_row(
                "g-complete-codex",
                ui.avatar(&codex, face::POST),
                "Codex",
                "agent \u{b7} online",
                true,
            ),
            ui.completion_row(
                "g-complete-ann",
                ui.avatar(&ann, face::POST),
                "Ann Lee",
                "editor",
                false,
            ),
        ]);
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap(ui.z(space::S6))
            .child(ui.reference(
                "g-reference",
                IconName::Link,
                "References to checked_add",
                false,
            ))
            .child(completion.w_full())
            .child(
                div()
                    .w_full()
                    .rounded(ui.z(RADIUS))
                    .overflow_hidden()
                    .child(
                        ui.composer(&gallery.composer)
                            .tool(mention)
                            .send(send, "\u{23ce} send")
                            .build(),
                    ),
            )
    }
}

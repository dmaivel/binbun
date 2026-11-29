//! binbun's interface scales as named constants: logical pixels at
//! `ui_scale` 1, zoomed by [`super::Ui::z`]. A component sizes, spaces,
//! rounds and sets type with these alone.

pub use crate::workspace::{ICON, ICON_BUTTON};

// ---- type (size, then line height) ----
//
// Body text (row titles, posts, menu items, labels) is the UI font's own
// size and line (`ui_font_size`, 13 and 17 by default), set on the
// window's root: a component leaves it as it is.

/// A detail's title (a finding's): 16 px semibold.
pub const HEADLINE: f32 = 16.0;
/// A headline's line.
pub const HEADLINE_LINE: f32 = 22.0;
/// Meta lines, section and day headers, key labels, counts: 11.5 px.
pub const SMALL: f32 = 11.5;
/// A small line.
pub const SMALL_LINE: f32 = 15.0;
/// A tag's text (sparingly: prefer an icon).
pub const TAG: f32 = 11.0;
/// Code in cards, quotes and diffs (13 in panes, the code font's own).
pub const CODE_CARD: f32 = 12.0;

// ---- spacing: the scale's steps ----

/// The spacing scale: 2, 4, 6, 8, 10, 12, 16, 24 and nothing between.
pub mod space {
    /// 2: stacked lines, a control's neighbours.
    pub const S2: f32 = 2.0;
    /// 4: a row's distance from its list's edge, a header's below.
    pub const S4: f32 = 4.0;
    /// 6: a row's inset, icon to text.
    pub const S6: f32 = 6.0;
    /// 8: avatar to name, a card's inset.
    pub const S8: f32 = 8.0;
    /// 10: a panel's inset, between groups.
    pub const S10: f32 = 10.0;
    /// 12: above a section header.
    pub const S12: f32 = 12.0;
    /// 16: between a detail's parts.
    pub const S16: f32 = 16.0;
    /// 24: between a dialog's parts.
    pub const S24: f32 = 24.0;
}

/// A panel's inset.
pub const INSET: f32 = space::S10;
/// A row's distance from its list's edges.
pub const ROW_OUTSIDE: f32 = space::S4;
/// Between two rows of a list of described rows (settings, key bindings):
/// a gap, never a line, never flush.
pub const ROW_GAP: f32 = space::S4;
/// A row's inset.
pub const ROW_INSIDE: f32 = space::S6;
/// An icon to its text.
pub const ICON_GAP: f32 = space::S6;
/// An avatar to its name.
pub const AVATAR_GAP: f32 = space::S8;
/// Between stacked lines.
pub const STACK_GAP: f32 = space::S2;
/// Between groups.
pub const GROUP_GAP: f32 = space::S10;
/// Above a section header in a list.
pub const HEADER_ABOVE: f32 = space::S12;
/// Below a section header in a list.
pub const HEADER_BELOW: f32 = space::S4;
/// Where a row's second line and its open part start: under its title,
/// past its leading icon.
pub const UNDER_TITLE: f32 = ICON + ICON_GAP;

// ---- sizes ----

/// A one-line row, a tree row.
pub const ROW: f32 = 22.0;
/// A two-line row: a body line, a stacked gap and a small line in it.
pub const ROW_TWO: f32 = 41.0;
/// A menu item.
pub const MENU_ITEM: f32 = 24.0;
/// A control: a segmented control, a ghost button, a dropdown.
pub const CONTROL: f32 = 20.0;
/// A control's distance from every edge it faces (a bar's border, a
/// divider, a panel's edge): a toolbar is its control and this above
/// and below.
pub const CONTROL_INSET: f32 = space::S6;
/// An icon in a meta line, a chevron, a gutter mark.
pub const ICON_SMALL: f32 = 12.0;
/// A tree row's indent per level, and its disclosure's slot.
pub const INDENT: f32 = 16.0;
/// A setting's row: its label and its control, a field's or a
/// dropdown's 22 with [`CONTROL_INSET`] above and below.
pub const SETTING_ROW: f32 = ICON_BUTTON + 2.0 * CONTROL_INSET;
/// A setting's row with its description under its label: the two lines
/// and [`CONTROL_INSET`] above and below them (a 22 control centred, 11
/// from its ends).
pub const SETTING_ROW_TWO: f32 = 44.0;

/// The avatars' sizes.
pub mod face {
    /// In a meta line.
    pub const META: f32 = 14.0;
    /// In post and message headers, menus, the title bar's pile.
    pub const POST: f32 = 16.0;
    /// In people rows.
    pub const ROW: f32 = 20.0;
    /// In a person's card.
    pub const CARD: f32 = 32.0;
}

/// How far a facepile's avatars overlap.
pub const PILE_OVERLAP: f32 = space::S4;
/// A dot: unread, a mention, someone online.
pub const DOT: f32 = 6.0;
/// The ring of the surface's colour parting overlapping avatars (and an
/// online dot from its avatar).
pub const RING: f32 = 1.5;

// ---- radii ----

/// Rows, controls, chips and fields.
pub const RADIUS: f32 = 4.0;
/// A card in a panel.
pub const RADIUS_CARD: f32 = 6.0;
/// What is elevated: menus, popovers, toasts, dialogs.
pub const RADIUS_ELEVATED: f32 = 8.0;

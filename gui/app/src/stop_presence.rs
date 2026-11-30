//! Someone else's stop in the window (a peer's own program or an
//! agent's, debugged in their process; never its values): a badge on
//! their avatar, the stop's words on their card, and, while this window
//! follows them, their stop line in the listing and the C.
//!
//! The line is in their colour, not the stop line's accent nor a caller
//! frame's: the accent's line is this person's own stop and the caller
//! line a frame of it, and either would say this window's program
//! stopped there. Presence draws whose by colour (each one's caret and
//! line in theirs); the stop's arrow in the debug column says it is a
//! stop, and their avatar on it says whose without its hue. Their band
//! is their colour as a line wash (`Theme::wash`), the changed lines'
//! washes; the theme's checks keep text readable on it and it apart from
//! the stop line for every avatar colour.

use binbun_gui_view::cdoc::CDocument;
use binbun_gui_view::collab::{Avatar, Person, avatar_rgb};
use binbun_gui_view::debug_marks::Arrow;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::{LineKind, Listing};
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Div};

use crate::theme::{derive, solid};
use crate::ui::breakpoint::{Breakpoint, Pointer};
use crate::workspace::Workspace;

/// The stop line of the one this window follows.
#[derive(Clone, Debug, PartialEq)]
pub struct FollowedStop {
    /// Its static address in the binary.
    pub address: u64,
    /// Its row's band: their colour as a line wash.
    pub band: u32,
    /// Their avatar: its colour the arrow's, its face on it.
    pub avatar: Avatar,
}

impl Workspace {
    /// The stop line this window shows: the one it follows, stopped in
    /// this binary.
    pub(crate) fn followed_stop(&self) -> Option<FollowedStop> {
        let (key, address) = self.collab.follow.stop_shown()?;
        let person = self.collab.people.iter().find(|p| p.key == key)?;
        if person.stop.as_ref()?.in_binary() != Some(address) {
            return None;
        }
        let avatar = person.avatar(&self.collab.colours);
        let rgba = (avatar_rgb(avatar.slot, self.theme.dark) << 8) | 0xff;
        Some(FollowedStop {
            address,
            band: derive::someones_line(self.theme, solid(self.theme.editor), rgba),
            avatar,
        })
    }

    /// `stop` if it is on listing row `n` (the instruction at its
    /// address).
    pub(crate) fn followed_on_row<'a>(
        stop: Option<&'a FollowedStop>,
        listing: &Listing,
        n: u64,
    ) -> Option<&'a FollowedStop> {
        let stop = stop?;
        listing
            .line(n)
            .filter(|l| l.kind == LineKind::Instruction && l.address == stop.address)
            .map(|_| stop)
    }

    /// The line of `document` `stop` is on, if it is in its function
    /// ([`CDocument::line_for`], as one's own stop line).
    pub(crate) fn followed_c_line(
        &self,
        stop: Option<&FollowedStop>,
        document: &CDocument,
    ) -> Option<usize> {
        let address = stop?.address;
        self.listing
            .as_ref()
            .and_then(|l| l.function_of(address))
            .filter(|(f, _)| *f == document.function)
            .and_then(|_| document.line_for(address))
    }

    /// What a row's debug column points with: this window's `arrow`, else
    /// the `followed` stop's.
    pub(crate) fn pointer(
        arrow: Option<Arrow>,
        followed: Option<&FollowedStop>,
    ) -> Option<Pointer<'_>> {
        match (arrow, followed) {
            (Some(arrow), _) => Some(Pointer::Own(arrow)),
            (None, Some(stop)) => Some(Pointer::Theirs(&stop.avatar)),
            (None, None) => None,
        }
    }

    /// Row `n`'s cell of pane `id`'s debug column (the listing's, the
    /// C's), its row's colour as drawn `ground`: this window's `arrow`,
    /// else the followed stop's (`followed`), the breakpoint, the ghost
    /// where it could be set (`settable`).
    pub(crate) fn debug_cell(
        &self,
        (id, n): (PaneId, u64),
        (arrow, followed): (Option<Arrow>, Option<&FollowedStop>),
        glyph: Option<Breakpoint>,
        settable: bool,
        (ground, row_h): (u32, f32),
    ) -> Option<AnyElement> {
        let ghost = settable && glyph.is_none() && self.ghost_row(id) == Some(n);
        self.ui()
            .debug_cell_in(Self::pointer(arrow, followed), glyph, ghost, ground, row_h)
            .map(IntoElement::into_any_element)
    }

    /// `person`'s debugging badge while their program is stopped: the
    /// stop's arrow in their colour, edged in `surface` (what the avatar
    /// sits on), over the bottom right of their avatar `face` across.
    pub(crate) fn stop_badge(&self, person: &Person, face: f32, surface: u32) -> Option<Div> {
        person.stop.as_ref()?;
        let avatar = person.avatar(&self.collab.colours);
        Some(self.ui().stop_badge_of(&avatar, face, surface))
    }

    /// What `person`'s card says of their stop: `stopped at
    /// count_request+20h · breakpoint`, the function named as the views
    /// name it.
    pub(crate) fn stop_text(&self, person: &Person) -> Option<String> {
        let stop = person.stop.as_ref()?;
        let function = stop.in_binary().and_then(|address| {
            let listing = self.listing.as_ref()?;
            let (_, entry) = listing.function_of(address)?;
            let name = self
                .session
                .as_ref()
                .and_then(|s| listing.shown_name(entry, s.overlay()).map(str::to_owned))
                .unwrap_or_else(|| format!("sub_{entry:X}"));
            Some((name, entry))
        });
        Some(
            stop.text(
                function
                    .as_ref()
                    .map(|(name, entry)| (name.as_str(), *entry)),
            ),
        )
    }
}

//! The C pane's folds ([`binbun_gui_view::cdoc::folds`]): each C tab's
//! own, kept with the tab (whichever pane shows it, saved with the
//! layout); the rows they leave (the scroll counts rows, the line numbers
//! never change); Fold, Unfold, Fold All and Unfold All; and the landing
//! rule: a cursor, a find, a jump, the sync or a link landing on a folded
//! line opens the folds hiding it (no other), the lines above staying
//! where they were.

use std::sync::Arc;

use binbun_gui_view::cdoc::CDocument;
use binbun_gui_view::cdoc::folds::{Folds, Region, Shown};
use binbun_gui_view::commands::Command;
use binbun_gui_view::layout::PaneId;
use gpui_kit::{Context, Window};

use crate::workspace::{TabKind, Workspace};

impl Workspace {
    /// Pane `id`'s C document, if its active tab is a C tab showing one.
    pub(crate) fn c_document(&self, id: PaneId) -> Option<Arc<CDocument>> {
        let kind = self.layout.active(id)?;
        matches!(kind, TabKind::C { .. })
            .then(|| self.document(kind).cloned())
            .flatten()
    }

    /// The folds of pane `id`'s active C tab, if it has any.
    pub(crate) fn c_folds(&self, id: PaneId) -> Option<&Folds> {
        self.places.folds(self.layout.active_tab(id)?)
    }

    /// The rows pane `id` shows of `document` under its tab's folds.
    pub(crate) fn c_shown(&self, id: PaneId, document: &CDocument) -> Shown {
        match self.c_folds(id) {
            Some(folds) => Shown::new(&document.regions, folds, document.lines.len()),
            None => Shown::all(document.lines.len()),
        }
    }

    /// How many rows pane `id`'s C has (its lines not folded away).
    pub(crate) fn c_rows_total(&self, id: PaneId) -> u64 {
        self.c_document(id)
            .map_or(0, |d| self.c_shown(id, &d).rows() as u64)
    }

    /// Changes pane `id`'s folds over `document` by `change` (whether it
    /// changed them): the line at the top stays there (a fold opened or
    /// closed above it moves nothing), and a cursor folded away goes to
    /// its fold's header. Whether they changed.
    pub(crate) fn c_refold(
        &mut self,
        id: PaneId,
        document: &CDocument,
        change: impl FnOnce(&mut Folds, &[Region]) -> bool,
    ) -> bool {
        let Some(tab) = self.layout.active_tab(id) else {
            return false;
        };
        let before = self.c_shown(id, document);
        if !change(self.places.folds_mut(tab), &document.regions) {
            return false;
        }
        let after = self.c_shown(id, document);
        let Some(state) = self.panes.get_mut(&id) else {
            return true;
        };
        state.c.scroll.smooth.stop();
        if let Some(top) = usize::try_from(state.c.scroll.anchor.line)
            .ok()
            .and_then(|row| before.line(row))
        {
            state.c.scroll.anchor.line = after.row(top) as u64;
        }
        if after.hides(state.c.line) {
            // The selection's other end stays where it was.
            let header = after.shown(state.c.line);
            let len = document.line_text(header).chars().count();
            state.c.line = header;
            state.c.column = state.c.column.min(len);
            state.c.span = None;
        }
        true
    }

    /// Opens the folds of pane `id`'s C hiding line `n` of `document`;
    /// whether any was.
    pub(crate) fn c_unfold_to(&mut self, id: PaneId, document: &CDocument, n: usize) -> bool {
        self.c_refold(id, document, |folds, regions| folds.open_to(regions, n))
    }

    /// Puts line `n` of pane `id`'s C (`document`) in view, `margin` rows
    /// from an edge, the folds hiding it opened first.
    pub(crate) fn c_reveal(&mut self, id: PaneId, document: &CDocument, n: usize, margin: u64) {
        self.c_unfold_to(id, document, n);
        let rows = self.rows(id, self.settings.c_line_height);
        let shown = self.c_shown(id, document);
        if let Some(state) = self.panes.get_mut(&id) {
            state
                .c
                .scroll
                .reveal(shown.row(n) as u64, shown.rows() as u64, rows, margin);
        }
    }

    /// Pane `id`'s C cursor landed (a click elsewhere, a link, a
    /// follower's move): the folds hiding its line open, and it is
    /// brought into view if they did.
    pub(crate) fn c_cursor_landed(&mut self, id: PaneId) {
        let (Some(document), Some(line)) =
            (self.c_document(id), self.panes.get(&id).map(|s| s.c.line))
        else {
            return;
        };
        if self.c_shown(id, &document).hides(line) {
            self.c_reveal(id, &document, line, 2);
        }
    }

    /// Opens or folds the fold line `n` of pane `id`'s C heads (a click on
    /// its chevron or its summary).
    pub(crate) fn c_toggle_fold(&mut self, id: PaneId, n: usize) {
        if let Some(document) = self.c_document(id) {
            self.c_refold(id, &document, |folds, regions| {
                folds.toggle_at(regions, n);
                true
            });
        }
    }

    /// Whether the focused C's cursor is in a block not folded yet, and
    /// whether it is on a folded block's header (Fold's and Unfold's
    /// states).
    pub(crate) fn c_fold_facts(&self) -> (bool, bool) {
        let id = self.layout.focused();
        let (Some(document), Some(line)) =
            (self.c_document(id), self.panes.get(&id).map(|s| s.c.line))
        else {
            return (false, false);
        };
        let folds = self.c_folds(id);
        let folded = |key| folds.is_some_and(|f| f.is_folded(key));
        let foldable = document
            .regions
            .iter()
            .any(|r| r.holds(line) && !folded(&r.key));
        let open = document
            .regions
            .iter()
            .any(|r| r.header == line && folded(&r.key));
        (foldable, open)
    }

    /// Runs the C's fold commands in the focused pane; whether `command`
    /// is one.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "the C's folds take four of the registry's commands; `run` the rest"
    )]
    pub(crate) fn c_fold_command(
        &mut self,
        command: Command,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let change: fn(&mut Folds, &[Region], usize) -> bool = match command {
            Command::Fold => |folds, regions, n| folds.fold_at(regions, n).is_some(),
            Command::Unfold => |folds, regions, n| folds.open_at(regions, n),
            Command::FoldAll => |folds, regions, _| folds.fold_all(regions),
            Command::UnfoldAll => |folds, regions, _| folds.open_all(regions),
            _ => return false,
        };
        let id = self.layout.focused();
        let (Some(document), Some(line)) =
            (self.c_document(id), self.panes.get(&id).map(|s| s.c.line))
        else {
            return true;
        };
        self.c_refold(id, &document, |folds, regions| change(folds, regions, line));
        cx.notify();
        true
    }
}

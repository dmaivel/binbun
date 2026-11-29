//! The C's variables in the listing and the unified listing, under the
//! View setting `listing.variables` (one switch, on by default): what a
//! register operand holds, told by a hover card after the peek delay (the
//! session's [`Variables`] of its function: what its own writes leave there
//! where the instruction writes it, else what the rows put there on
//! arrival); each function's frame layout under its header, folded to its
//! fold row until opened (the functions open kept in the layout); the
//! operands holding a variable lit while it is selected or hovered in the
//! C, and the variable's uses lit in the C when an operand holding it is
//! selected in the listing (the synced scroll as it is).
//!
//! [`Variables`]: binbun_session::variables::Variables

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use binbun_gui_view::cdoc::CDocument;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::Token;
use binbun_gui_view::{CTokenKind, Node, VarId};
use binbun_session::variables::Frame;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Context, FontWeight, Pixels, Point, Task, Window, div};

use crate::highlight::Highlight;
use crate::theme::hsla;
use crate::ui::scale::{CODE_CARD, SMALL, STACK_GAP, space};
use crate::workspace::{CHighlight, Link, Workspace};

/// A register operand under the pointer, which its hover card is for.
#[derive(Clone, Debug, PartialEq)]
pub struct RegisterAt {
    /// The pane.
    pub pane: PaneId,
    /// Its row there (a listing line, a unified listing's row).
    pub row: u64,
    /// The token, by its index in the line's rendering.
    pub token: usize,
    /// The instruction's address.
    pub address: u64,
    /// Its function's entry.
    pub entry: u64,
    /// The register as the operand writes it (`edi`).
    pub name: String,
    /// The token's top left in the window, and the row's height: the
    /// card goes under it.
    pub top: Point<Pixels>,
    /// The row's height.
    pub row_h: f32,
}

impl RegisterAt {
    /// Whether it is `other`'s token.
    fn same(&self, other: &Self) -> bool {
        (self.pane, self.row, self.token) == (other.pane, other.row, other.token)
    }
}

/// The variables' state in the window: the frames open, the register
/// hovered and its card.
#[derive(Default)]
pub struct VariablesUi {
    /// The functions whose frame layout is open, by entry.
    pub open: BTreeSet<u64>,
    /// The register operand under the pointer.
    pointed: Option<RegisterAt>,
    /// The register whose card is open.
    card: Option<RegisterAt>,
    /// Opens the card after the peek delay.
    task: Option<Task<()>>,
}

impl Workspace {
    /// The frames the listing lays (the overlay's, while the listing shows
    /// the variables).
    pub fn laid_frames(&self) -> BTreeMap<u64, Frame> {
        match &self.session {
            Some(session) if self.settings.variables => session.overlay().frames.clone(),
            Some(_) | None => BTreeMap::new(),
        }
    }

    /// Opens function `entry`'s frame layout, or folds it; the listing's
    /// lines laid again.
    pub fn toggle_frame(&mut self, entry: u64) {
        if !self.variables.open.remove(&entry) {
            self.variables.open.insert(entry);
        }
        self.lay_lines();
    }

    /// Lays the listing's lines again if its frames are not those to lay
    /// now (a function's C printed brings its frame; the listing, shared,
    /// is copied only then).
    pub fn lay_frames(&mut self) {
        let frames = self.laid_frames();
        let laid = self
            .listing
            .as_ref()
            .is_none_or(|listing| listing.frames_laid(&frames, &self.variables.open));
        if !laid {
            self.lay_lines();
        }
    }

    /// The variable whose operands are lit, with the C it is of: the one
    /// hovered in the C, else the one selected in a C pane (the focused
    /// one's first). None while the listing does not show the variables.
    pub fn lit_variable(&self) -> Option<(Arc<CDocument>, VarId)> {
        if !self.settings.variables {
            return None;
        }
        let session = self.session.as_ref()?;
        if let Some(Link::C {
            function,
            view,
            span,
            ..
        }) = &self.link
            && let Some(document) = session.document(*function, *view)
            && let Some(var) = document.variable(*span)
        {
            return Some((Arc::clone(document), var));
        }
        let focused = self.layout.focused();
        let mut panes: Vec<PaneId> = self.layout.panes().map(|p| p.id).collect();
        panes.sort_by_key(|&id| id != focused);
        panes.into_iter().find_map(|id| {
            let document = self.c_document_of(id)?;
            match self.panes.get(&id)?.c.highlight {
                Some(CHighlight::Node(Node::Var(var))) => Some((document, var)),
                Some(CHighlight::Node(_) | CHighlight::Text(_)) | None => None,
            }
        })
    }

    /// The C pane `id` shows, if it shows C.
    fn c_document_of(&self, id: PaneId) -> Option<Arc<CDocument>> {
        let pane = self.layout.pane(id)?;
        self.document(&pane.tabs.get(pane.active)?.content).cloned()
    }

    /// Token `token` of the listing's line of the instruction at `address`
    /// (of the function at `entry`) pressed: each C pane showing the
    /// function lights the variable it holds there (its uses, as a press
    /// on its name does), or drops a variable it lit for one that holds
    /// none. Whether it holds one in any (the listing's own highlight of
    /// equal text is not wanted then).
    pub fn select_operand(&mut self, entry: u64, address: u64, token: &Token) -> bool {
        if !self.settings.variables {
            return false;
        }
        let ids: Vec<PaneId> = self.layout.panes().map(|p| p.id).collect();
        let mut held = false;
        for id in ids {
            let Some(document) = self.c_document_of(id).filter(|d| d.entry == entry) else {
                continue;
            };
            let var = document.operand_variable(address, token);
            let Some(state) = self.panes.get_mut(&id) else {
                continue;
            };
            match var {
                Some(var) => {
                    state.c.highlight = Some(CHighlight::Node(Node::Var(var)));
                    held = true;
                }
                None => {
                    if matches!(state.c.highlight, Some(CHighlight::Node(Node::Var(_)))) {
                        state.c.highlight = None;
                    }
                }
            }
        }
        held
    }

    /// The tokens of `tokens` (the listing's line of the instruction at
    /// `address`) holding the lit variable `lit` ([`Self::lit_variable`]):
    /// none for an instruction of another function.
    pub fn lit_operands(
        &self,
        lit: Option<&(Arc<CDocument>, VarId)>,
        address: u64,
        tokens: &[Token],
    ) -> Vec<usize> {
        let Some((document, var)) = lit else {
            return Vec::new();
        };
        let ours = self
            .listing
            .as_ref()
            .and_then(|listing| listing.function_of(address))
            .is_some_and(|(_, entry)| entry == document.entry);
        if !ours {
            return Vec::new();
        }
        document.operands_holding(address, tokens, *var)
    }

    /// The register operand `at` under the pointer (or none): its card
    /// opens after the peek delay and closes once the pointer leaves it.
    pub fn hover_register(
        &mut self,
        at: Option<RegisterAt>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(at) = at.filter(|_| self.settings.variables) else {
            self.variables.pointed = None;
            self.variables.task = None;
            if self.variables.card.take().is_some() {
                cx.notify();
            }
            return;
        };
        if self.variables.card.as_ref().is_some_and(|c| c.same(&at)) {
            return;
        }
        if self.variables.pointed.as_ref().is_some_and(|p| p.same(&at)) {
            return;
        }
        if self.variables.card.take().is_some() {
            cx.notify();
        }
        self.variables.pointed = Some(at);
        let delay = Duration::from_millis(u64::from(self.settings.peek_delay_ms));
        self.variables.task = Some(cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |this, cx| {
                this.variables.task = None;
                this.variables.card.clone_from(&this.variables.pointed);
                cx.notify();
            });
        }));
    }

    /// Closes the register's card (a press, a scroll).
    pub fn close_register_card(&mut self) {
        self.variables.card = None;
        self.variables.pointed = None;
        self.variables.task = None;
    }

    /// The register's hover card, if open: what the register holds at its
    /// instruction (`rdi · buf · char *`, a line per variable), after the
    /// instruction where its own writes write it, or that it holds none.
    pub fn render_register_card(&self) -> Option<AnyElement> {
        let card = self.variables.card.as_ref()?;
        let variables = self
            .session
            .as_ref()?
            .overlay()
            .variables
            .get(&card.entry)
            .cloned()?;
        let holding = variables.register(card.address, &card.name);
        let ui = self.ui();
        let theme = self.theme;
        let dot = || div().text_color(hsla(theme.text_placeholder)).child(" · ");
        let register = holding.map_or(card.name.as_str(), |h| h.register);
        let written = holding.is_some_and(|h| h.written);
        let held = holding.map_or(&[][..], |h| h.held);
        let mut lines: Vec<AnyElement> = held
            .iter()
            .map(|held| {
                div()
                    .flex()
                    .whitespace_nowrap()
                    .child(
                        div()
                            .text_color(hsla(theme.register))
                            .child(held.place.clone()),
                    )
                    .child(dot())
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hsla(theme.c_kind(CTokenKind::Local)))
                            .child(held.variable.name.clone()),
                    )
                    .when(!held.variable.ty.is_empty(), |d| {
                        d.child(dot()).child(
                            div()
                                .text_color(hsla(theme.c_kind(CTokenKind::Type)))
                                .child(held.variable.ty.clone()),
                        )
                    })
                    .into_any_element()
            })
            .collect();
        if lines.is_empty() {
            let none = if written {
                "holds no variable after it"
            } else {
                "holds no variable here"
            };
            lines.push(
                div()
                    .flex()
                    .whitespace_nowrap()
                    .child(
                        div()
                            .text_color(hsla(theme.register))
                            .child(register.to_owned()),
                    )
                    .child(dot())
                    .child(div().text_color(hsla(theme.text_muted)).child(none))
                    .into_any_element(),
            );
        }
        let popover = ui.popover().id("register-card").child(
            div()
                .flex()
                .flex_col()
                .gap(ui.z(STACK_GAP))
                .px(ui.z(space::S10))
                .py(ui.z(space::S8))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(ui.z(STACK_GAP))
                        .font_family(self.settings.code_font.clone())
                        .text_size(ui.z(CODE_CARD))
                        .children(lines),
                )
                .when(written && !held.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(ui.z(SMALL))
                            .text_color(hsla(theme.text_placeholder))
                            .child("after this instruction"),
                    )
                }),
        );
        Some(self.under_row(card.top, card.row_h, popover.into_any_element()))
    }
}

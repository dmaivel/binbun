//! Guard clauses: [`guards`].
//!
//! Also where `A` goes on into `R` and `R` is a short exit (at most
//! [`COPIED`] statements that never go on): `if (!c) { R' } A R`, `R'` a
//! copy of `R` (fresh statements with the originals' provenance, as
//! [`super::Exits`] copies an exit; in the same block, so the same `Try`).
//!
//! `if (c) { A } R`, where `A` never goes on, `R` is the rest of the
//! block (no label in it, and it never goes on either) and `R` is smaller
//! than `A`, becomes `if (!c) { R } A`: the short way out first, the long
//! code one level less deep. Control that took the `if` runs `A` as
//! before, control that did not runs `R` and leaves as before; neither
//! falls out of the block, so nothing after it changes.
//!
//! Where falling out of the block is a jump of its own (the body of a
//! function returning nothing: `return`; a loop's body: `continue`), `R`
//! may go on, the jump then ending the guard (`if (!c) { R; return; }
//! A`), and an `if` ending the block with code enough (`if (c) { A }`,
//! `A` going on or not) becomes `if (!c) return; A`. The `if` keeps
//! its provenance, its condition negated as refinement negates one (the
//! structure check does not compare which way a decision goes; the
//! differential check does). The same with `A` in the `else` arm and the
//! `then` empty, the condition kept.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::mem;

use binbun_ast::ir::{Block, Function, Stmt, StmtId};

use super::exits::copy_block;
use super::refine::{falls, negate};

/// Statements nested deeper than this are left as they are.
const DEPTH: usize = 1000;

/// The statements an `if` ending a block has at least to become a
/// guard clause with nothing but the block's own way out in it.
const LONG: usize = 3;

/// The statements a short exit copied as a guard has at most.
const COPIED: usize = 12;

/// Guard clauses made in one block at most (each moves code out of an
/// arm, which may hold another).
const ROUNDS: usize = 16;

/// Turns the `if`s of `function` that fit into guard clauses (see the
/// module documentation), inner blocks first. Returns how many.
pub(super) fn guards(function: &mut Function) -> usize {
    let mut broken = BTreeSet::new();
    let mut work = function.body.clone();
    while let Some(id) = work.pop() {
        if let Some(stmt) = function.stmt(id) {
            if let Stmt::Break(target) = *stmt {
                broken.insert(target);
            }
            for inner in stmt.blocks() {
                work.extend_from_slice(inner);
            }
        }
    }
    let mut guard = Guard {
        function,
        broken,
        count: 0,
    };
    let body = mem::take(&mut guard.function.body);
    let end = guard
        .function
        .returns
        .is_none()
        .then_some(Stmt::Return(None));
    guard.function.body = guard.block(body, end.as_ref(), 0);
    guard.count
}

struct Guard<'f> {
    function: &'f mut Function,
    /// The loops a `break` names (for [`falls`]).
    broken: BTreeSet<StmtId>,
    count: usize,
}

impl Guard<'_> {
    /// `block` with its guard clauses, `end` the jump falling out of it
    /// is (if one).
    fn block(&mut self, mut block: Block, end: Option<&Stmt>, depth: usize) -> Block {
        if depth > DEPTH {
            return block;
        }
        for &id in &block {
            self.inner(id, depth);
        }
        for _ in 0..ROUNDS {
            let Some(at) = (0..block.len()).find(|&at| self.fits(&block, at, end.is_some())) else {
                break;
            };
            self.turn(&mut block, at, end);
            self.count += 1;
        }
        block
    }

    /// The blocks statement `id` holds, each done.
    fn inner(&mut self, id: StmtId, depth: usize) {
        let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) else {
            return;
        };
        // A loop's body (a `for`'s last block) ends in going round.
        let round = stmt.is_loop().then_some(Stmt::Continue(id));
        let last = stmt.blocks().count().saturating_sub(1);
        let taken: Vec<Block> = stmt.blocks_mut().map(mem::take).collect();
        let done: Vec<Block> = taken
            .into_iter()
            .enumerate()
            .map(|(index, inner)| {
                let end = round.as_ref().filter(|_| index == last);
                self.block(inner, end, depth + 1)
            })
            .collect();
        if let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) {
            for (slot, inner) in stmt.blocks_mut().zip(done) {
                *slot = inner;
            }
        }
    }

    /// Whether `block[at]` is an `if` that becomes a guard clause, `ends`:
    /// whether falling out of the block is a jump of its own.
    fn fits(&self, block: &[StmtId], at: usize, ends: bool) -> bool {
        let function = &*self.function;
        let Some(Stmt::If {
            then, otherwise, ..
        }) = block.get(at).and_then(|&id| function.stmt(id))
        else {
            return false;
        };
        let arm = match (then.is_empty(), otherwise.is_empty()) {
            (false, true) => then,
            (true, false) => otherwise,
            (true, true) | (false, false) => return false,
        };
        let rest = block.get(at + 1..).unwrap_or_default();
        if rest.is_empty() {
            return ends && size(function, arm) >= LONG;
        }
        if falls(function, arm, &self.broken) {
            return !falls(function, rest, &self.broken)
                && copyable(function, rest)
                && size(function, rest) <= COPIED
                && size(function, rest) <= size(function, arm);
        }
        !falls(function, arm, &self.broken)
            && (ends || !falls(function, rest, &self.broken))
            && !labelled(function, rest)
            && size(function, rest) <= size(function, arm)
    }

    /// `if (c) { A } R` at `block[at]` → `if (!c) { R } A`, `R` ended by
    /// `end` where it goes on.
    fn turn(&mut self, block: &mut Block, at: usize, end: Option<&Stmt>) {
        let Some(&id) = block.get(at) else {
            return;
        };
        let Some(Stmt::If {
            condition,
            then,
            otherwise,
        }) = self.function.stmt(id).cloned()
        else {
            return;
        };
        let (condition, arm) = if otherwise.is_empty() {
            (negate(self.function, condition), then)
        } else {
            (condition, otherwise)
        };
        if falls(self.function, &arm, &self.broken)
            && !falls(
                self.function,
                block.get(at + 1..).unwrap_or_default(),
                &self.broken,
            )
        {
            // `A` goes on into `R`: the guard is a copy of `R`.
            let rest = block.get(at + 1..).unwrap_or_default().to_vec();
            let Some(copy) = copy_block(self.function, &rest) else {
                return;
            };
            if let Some(slot) = self.function.stmts.get_mut(id.0 as usize) {
                *slot = Stmt::If {
                    condition,
                    then: copy,
                    otherwise: Vec::new(),
                };
            }
            let after = block.split_off(at + 1);
            block.extend(arm);
            block.extend(after);
            return;
        }
        let mut rest: Block = block.drain(at + 1..).collect();
        if let Some(end) = end
            && falls(self.function, &rest, &self.broken)
        {
            let jump = self.function.add_stmt(end.clone());
            rest.push(jump);
        }
        if let Some(slot) = self.function.stmts.get_mut(id.0 as usize) {
            *slot = Stmt::If {
                condition,
                then: rest,
                otherwise: Vec::new(),
            };
        }
        block.extend(arm);
    }
}

/// The statements of `code` if it is a short exit (at most [`COPIED`]
/// statements, those inside counted, that never go on, of the kinds
/// [`copyable`] allows).
pub(super) fn exit(function: &Function, code: &[StmtId]) -> Option<Block> {
    (!code.is_empty()
        && size(function, code) <= COPIED
        && copyable(function, code)
        && !falls(function, code, &BTreeSet::new()))
    .then(|| code.to_vec())
}

/// Whether every statement of `block` (and of the blocks inside it) is
/// one a short exit copied as a guard may have: no jump (a copy would be
/// one more), loop, `switch`, label or `Try`.
fn copyable(function: &Function, block: &[StmtId]) -> bool {
    let mut work = block.to_vec();
    while let Some(id) = work.pop() {
        match function.stmt(id) {
            Some(
                Stmt::Assign { .. }
                | Stmt::Call { .. }
                | Stmt::Intrinsic { .. }
                | Stmt::Expr(_)
                | Stmt::Return(_)
                | Stmt::Trap(_)
                | Stmt::Unreachable
                | Stmt::Escape { .. },
            ) => {}
            Some(Stmt::If {
                then, otherwise, ..
            }) => {
                work.extend_from_slice(then);
                work.extend_from_slice(otherwise);
            }
            Some(
                Stmt::While { .. }
                | Stmt::DoWhile { .. }
                | Stmt::For { .. }
                | Stmt::Switch { .. }
                | Stmt::Break(_)
                | Stmt::Continue(_)
                | Stmt::Label(_)
                | Stmt::Goto(_)
                | Stmt::Try { .. }
                | Stmt::VaStart { .. },
            )
            | None => return false,
        }
    }
    true
}

/// Whether `block` holds a label (in the blocks inside it too).
fn labelled(function: &Function, block: &[StmtId]) -> bool {
    let mut work = block.to_vec();
    while let Some(id) = work.pop() {
        match function.stmt(id) {
            Some(Stmt::Label(_)) => return true,
            Some(stmt) => {
                for inner in stmt.blocks() {
                    work.extend_from_slice(inner);
                }
            }
            None => {}
        }
    }
    false
}

/// How many statements `block` has, those inside it counted.
fn size(function: &Function, block: &[StmtId]) -> usize {
    let mut count = 0;
    let mut work = block.to_vec();
    while let Some(id) = work.pop() {
        count += 1;
        if let Some(stmt) = function.stmt(id) {
            for inner in stmt.blocks() {
                work.extend_from_slice(inner);
            }
        }
    }
    count
}

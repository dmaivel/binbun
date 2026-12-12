//! Guard clauses: [`guards`].
//!
//! `if (c) { A } R`, where `A` never goes on, `R` is the rest of the
//! block (no label in it, and it never goes on either) and `R` is smaller
//! than `A`, becomes `if (!c) { R } A`: the short way out first, the long
//! code one level less deep. Control that took the `if` runs `A` as
//! before, control that did not runs `R` and leaves as before; neither
//! falls out of the block, so nothing after it changes. The `if` keeps
//! its provenance, its condition negated as refinement negates one (the
//! structure check does not compare which way a decision goes; the
//! differential check does). The same with `A` in the `else` arm and the
//! `then` empty, the condition kept.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::mem;

use binbun_ast::ir::{Block, Function, Stmt, StmtId};

use super::refine::{falls, negate};

/// Statements nested deeper than this are left as they are.
const DEPTH: usize = 1000;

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
    guard.function.body = guard.block(body, 0);
    guard.count
}

struct Guard<'f> {
    function: &'f mut Function,
    /// The loops a `break` names (for [`falls`]).
    broken: BTreeSet<StmtId>,
    count: usize,
}

impl Guard<'_> {
    fn block(&mut self, mut block: Block, depth: usize) -> Block {
        if depth > DEPTH {
            return block;
        }
        for &id in &block {
            self.inner(id, depth);
        }
        for _ in 0..ROUNDS {
            let Some(at) = (0..block.len()).find(|&at| self.fits(&block, at)) else {
                break;
            };
            self.turn(&mut block, at);
            self.count += 1;
        }
        block
    }

    /// The blocks statement `id` holds, each done.
    fn inner(&mut self, id: StmtId, depth: usize) {
        let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) else {
            return;
        };
        let taken: Vec<Block> = stmt.blocks_mut().map(mem::take).collect();
        let done: Vec<Block> = taken
            .into_iter()
            .map(|inner| self.block(inner, depth + 1))
            .collect();
        if let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) {
            for (slot, inner) in stmt.blocks_mut().zip(done) {
                *slot = inner;
            }
        }
    }

    /// Whether `block[at]` is an `if` that becomes a guard clause.
    fn fits(&self, block: &[StmtId], at: usize) -> bool {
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
        !rest.is_empty()
            && !falls(function, arm, &self.broken)
            && !falls(function, rest, &self.broken)
            && !labelled(function, rest)
            && size(function, rest) < size(function, arm)
    }

    /// `if (c) { A } R` at `block[at]` → `if (!c) { R } A`.
    fn turn(&mut self, block: &mut Block, at: usize) {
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
        let rest: Block = block.drain(at + 1..).collect();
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

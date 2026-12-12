//! A `break` or `continue` of an outer statement (C's `goto`) that goes
//! where control leaving the innermost loop or `switch` goes anyway
//! becomes that statement's own `break`: [`retarget`].
//!
//! Where control goes when a statement ends normally is read from what
//! follows it: past labels, a `break` or `continue` goes where it says; the
//! end of a loop's body goes round the loop (C's `continue`: a `for`'s
//! step, a `do`-`while`'s test); the end of an `if`'s arm or a `Try`'s
//! body goes where the statement does; the end of a `switch` arm that
//! does not fall through leaves the `switch`. A `break` of the innermost
//! loop or `switch` B leaves B and then goes there, so where that is the
//! outer `break` or `continue`'s target, `break` of B is the same jump.
//!
//! Else an outer `break` of a statement that a short exit follows in its
//! block (statements that never go on, at most a few, no jump, label or
//! loop among them: [`super::guards`]) becomes a copy of that exit, as
//! [`super::Exits`] copies one: control that took the `break` ran it and
//! stopped. Only where no `Try` body lies between the `break` and its
//! statement (the copy's calls would unwind to other handlers).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use binbun_ast::ir::{Block, Function, Stmt, StmtId};

use super::exits::copy_block;
use super::guards::exit;
use super::refine::falls;

/// Statements nested deeper than this are left as they are.
const DEPTH: usize = 1000;

/// Where control goes once a statement ends normally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// Out of the statement `break` names.
    Break(StmtId),
    /// Round the loop `continue` names.
    Continue(StmtId),
    /// Anywhere else.
    Other,
}

/// Rewrites the outer `break`s and `continue`s of `function` that go
/// where the innermost loop's or `switch`'s `break` goes (see the module
/// documentation). Returns how many it rewrote.
pub(super) fn retarget(function: &mut Function) -> usize {
    let mut walker = Walker {
        function,
        frames: Vec::new(),
        exits: BTreeMap::new(),
        tries: 0,
        depths: BTreeMap::new(),
        copied: BTreeSet::new(),
        count: 0,
    };
    let body = core::mem::take(&mut walker.function.body);
    walker.function.body = walker.block(body, Next::Other, 0);
    if !walker.copied.is_empty() {
        prune(walker.function, &walker.copied);
    }
    walker.count
}

struct Walker<'f> {
    function: &'f mut Function,
    /// The loops and `switch`es around, innermost last: the statement,
    /// whether a loop, and where control goes once it ends.
    frames: Vec<(StmtId, bool, Next)>,
    /// The short exit after each statement of `frames` that has one
    /// ([`super::guards::exit`]), by the statement.
    exits: BTreeMap<StmtId, Block>,
    /// How many `Try` bodies the code being read is in, and how many
    /// each statement of `exits` is in.
    tries: usize,
    depths: BTreeMap<StmtId, usize>,
    /// The statements an exit after which a `break` of was copied for.
    copied: BTreeSet<StmtId>,
    count: usize,
}

impl Walker<'_> {
    /// Where control goes once `block[at]` ends normally, `after` the
    /// block's own end.
    fn next(&self, block: &[StmtId], at: usize, after: Next) -> Next {
        for &id in block.get(at + 1..).unwrap_or_default() {
            match self.function.stmt(id) {
                Some(Stmt::Label(_)) => {}
                Some(&Stmt::Break(target)) => return Next::Break(target),
                Some(&Stmt::Continue(target)) => return Next::Continue(target),
                Some(_) | None => return Next::Other,
            }
        }
        after
    }

    /// `block` with its jumps rewritten, `after` where falling out of it
    /// goes.
    fn block(&mut self, block: Block, after: Next, depth: usize) -> Block {
        if depth > DEPTH {
            return block;
        }
        let mut out = Vec::with_capacity(block.len());
        for (at, &id) in block.iter().enumerate() {
            let next = self.next(&block, at, after);
            let Some(stmt) = self.function.stmt(id) else {
                out.push(id);
                continue;
            };
            match *stmt {
                Stmt::Break(target) => {
                    if let Some(copy) = self.jump(id, Next::Break(target)) {
                        out.extend(copy);
                        continue;
                    }
                }
                Stmt::Continue(target) => {
                    self.jump(id, Next::Continue(target));
                }
                Stmt::Assign { .. }
                | Stmt::Call { .. }
                | Stmt::Intrinsic { .. }
                | Stmt::Expr(_)
                | Stmt::If { .. }
                | Stmt::While { .. }
                | Stmt::DoWhile { .. }
                | Stmt::For { .. }
                | Stmt::Switch { .. }
                | Stmt::Label(_)
                | Stmt::Goto(_)
                | Stmt::Return(_)
                | Stmt::Trap(_)
                | Stmt::Unreachable
                | Stmt::Escape { .. }
                | Stmt::Try { .. }
                | Stmt::VaStart { .. } => {
                    let breakable = stmt.is_loop() || matches!(stmt, Stmt::Switch { .. });
                    if breakable
                        && let Some(exit) =
                            exit(self.function, block.get(at + 1..).unwrap_or_default())
                    {
                        self.exits.insert(id, exit);
                        self.depths.insert(id, self.tries);
                    }
                    self.inner(id, next, depth);
                }
            }
            out.push(id);
        }
        out
    }

    /// The blocks statement `id` holds, each done; `next`: where control
    /// goes once it ends.
    fn inner(&mut self, id: StmtId, next: Next, depth: usize) {
        let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) else {
            return;
        };
        let is_loop = stmt.is_loop();
        let switch = matches!(stmt, Stmt::Switch { .. });
        let try_ = matches!(stmt, Stmt::Try { .. });
        let fallthrough: Vec<bool> = if let Stmt::Switch { arms, .. } = stmt {
            arms.iter().map(|arm| arm.fallthrough).collect()
        } else {
            Vec::new()
        };
        let last = stmt.blocks().count().saturating_sub(1);
        let taken: Vec<Block> = stmt.blocks_mut().map(core::mem::take).collect();
        if is_loop || switch {
            self.frames.push((id, is_loop, next));
        }
        let done: Vec<Block> = taken
            .into_iter()
            .enumerate()
            .map(|(index, inner)| {
                // Falling out of each block: a loop's body goes round (a
                // `for`'s `init` and `step` anywhere else), a `switch`
                // arm leaves it unless it falls through, a `Try`'s body
                // goes on after it, its handlers elsewhere, an `if`'s arm
                // goes on after it.
                let end = if is_loop {
                    if index == last {
                        Next::Continue(id)
                    } else {
                        Next::Other
                    }
                } else if switch {
                    if fallthrough.get(index).copied().unwrap_or(true) {
                        Next::Other
                    } else {
                        Next::Break(id)
                    }
                } else if try_ && index > 0 {
                    Next::Other
                } else {
                    next
                };
                let guarded = try_ && index == 0;
                self.tries += usize::from(guarded);
                let done = self.block(inner, end, depth + 1);
                self.tries -= usize::from(guarded);
                done
            })
            .collect();
        if is_loop || switch {
            self.frames.pop();
        }
        if let Some(stmt) = self.function.stmts.get_mut(id.0 as usize) {
            for (slot, inner) in stmt.blocks_mut().zip(done) {
                *slot = inner;
            }
        }
    }

    /// `break` or `continue` statement `id`, going to `jump`: the
    /// innermost frame's `break` where it is an outer one going where
    /// that frame's statement goes once it ends; else, an outer `break`
    /// of a statement a short exit follows, a copy of that exit (returned,
    /// to stand in its place).
    fn jump(&mut self, id: StmtId, jump: Next) -> Option<Block> {
        let &(inner, _, after) = self.frames.last()?;
        let innermost_loop = self
            .frames
            .iter()
            .rev()
            .find(|&&(_, is_loop, _)| is_loop)
            .map(|&(stmt, _, _)| stmt);
        let outer = match jump {
            Next::Break(target) => target != inner,
            Next::Continue(target) => Some(target) != innermost_loop,
            Next::Other => false,
        };
        if !outer {
            return None;
        }
        if after == jump {
            let slot = self.function.stmts.get_mut(id.0 as usize)?;
            *slot = Stmt::Break(inner);
            self.count += 1;
            return None;
        }
        let Next::Break(target) = jump else {
            return None;
        };
        if self.depths.get(&target) != Some(&self.tries) {
            return None;
        }
        let exit = self.exits.get(&target)?.clone();
        let copy = copy_block(self.function, &exit)?;
        self.count += 1;
        self.copied.insert(target);
        Some(copy)
    }
}

/// Drops the exits after the statements of `copied` (each `break` of it
/// now a copy) that control no longer reaches: no `break` names the
/// statement and it never ends normally (a `while (1)`), so the code after
/// it is dead.
fn prune(function: &mut Function, copied: &BTreeSet<StmtId>) {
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
    let dead: BTreeSet<StmtId> = copied
        .iter()
        .copied()
        .filter(|&id| !broken.contains(&id) && !falls(function, &[id], &broken))
        .collect();
    if dead.is_empty() {
        return;
    }
    let cut = |function: &Function, block: &mut Block| {
        if let Some(at) = block.iter().position(|id| dead.contains(id)) {
            // What follows is the exit (no label in it): never reached.
            let rest = block.get(at + 1..).unwrap_or_default();
            if exit(function, rest).is_some() {
                block.truncate(at + 1);
            }
        }
    };
    let mut body = core::mem::take(&mut function.body);
    cut(function, &mut body);
    function.body = body;
    let mut work = function.body.clone();
    while let Some(id) = work.pop() {
        let Some(stmt) = function.stmts.get_mut(id.0 as usize) else {
            continue;
        };
        let mut taken: Vec<Block> = stmt.blocks_mut().map(core::mem::take).collect();
        for block in &mut taken {
            cut(function, block);
            work.extend_from_slice(block);
        }
        if let Some(stmt) = function.stmts.get_mut(id.0 as usize) {
            for (slot, block) in stmt.blocks_mut().zip(taken) {
                *slot = block;
            }
        }
    }
}

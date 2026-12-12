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

use alloc::vec::Vec;

use binbun_ast::ir::{Function, Stmt, StmtId};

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
        count: 0,
    };
    let body = walker.function.body.clone();
    walker.block(&body, Next::Other, 0);
    walker.count
}

struct Walker<'f> {
    function: &'f mut Function,
    /// The loops and `switch`es around, innermost last: the statement,
    /// whether a loop, and where control goes once it ends.
    frames: Vec<(StmtId, bool, Next)>,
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

    fn block(&mut self, block: &[StmtId], after: Next, depth: usize) {
        if depth > DEPTH {
            return;
        }
        for (at, &id) in block.iter().enumerate() {
            let next = self.next(block, at, after);
            let Some(stmt) = self.function.stmt(id).cloned() else {
                continue;
            };
            match stmt {
                Stmt::Break(target) => self.jump(id, Next::Break(target)),
                Stmt::Continue(target) => self.jump(id, Next::Continue(target)),
                Stmt::If {
                    then, otherwise, ..
                } => {
                    self.block(&then, next, depth + 1);
                    self.block(&otherwise, next, depth + 1);
                }
                Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                    self.frames.push((id, true, next));
                    self.block(&body, Next::Continue(id), depth + 1);
                    self.frames.pop();
                }
                Stmt::For {
                    init, step, body, ..
                } => {
                    self.block(&init, Next::Other, depth + 1);
                    self.block(&step, Next::Other, depth + 1);
                    self.frames.push((id, true, next));
                    self.block(&body, Next::Continue(id), depth + 1);
                    self.frames.pop();
                }
                Stmt::Switch { arms, .. } => {
                    self.frames.push((id, false, next));
                    for arm in &arms {
                        let end = if arm.fallthrough {
                            Next::Other
                        } else {
                            Next::Break(id)
                        };
                        self.block(&arm.body, end, depth + 1);
                    }
                    self.frames.pop();
                }
                Stmt::Try { body, handlers } => {
                    self.block(&body, next, depth + 1);
                    for handler in &handlers {
                        self.block(&handler.body, Next::Other, depth + 1);
                    }
                }
                Stmt::Assign { .. }
                | Stmt::Call { .. }
                | Stmt::Intrinsic { .. }
                | Stmt::Expr(_)
                | Stmt::Label(_)
                | Stmt::Goto(_)
                | Stmt::Return(_)
                | Stmt::Trap(_)
                | Stmt::Unreachable
                | Stmt::Escape { .. }
                | Stmt::VaStart { .. } => {}
            }
        }
    }

    /// `break` or `continue` statement `id`, going to `jump`: the
    /// innermost frame's `break` where it is an outer one going where
    /// that frame's statement goes once it ends.
    fn jump(&mut self, id: StmtId, jump: Next) {
        let Some(&(inner, _, after)) = self.frames.last() else {
            return;
        };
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
        if outer
            && after == jump
            && let Some(slot) = self.function.stmts.get_mut(id.0 as usize)
        {
            *slot = Stmt::Break(inner);
            self.count += 1;
        }
    }
}

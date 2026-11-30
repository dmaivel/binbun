//! Duplicated tests ([`duplicated_tests`]): blocks of a goto-only body
//! whose decision is the same test, which the compiler copied into each
//! path to it (jump threading, block reordering), so one `if` after each
//! block's own code may stand for all of them
//! ([`crate::validate::graph::Graph::joined`]).
//!
//! Two blocks' tests are the same when:
//!
//! - their conditions are the same tree over the same variables, each
//!   block's own temporaries read through (a local the block assigns
//!   once, from what no later statement of the block changes, and that
//!   the function reads once: the test), at most [`DEPTH`] deep, or one
//!   is the other's complement (`!c`, `==` against `!=`, `a < b` against
//!   `b <= a`), its targets then the other way round;
//! - neither evaluates anything but values: no load (nor a variable in
//!   memory), call, undefined value, exception value or assignment;
//! - they go to the same two blocks, in order (or the other way round for
//!   a complement), each edge with the same copies (assignments of the
//!   same trees to the same variables, no undefined value).
//!
//! A way of a test runs its edge's copies, then goes on past the blocks
//! that only jump: those of no code, and those it alone enters whose
//! code is copies too (assignments to locals of values, undefined ones
//! included: lowering puts what a call left in a register in a block of
//! its own), their code and their edges' copies joining the way's. What
//! both ways of a test begin with alike (the same assignments, in the
//! same order) is lifted ahead of the test where the test reads none of
//! what they assign ([`Duplicates::lifted`]): it runs on that block's
//! path, before the joined test. What is left on each way must be the
//! edges' own copies alone, the same for each block.
//!
//! What a set of them is said to be ([`Duplicates::checkable`]) is what
//! the structure check requires of one `if` standing for them (one
//! decision naming each block, entered from each block's own code or
//! from a block that goes to exactly one of them); the rest (the L1
//! blocks' targets past what L2 has nothing of) only the check itself
//! sees.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use binbun_ast::ir::{Expr, ExprId, Function, Origin, Place, Stmt, StmtId, VarId, VarKind};
use binbun_semantics::ir::{Binary, Unary};
use binbun_ssa::ir::BlockId;

use super::Refusal;
use super::cfg::{Arm, Cfg, Edge, Node, Term, To};
use crate::simplify::expr::{in_memory, same};

/// How many temporaries deep a test is read through.
const DEPTH: u8 = 4;

/// The most pairs of expression nodes one comparison looks at.
const BUDGET: u32 = 256;

/// How many blocks that only jump a [`way`] passes.
const THROUGH: usize = 16;

/// Blocks whose decision is the same test ([the module](self)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duplicates {
    /// The blocks, as nodes of the body's graph (0 its start, `n` the
    /// block of its `n`-th label), in order.
    pub nodes: Vec<u32>,
    /// Each block's `if`.
    pub tests: Vec<StmtId>,
    /// The L1 block each `if` decides for, where it names one.
    pub blocks: Vec<Option<BlockId>>,
    /// Whether each block tests the complement of the first one's test
    /// (its targets the other way round).
    pub negated: Vec<bool>,
    /// The code each block runs before its test (its own, which stays
    /// on its own path).
    pub prefixes: Vec<Vec<StmtId>>,
    /// The copies each block's two ways begin with alike, lifted ahead of
    /// its test (those of its `then` way: the `else` way's are the
    /// same), on its own path after its code.
    pub lifted: Vec<Vec<StmtId>>,
    /// Where the first block's test goes if it holds, then if not.
    pub targets: [u32; 2],
    /// Whether one `if` after the blocks' code, naming each one's L1
    /// block, passes the structure check as far as L2 shows: each `if`
    /// names one L1 block, all different, and each block's test is
    /// entered from its own code (its last statement the same L1
    /// block's) or only from blocks going to no other of them; the
    /// lifted copies come from no machine instruction (made copies on
    /// the path, with no block of their own, they hide no code of L1).
    pub checkable: bool,
}

/// The sets of blocks of `function`'s goto-only body whose decision is
/// the same test ([the module](self)), each of at least two blocks, in
/// the order of their first block.
///
/// # Errors
///
/// [`Refusal::Malformed`] if the body is not in goto form.
pub fn duplicated_tests(function: &Function) -> Result<Vec<Duplicates>, Refusal> {
    Ok(find(function, &Cfg::of(function)?))
}

/// A block ending in a test of two edges to blocks.
struct Test {
    node: u32,
    stmt: StmtId,
    condition: ExprId,
    /// What is left on each way once the common copies are lifted: its
    /// edges' own copies.
    ways: [Vec<StmtId>; 2],
    lifted: Vec<StmtId>,
    targets: [u32; 2],
    temps: BTreeMap<VarId, ExprId>,
}

/// [`duplicated_tests`] of `function`'s body, whose graph is `cfg`.
pub(super) fn find(function: &Function, cfg: &Cfg) -> Vec<Duplicates> {
    let reads = read_counts(function);
    let (successors, _) = cfg.graph();
    let mut predecessors = vec![0usize; cfg.nodes.len()];
    for &target in successors.iter().flatten() {
        if let Some(count) = predecessors.get_mut(target as usize) {
            *count += 1;
        }
    }
    let mut tests = Vec::new();
    for (index, node) in (0u32..).zip(&cfg.nodes) {
        let Term::Branch {
            stmt,
            condition,
            then: Arm::Edge(then),
            otherwise: Arm::Edge(otherwise),
        } = &node.term
        else {
            continue;
        };
        let route = |edge: &Edge| way(function, cfg, &predecessors, edge);
        let (Some((then_way, yes)), Some((else_way, no))) = (route(then), route(otherwise)) else {
            continue;
        };
        let temps = temporaries(function, &node.code, &reads);
        if yes == no || !Compare::new(function, &temps, &temps).values(*condition) {
            continue;
        }
        let Some((lifted, ways)) = lift(function, *condition, &temps, [then_way, else_way]) else {
            continue;
        };
        tests.push(Test {
            node: index,
            stmt: *stmt,
            condition: *condition,
            ways,
            lifted,
            targets: [yes, no],
            temps,
        });
    }
    // The tests by the two blocks they go to, either way round.
    let mut groups: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
    for (index, test) in tests.iter().enumerate() {
        let [a, b] = test.targets;
        groups.entry((a.min(b), a.max(b))).or_default().push(index);
    }
    let mut found = Vec::new();
    for members in groups.values() {
        // Each class: its first test, and every test of it with whether
        // it is the complement.
        let mut classes: Vec<Vec<(usize, bool)>> = Vec::new();
        for &index in members {
            let Some(test) = tests.get(index) else {
                continue;
            };
            let class = classes.iter_mut().find_map(|class| {
                let first = tests.get(class.first()?.0)?;
                let negated = relation(function, first, test)?;
                Some((class, negated))
            });
            match class {
                Some((class, negated)) => class.push((index, negated)),
                None => classes.push(vec![(index, false)]),
            }
        }
        for class in classes.into_iter().filter(|class| class.len() > 1) {
            let chosen: Vec<(&Test, bool)> = class
                .iter()
                .filter_map(|&(index, negated)| Some((tests.get(index)?, negated)))
                .collect();
            found.push(duplicates(function, cfg, &chosen));
        }
    }
    found.sort_by_key(|duplicates| duplicates.nodes.first().copied());
    found
}

/// Whether test `b` is the same as test `a` (`Some(false)`) or its
/// complement (`Some(true)`), with its ways' copies.
fn relation(function: &Function, a: &Test, b: &Test) -> Option<bool> {
    let compare = Compare::new(function, &a.temps, &b.temps);
    let copies = |x: &[StmtId], y: &[StmtId]| same_copies(function, x, y);
    let [a_then, a_else] = &a.ways;
    let [b_then, b_else] = &b.ways;
    if a.targets == b.targets
        && copies(a_then, b_then)
        && copies(a_else, b_else)
        && compare.equal(a.condition, b.condition)
    {
        return Some(false);
    }
    let [yes, no] = a.targets;
    (b.targets == [no, yes]
        && copies(a_then, b_else)
        && copies(a_else, b_then)
        && compare.complement(a.condition, b.condition))
    .then_some(true)
}

/// The [`Duplicates`] of `chosen` (tests, and whether each is the first
/// one's complement), of `function` whose body's graph is `cfg`.
fn duplicates(function: &Function, cfg: &Cfg, chosen: &[(&Test, bool)]) -> Duplicates {
    let blocks: Vec<Option<BlockId>> = chosen
        .iter()
        .map(|(test, _)| one_block(function.provenance.stmt(test.stmt)))
        .collect();
    let nodes: Vec<u32> = chosen.iter().map(|(test, _)| test.node).collect();
    let prefixes: Vec<Vec<StmtId>> = nodes
        .iter()
        .map(|&node| cfg.node(node).map(|n| n.code.clone()).unwrap_or_default())
        .collect();
    let distinct: BTreeSet<BlockId> = blocks.iter().flatten().copied().collect();
    let named = blocks.iter().all(Option::is_some) && distinct.len() == blocks.len();
    let (successors, _) = cfg.graph();
    let members: BTreeSet<u32> = nodes.iter().copied().collect();
    let entered = nodes
        .iter()
        .zip(&blocks)
        .zip(&prefixes)
        .all(|((&node, block), code)| {
            let own = code
                .last()
                .is_some_and(|&last| one_block(function.provenance.stmt(last)) == *block);
            own || (0u32..).zip(&successors).all(|(from, targets)| {
                let into: BTreeSet<u32> = targets
                    .iter()
                    .copied()
                    .filter(|target| members.contains(target))
                    .collect();
                from == node || !into.contains(&node) || into.len() == 1
            })
        });
    let lifted: Vec<Vec<StmtId>> = chosen.iter().map(|(test, _)| test.lifted.clone()).collect();
    let copies = lifted.iter().flatten().all(|&id| {
        !function
            .provenance
            .stmt(id)
            .iter()
            .any(|origin| matches!(origin, Origin::Instruction(_)))
    });
    Duplicates {
        tests: chosen.iter().map(|(test, _)| test.stmt).collect(),
        negated: chosen.iter().map(|&(_, negated)| negated).collect(),
        targets: chosen.first().map_or([0, 0], |(test, _)| test.targets),
        checkable: named && entered && copies,
        nodes,
        blocks,
        prefixes,
        lifted,
    }
}

/// The one L1 block among `origins`, if exactly one.
fn one_block(origins: &[Origin]) -> Option<BlockId> {
    let mut blocks = origins.iter().filter_map(|origin| match *origin {
        Origin::Block(block) => Some(block),
        Origin::Value(_)
        | Origin::Instruction(_)
        | Origin::Register(_)
        | Origin::Held(_)
        | Origin::Slot { .. }
        | Origin::Absorbed(_)
        | Origin::Proved => None,
    });
    let first = blocks.next()?;
    blocks.all(|other| other == first).then_some(first)
}

/// The way control takes along `edge` of `cfg` ([the module](self)): its
/// statements, each with whether it is a block's code (not an edge's
/// copy), and the block it comes to; past the blocks that only jump
/// (at most [`THROUGH`]), of no code or of copies a block entered only
/// from one place (`predecessors` counts each block's) has.
fn way(
    function: &Function,
    cfg: &Cfg,
    predecessors: &[usize],
    edge: &Edge,
) -> Option<(Vec<(StmtId, bool)>, u32)> {
    let mut statements: Vec<(StmtId, bool)> = edge.copies.iter().map(|&id| (id, false)).collect();
    let To::Node(mut node) = edge.target else {
        return None;
    };
    for _ in 0..THROUGH {
        let Some(Node {
            code,
            term: Term::Jump(next),
            ..
        }) = cfg.node(node)
        else {
            break;
        };
        let To::Node(after) = next.target else {
            break;
        };
        let alone = predecessors.get(node as usize) == Some(&1);
        let passable = code.is_empty() || (alone && code.iter().all(|&id| copy(function, id)));
        if after == node || !passable {
            break;
        }
        statements.extend(code.iter().map(|&id| (id, true)));
        statements.extend(next.copies.iter().map(|&id| (id, false)));
        node = after;
    }
    Some((statements, node))
}

/// Whether statement `id` is a copy a way may pass: an assignment to a
/// local or parameter not in memory of a value (undefined ones
/// included: what a call left in a parameter's register).
fn copy(function: &Function, id: StmtId) -> bool {
    let Some(&Stmt::Assign {
        place: Place::Var(var),
        value,
    }) = function.stmt(id)
    else {
        return false;
    };
    let local = function
        .var(var)
        .is_some_and(|variable| matches!(variable.kind, VarKind::Local | VarKind::Parameter))
        && !in_memory(function, var);
    let mut work = vec![value];
    let mut budget = BUDGET;
    while let Some(at) = work.pop() {
        let (Some(left), Some(expr)) = (budget.checked_sub(1), function.expr(at)) else {
            return false;
        };
        budget = left;
        if !matches!(expr, Expr::Undefined(..)) && !plain(function, expr) {
            return false;
        }
        work.extend(expr.operands(function));
    }
    local
}

/// What test `condition` (of a block whose temporaries are `temps`)
/// lifts ahead of itself of its two `ways` ([the module](self)), and
/// what is left on each, if that is its edges' copies alone.
fn lift(
    function: &Function,
    condition: ExprId,
    temps: &BTreeMap<VarId, ExprId>,
    ways: [Vec<(StmtId, bool)>; 2],
) -> Option<(Vec<StmtId>, [Vec<StmtId>; 2])> {
    let [then, otherwise] = ways;
    let alike = then
        .iter()
        .zip(&otherwise)
        .take_while(|&(&(a, _), &(b, _))| copy(function, a) && same_stmt(function, a, b))
        .count();
    // The variables the test reads, its temporaries read through.
    let mut read = BTreeSet::new();
    let mut work = vec![condition];
    let mut budget = BUDGET;
    while let Some(at) = work.pop() {
        let (Some(left), Some(expr)) = (budget.checked_sub(1), function.expr(at)) else {
            return None;
        };
        budget = left;
        if let Expr::Var(var) = *expr {
            read.insert(var);
            work.extend(temps.get(&var));
        }
        work.extend(expr.operands(function));
    }
    let assigns = |id: &(StmtId, bool)| function.stmt(id.0).map(writes).unwrap_or_default();
    let lifted = if then
        .iter()
        .take(alike)
        .flat_map(assigns)
        .any(|var| read.contains(&var))
    {
        0
    } else {
        alike
    };
    let rest = |way: &[(StmtId, bool)]| -> Option<Vec<StmtId>> {
        way.iter()
            .skip(lifted)
            .map(|&(id, code)| (!code).then_some(id))
            .collect()
    };
    Some((
        then.iter().take(lifted).map(|&(id, _)| id).collect(),
        [rest(&then)?, rest(&otherwise)?],
    ))
}

/// Whether statements `a` and `b` are the same assignment: of the same
/// tree to the same variable.
fn same_stmt(function: &Function, a: StmtId, b: StmtId) -> bool {
    matches!(
        (function.stmt(a), function.stmt(b)),
        (
            Some(&Stmt::Assign {
                place: Place::Var(left),
                value,
            }),
            Some(&Stmt::Assign {
                place: Place::Var(right),
                value: other,
            }),
        ) if left == right && same(function, value, other)
    )
}

/// Whether ways `a` and `b` have the same copies: assignments of the same
/// trees (no undefined value) to the same variables, in order.
fn same_copies(function: &Function, a: &[StmtId], b: &[StmtId]) -> bool {
    let none = BTreeMap::new();
    let values = Compare::new(function, &none, &none);
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| {
        same_stmt(function, x, y)
            && matches!(function.stmt(x), Some(&Stmt::Assign { value, .. }) if values.values(value))
    })
}

/// How many times the statements of `function`'s body (those inside
/// others too) read each variable.
fn read_counts(function: &Function) -> BTreeMap<VarId, usize> {
    let mut counts = BTreeMap::new();
    let mut work: Vec<StmtId> = function.body.clone();
    while let Some(id) = work.pop() {
        let Some(stmt) = function.stmt(id) else {
            continue;
        };
        work.extend(stmt.blocks().flatten().copied());
        let mut exprs = stmt.roots();
        while let Some(at) = exprs.pop() {
            let Some(expr) = function.expr(at) else {
                continue;
            };
            if let Expr::Var(var) = *expr {
                *counts.entry(var).or_default() += 1;
            }
            exprs.extend(expr.operands(function));
        }
    }
    counts
}

/// The temporaries of a block of `code` ([the module](self)), with their
/// values; `reads` counts each variable's reads.
fn temporaries(
    function: &Function,
    code: &[StmtId],
    reads: &BTreeMap<VarId, usize>,
) -> BTreeMap<VarId, ExprId> {
    let written: Vec<Vec<VarId>> = code
        .iter()
        .map(|&id| function.stmt(id).map(writes).unwrap_or_default())
        .collect();
    let mut temps = BTreeMap::new();
    for (position, &id) in code.iter().enumerate() {
        let Some(&Stmt::Assign {
            place: Place::Var(var),
            value,
        }) = function.stmt(id)
        else {
            continue;
        };
        let local = function
            .var(var)
            .is_some_and(|variable| variable.kind == VarKind::Local)
            && !in_memory(function, var);
        let once = written.iter().flatten().filter(|&&w| w == var).count() == 1;
        if !local || !once || reads.get(&var) != Some(&1) {
            continue;
        }
        let mut read = BTreeSet::new();
        crate::simplify::expr::reads(function, value, &mut read);
        let later = written.iter().skip(position + 1).flatten();
        if later.clone().all(|w| !read.contains(w)) {
            temps.insert(var, value);
        }
    }
    temps
}

/// The variables statement `stmt` assigns.
fn writes(stmt: &Stmt) -> Vec<VarId> {
    let var = |place: &Place| match *place {
        Place::Var(var) => Some(var),
        Place::Memory { .. } => None,
    };
    match stmt {
        Stmt::Assign { place, .. } => var(place).into_iter().collect(),
        Stmt::Call { results, .. }
        | Stmt::Intrinsic { results, .. }
        | Stmt::Escape { results, .. } => results.iter().filter_map(var).collect(),
        Stmt::VaStart { .. }
        | Stmt::Expr(_)
        | Stmt::Return(_)
        | Stmt::Trap(_)
        | Stmt::Unreachable
        | Stmt::Label(_)
        | Stmt::Goto(_)
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::If { .. }
        | Stmt::While { .. }
        | Stmt::DoWhile { .. }
        | Stmt::For { .. }
        | Stmt::Switch { .. }
        | Stmt::Try { .. } => Vec::new(),
    }
}

/// Two blocks' expressions compared, each block's temporaries read
/// through.
struct Compare<'a> {
    function: &'a Function,
    left: &'a BTreeMap<VarId, ExprId>,
    right: &'a BTreeMap<VarId, ExprId>,
}

impl<'a> Compare<'a> {
    fn new(
        function: &'a Function,
        left: &'a BTreeMap<VarId, ExprId>,
        right: &'a BTreeMap<VarId, ExprId>,
    ) -> Self {
        Self {
            function,
            left,
            right,
        }
    }

    /// `id` with `temps` read through, at most `depth` deep: the
    /// expression and the depth left.
    fn resolve(
        &self,
        temps: &BTreeMap<VarId, ExprId>,
        mut id: ExprId,
        mut depth: u8,
    ) -> (ExprId, u8) {
        while let Some(&Expr::Var(var)) = self.function.expr(id)
            && let Some(&value) = temps.get(&var)
            && let Some(deeper) = depth.checked_sub(1)
        {
            id = value;
            depth = deeper;
        }
        (id, depth)
    }

    /// Whether `expr` is a value: nothing in it (the left block's
    /// temporaries read through) loads, calls, assigns, or is undefined
    /// or an exception value.
    fn values(&self, root: ExprId) -> bool {
        let mut budget = BUDGET;
        let mut work = vec![(root, DEPTH)];
        while let Some((id, depth)) = work.pop() {
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            budget = left;
            let (id, depth) = self.resolve(self.left, id, depth);
            let Some(expr) = self.function.expr(id) else {
                return false;
            };
            if !plain(self.function, expr) {
                return false;
            }
            work.extend(expr.operands(self.function).map(|operand| (operand, depth)));
        }
        true
    }

    /// Whether `a` (the left block's) and `b` (the right block's) are the
    /// same tree, temporaries read through, nothing but values.
    fn equal(&self, a: ExprId, b: ExprId) -> bool {
        self.equal_at((a, DEPTH), (b, DEPTH))
    }

    fn equal_at(&self, a: (ExprId, u8), b: (ExprId, u8)) -> bool {
        let mut budget = BUDGET;
        let mut work = vec![(a, b)];
        while let Some(((a, a_depth), (b, b_depth))) = work.pop() {
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            budget = left;
            let (a, a_depth) = self.resolve(self.left, a, a_depth);
            let (b, b_depth) = self.resolve(self.right, b, b_depth);
            let (Some(&x), Some(&y)) = (self.function.expr(a), self.function.expr(b)) else {
                return false;
            };
            if !plain(self.function, &x) || !plain(self.function, &y) {
                return false;
            }
            let mut left = Vec::new();
            let shell_x = x.map_own(&mut |operand| {
                left.push((operand, a_depth));
                ExprId(0)
            });
            let mut right = Vec::new();
            let shell_y = y.map_own(&mut |operand| {
                right.push((operand, b_depth));
                ExprId(0)
            });
            if shell_x != shell_y || left.len() != right.len() {
                return false;
            }
            work.extend(left.into_iter().zip(right));
        }
        true
    }

    /// Whether `b` (the right block's) is the complement of `a` (the
    /// left block's): `!a`, `a` of `!b`, `==` of `!=` on the same
    /// operands, or `x < y` of `y <= x` (signed or not).
    fn complement(&self, first: ExprId, second: ExprId) -> bool {
        let (first, first_depth) = self.resolve(self.left, first, DEPTH);
        let (second, second_depth) = self.resolve(self.right, second, DEPTH);
        let (Some(&left), Some(&right)) = (self.function.expr(first), self.function.expr(second))
        else {
            return false;
        };
        let pair =
            |mine: ExprId, its: ExprId| self.equal_at((mine, first_depth), (its, second_depth));
        match (left, right) {
            (_, Expr::Unary(Unary::Not, inner)) => pair(first, inner),
            (Expr::Unary(Unary::Not, inner), _) => pair(inner, second),
            (Expr::Binary(mine, lhs, rhs), Expr::Binary(its, other_lhs, other_rhs)) => {
                match (mine, its) {
                    (Binary::Eq, Binary::Ne) | (Binary::Ne, Binary::Eq) => {
                        pair(lhs, other_lhs) && pair(rhs, other_rhs)
                    }
                    (Binary::ULt, Binary::ULe)
                    | (Binary::ULe, Binary::ULt)
                    | (Binary::SLt, Binary::SLe)
                    | (Binary::SLe, Binary::SLt) => pair(lhs, other_rhs) && pair(rhs, other_lhs),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Whether evaluating `expr` itself only computes a value: no load, no
/// variable in memory, call, assignment, undefined or exception value.
fn plain(function: &Function, expr: &Expr) -> bool {
    match *expr {
        Expr::Var(var) => !in_memory(function, var),
        Expr::Load { .. }
        | Expr::Call(_)
        | Expr::Assign { .. }
        | Expr::Undefined(..)
        | Expr::Exception { .. } => false,
        Expr::Const(_)
        | Expr::AddressOf(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Logical(..)
        | Expr::Flag(..)
        | Expr::Extract { .. }
        | Expr::Concat { .. }
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Lanes { .. }
        | Expr::Float { .. }
        | Expr::Cast { .. } => true,
    }
}

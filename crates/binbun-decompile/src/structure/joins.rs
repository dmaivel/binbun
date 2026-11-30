//! Copies of small joins: the `goto`s to a block of at most two
//! statements (counting only what will remain once simplified, and its
//! jump) become copies of the block where that leaves fewer `goto`s.
//! See the module documentation of [`super`].

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use binbun_ast::ir::{Expr, ExprId, Function, Place, Stmt, StmtId, VarId, VarKind};

use super::cfg::{Cfg, Term, To};

/// The statements a copied join has at most: its assignments that will
/// remain (to variables read elsewhere) and its jump.
const STATEMENTS: usize = 2;

/// A block that may be copied onto an edge to it ([`small`]), with the
/// blocks of the same kind its jump goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Join {
    /// The block its jump goes to.
    pub(super) next: u32,
    /// Where a copy ends: the first block after it, through such blocks,
    /// that is not copied with it.
    pub(super) end: u32,
    /// The assignments that will remain in a copy (the jump aside).
    pub(super) size: usize,
}

/// The blocks a copy goes through at most.
const CHAIN: usize = 8;

/// The copied statements (that will remain) a function of `statements`
/// statements may have at most: a twentieth of them, at least 3 and at
/// most 24.
pub(super) fn cap(statements: usize) -> usize {
    (statements / 20).clamp(3, 24)
}

/// Each block of `cfg` (of `function`) that may be copied: no loop's
/// header (`headers`); its code and its jump's copies assignments of
/// pure values (no load, call or unknown value with inputs) to variables
/// in no memory, fewer than [`STATEMENTS`] that will remain (those to
/// variables read outside it), with the jump; it ends in a jump to
/// another block. A copy goes on through the blocks of that kind its
/// jump reaches, as long as all together stay that small.
pub(super) fn small(function: &Function, cfg: &Cfg, headers: &[bool]) -> Vec<Option<Join>> {
    let mut reads = BTreeMap::new();
    let mut work = function.body.clone();
    while let Some(id) = work.pop() {
        count_reads(function, id, &mut reads);
        if let Some(stmt) = function.stmt(id) {
            for inner in stmt.blocks() {
                work.extend_from_slice(inner);
            }
        }
    }
    let own: Vec<Option<(u32, usize)>> = cfg
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            if headers.get(index).copied().unwrap_or(true) {
                return None;
            }
            let Term::Jump(edge) = &node.term else {
                return None;
            };
            let To::Node(next) = edge.target else {
                return None;
            };
            if usize::try_from(next).ok() == Some(index) {
                return None;
            }
            let stmts: Vec<StmtId> = node.code.iter().chain(&edge.copies).copied().collect();
            let mut inside = BTreeMap::new();
            for &id in &stmts {
                count_reads(function, id, &mut inside);
            }
            let mut size = 0;
            for &id in &stmts {
                let var = pure_assignment(function, id)?;
                let total = reads.get(&var).copied().unwrap_or(0);
                if total > inside.get(&var).copied().unwrap_or(0) {
                    size += 1;
                }
            }
            (size < STATEMENTS).then_some((next, size))
        })
        .collect();
    (0..own.len())
        .map(|start| {
            let &(next, mut size) = own.get(start)?.as_ref()?;
            let mut through = vec![start];
            let mut end = next;
            while through.len() < CHAIN
                && let Some(&Some((after, more))) = own.get(end as usize)
                && size + more < STATEMENTS
                && !through.contains(&(end as usize))
            {
                through.push(end as usize);
                size += more;
                end = after;
            }
            Some(Join { next, end, size })
        })
        .collect()
}

/// Adds the reads of each variable statement `id` makes (not those of
/// the blocks it holds) to `reads`.
fn count_reads(function: &Function, id: StmtId, reads: &mut BTreeMap<VarId, usize>) {
    let Some(stmt) = function.stmt(id) else {
        return;
    };
    let mut work = stmt.roots();
    while let Some(expr) = work.pop() {
        let Some(node) = function.expr(expr) else {
            continue;
        };
        if let Expr::Var(var) = *node {
            *reads.entry(var).or_default() += 1;
        }
        work.extend(node.operands(function));
    }
}

/// The variable statement `id` assigns, if it is an assignment of a pure
/// value to a variable in no memory.
fn pure_assignment(function: &Function, id: StmtId) -> Option<VarId> {
    let Some(&Stmt::Assign {
        place: Place::Var(var),
        value,
    }) = function.stmt(id)
    else {
        return None;
    };
    if !register(function, var) {
        return None;
    }
    let mut work = vec![value];
    while let Some(expr) = work.pop() {
        let node = function.expr(expr)?;
        let pure = match *node {
            Expr::Var(read) => register(function, read),
            Expr::Load { .. }
            | Expr::Call(_)
            | Expr::Assign { .. }
            | Expr::Exception { .. }
            | Expr::Undefined(_, _, Some(_)) => false,
            Expr::Const(_)
            | Expr::Undefined(_, _, None)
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
        };
        if !pure {
            return None;
        }
        work.extend(node.operands(function));
    }
    Some(var)
}

/// Whether `var` is in no memory.
fn register(function: &Function, var: VarId) -> bool {
    function.var(var).is_some_and(|variable| {
        matches!(
            variable.kind,
            VarKind::Parameter | VarKind::Local | VarKind::Environment(_)
        )
    })
}

/// Copies the joins `edges` (`(source, index)` edges, in order, each a
/// `goto` to a block `small` allows, from one it does not) go to onto
/// them, as long as the copied statements stay within `cap`: each edge
/// then carries fresh copies of the statements of the block and of
/// those its copy goes through (with their provenance, so each stands
/// for the same L1 block) and goes where the copy ends. Returns how many
/// edges took a copy and how many statements were copied (as
/// [`Join::size`] counts them).
pub(super) fn copy(
    function: &mut Function,
    cfg: &mut Cfg,
    edges: &[(u32, u32)],
    small: &[Option<Join>],
    cap: usize,
) -> (usize, usize) {
    let (mut taken, mut statements) = (0, 0);
    for &(source, index) in edges {
        if small.get(source as usize).is_some_and(Option::is_some) {
            continue;
        }
        let Some(target) = cfg.node(source).and_then(|node| {
            node.term
                .edges()
                .get(index as usize)
                .map(|edge| edge.target)
        }) else {
            continue;
        };
        let To::Node(target) = target else {
            continue;
        };
        let Some(Some(join)) = small.get(target as usize).copied() else {
            continue;
        };
        if statements + join.size > cap {
            continue;
        }
        // The blocks copied: the join, then those its jump goes through.
        let mut stmts = Vec::new();
        let mut at = target;
        while at != join.end {
            let Some(node) = cfg.node(at) else {
                break;
            };
            let Term::Jump(edge) = &node.term else {
                break;
            };
            stmts.extend(node.code.iter().chain(&edge.copies).copied());
            let To::Node(next) = edge.target else {
                break;
            };
            at = next;
        }
        if at != join.end {
            continue;
        }
        let Some(fresh) = stmts
            .iter()
            .map(|&id| copy_assignment(function, id))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        let Some(edge) = cfg
            .nodes
            .get_mut(source as usize)
            .and_then(|node| node.term.edges_mut().into_iter().nth(index as usize))
        else {
            continue;
        };
        edge.copies.extend(fresh);
        edge.target = To::Node(join.end);
        taken += 1;
        statements += join.size;
    }
    (taken, statements)
}

/// A copy of assignment `id` ([`pure_assignment`]): a new statement
/// evaluating new copies of its expressions, all with the originals'
/// provenance.
pub(super) fn copy_assignment(function: &mut Function, id: StmtId) -> Option<StmtId> {
    let Some(&Stmt::Assign { place, value }) = function.stmt(id) else {
        return None;
    };
    let value = copy_expr(function, value, &mut BTreeMap::new())?;
    let origins = function.provenance.stmt(id).to_vec();
    let new = function.add_stmt(Stmt::Assign { place, value });
    function.provenance.set_stmt(new, &origins);
    Some(new)
}

/// A copy of expression `id` and those below it (a node they share stays
/// shared, through `memo`), with the originals' provenance.
fn copy_expr(
    function: &mut Function,
    id: ExprId,
    memo: &mut BTreeMap<ExprId, ExprId>,
) -> Option<ExprId> {
    if let Some(&copy) = memo.get(&id) {
        return Some(copy);
    }
    let expr = *function.expr(id)?;
    let operands: Vec<ExprId> = expr.operands(function).collect();
    let mut copies = BTreeMap::new();
    for operand in operands {
        copies.insert(operand, copy_expr(function, operand, memo)?);
    }
    let copy = expr.map_own(&mut |operand| copies.get(&operand).copied().unwrap_or(operand));
    let origins = function.provenance.expr(id).to_vec();
    let new = function.add_expr(copy);
    function.provenance.set_expr(new, &origins);
    memo.insert(id, new);
    Some(new)
}

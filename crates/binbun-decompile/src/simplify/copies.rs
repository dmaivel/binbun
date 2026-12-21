//! Copies and dead code: [`Propagate`], [`Narrow`] and [`Prune`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::mem;

use binbun_ast::ir::{
    Block, Expr, ExprId, Function, Origin, Place, Stmt, StmtId, VarId, VarKind, Variable,
};
use binbun_ast::types::{Evidence, Type};
use binbun_ast::verify::ordered;
use binbun_semantics::bits::Bits;
use binbun_semantics::core::pass::{Changed, Cx, Pass, Refusal};
use binbun_semantics::ir::Binary;

use super::expr::{Info, append, in_memory, loads, map_roots, reads, rebuild, roots};
use super::facts::Facts;
use crate::pass::{Feeds, L2Env, size};

/// Copy propagation (pass `propagate`): a local assigned once is replaced
/// by its value in the statements that read it, where the value is
/// available there ([`Facts::available`]): every reader for a constant
/// (or a cast of one),
/// an address, a copy of a variable not in memory, or a value wider than
/// C's integers (over 128 bits: a vector) that neither loads, calls nor
/// has an undefined part and is a few lanes put together ([`packed`]) or
/// as wide as no C type; every
/// reader for an index scaled by an element's size where each adds it
/// to a pointer ([`scaled_index`]: `jobs[i]`, not `(uint8_t *)jobs + v`
/// with `v = i << 3`); the one
/// reader of any other value read once. A constant other than 0 of a
/// local of type `char *` goes in as that type (a cast of its bits), so
/// each reader keeps what the local said it is: the printer's string
/// literal where it points to one. A call's one result in a local
/// read once is such
/// a value too: the call moves into its reader as an [`Expr::Call`] (as
/// a load would; into a call statement's arguments, made before its call,
/// but no intrinsic's or escape's), so `v = f(x); return v + 1` is
/// `return f(x) + 1` and `v = dcgettext(…); error(v, x)` is
/// `error(dcgettext(…), x)`. A value that loads or calls moves only where
/// C then fixes the order of the reader's calls and of what they read
/// ([`ordered`]): nothing C evaluates in either order with a call calls
/// or reads memory (`f(g(x), y)` with `y` a local; not `f(g(x), *p)`).
/// The assignment
/// stays, for [`Prune`] to remove once nothing reads it; one whose load or
/// call moved is removed (the load or call, and its fault or effect, are
/// the reader's now; its instructions go to the reader's nodes as
/// [`Prune`] gives them). A call directly in a
/// `Try`'s body stays a statement: it unwinds to the `Try`'s handlers
/// from where it is, and its block's decision (return or unwind) is its
/// own. A copy of a variable that holds one value from before the
/// assignment on (a parameter never assigned, a local assigned once at
/// the top of the body before any label: [`Facts::settled`]) is available
/// to every reader whatever lies between (a parameter's copy kept in a register across
/// calls reads as the parameter). An assignment (or a call of one result)
/// right before a `return` reading its local moves into the return
/// (`x = -1; return x;` is `return -1;`), the assignment removed: nothing
/// else reads what it assigned. Preserves nothing.
///
/// Runs out of fuel after substituting some values: it keeps those (each
/// is correct on its own, its assignment removed if its load or call
/// moved).
#[derive(Clone, Copy, Debug, Default)]
pub struct Propagate;

impl<'e> Pass<Function, L2Env<'e>> for Propagate {
    fn name(&self) -> &'static str {
        "propagate"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L2Env<'e>>,
    ) -> Result<Changed, Refusal> {
        let mut info = Info::of(function, cx);
        let facts = Facts::of(function, cx)?;
        let settled = facts.settled(function);
        let guarded = guarded(function);
        // Variables whose reads changed in this run: their counts are stale.
        let mut touched: BTreeSet<VarId> = BTreeSet::new();
        let mut changed = false;
        // The assignments whose load or call moved into their one reader.
        let mut moved_out: Vec<StmtId> = Vec::new();
        let mut out_of_fuel = false;
        for (index, defs) in facts.defs.iter().enumerate() {
            let var = VarId(u32::try_from(index).unwrap_or(u32::MAX));
            let local = function
                .var(var)
                .is_some_and(|variable| variable.kind == VarKind::Local);
            let &[def] = defs.as_slice() else {
                continue;
            };
            if !local || touched.contains(&var) {
                continue;
            }
            let count = facts.reads.get(index).copied().unwrap_or(0);
            let call = if guarded.contains(&def) { 0 } else { count };
            let Some(value) = assigned(function, &mut info, def, var, call) else {
                continue;
            };
            if guarded.contains(&def) && info.calls(value) {
                continue;
            }
            let mut read = BTreeSet::new();
            reads(function, value, &mut read);
            if read.contains(&var) {
                continue;
            }
            let readers = facts.readers.get(index).map_or(&[][..], Vec::as_slice);
            if !copied(function, &info, value)
                && count != 1
                && !(scaled_index(function, value)
                    && readers
                        .iter()
                        .all(|&at| at == def || address_terms(function, &info, at, var)))
            {
                continue;
            }
            let value = typed_constant(function, &mut info, var, value);
            let invariant = invariant(function, &info, &facts, &settled, def, value, &read);
            let mut moved = false;
            for &at in facts.readers.get(index).map_or(&[][..], Vec::as_slice) {
                if at == def
                    || !(invariant || facts.available(function, &info, def, value, at))
                    || (info.faults(value)
                        && read_conditionally(function, at, var, info.calls(value)))
                    || (info.calls(value) && effectful(function, at))
                    || (info.faults(value) && !in_order(function, &info, at, var, value))
                {
                    continue;
                }
                let before = function.exprs.len();
                substitute(function, &mut info, at, var, value);
                moved = true;
                let added = function.exprs.len().saturating_sub(before);
                if cx
                    .fuel
                    .spend(u64::try_from(added).unwrap_or(u64::MAX))
                    .is_err()
                {
                    out_of_fuel = true;
                    break;
                }
            }
            if moved {
                changed = true;
                touched.insert(var);
                touched.extend(read);
                // A load or call moved into its one reader faults or calls
                // there now: the assignment, read by nothing, must not.
                if info.faults(value) {
                    moved_out.push(def);
                }
            }
            if out_of_fuel {
                break;
            }
        }
        if !out_of_fuel {
            changed |= fold_returns(function, &mut info, &guarded, &touched, &mut moved_out);
        }
        if !moved_out.is_empty() {
            remove_moved(function, &facts, cx.env.feeds, moved_out);
        }
        Ok(changed.into())
    }
}

/// Removes the assignments `moved_out` whose values moved into their
/// readers, their instructions given on as [`forward`] says.
fn remove_moved(
    function: &mut Function,
    facts: &Facts,
    feeds: Option<&Feeds<'_>>,
    moved_out: Vec<StmtId>,
) {
    if let Some(feeds) = feeds {
        // In the body's order, as `forward` passes them on.
        let going: BTreeSet<StmtId> = moved_out.iter().copied().collect();
        let mut ordered = Vec::new();
        super::rules::statements(function, &function.body, &mut ordered);
        ordered.retain(|id| going.contains(id));
        forward(function, facts, feeds, &ordered);
    }
    let removed: BTreeMap<StmtId, Vec<StmtId>> =
        moved_out.into_iter().map(|id| (id, Vec::new())).collect();
    splice(&mut function.body, &removed);
    for (index, stmt) in function.stmts.iter_mut().enumerate() {
        let id = StmtId(u32::try_from(index).unwrap_or(u32::MAX));
        if facts.position(id).is_some() {
            for block in blocks_mut(stmt) {
                splice(block, &removed);
            }
        }
    }
}

/// Whether `value`, assigned by `def` and reading `read`, is the same
/// wherever it is read, so no path need be checked: a copy of a variable
/// that keeps one value from before `def` on ([`Facts::settled`]). (Other
/// values, rewritten in a condition, could lose which block decides
/// there.)
fn invariant(
    function: &Function,
    info: &Info,
    facts: &Facts,
    settled: &[Option<usize>],
    def: StmtId,
    value: ExprId,
    read: &BTreeSet<VarId>,
) -> bool {
    !info.faults(value)
        && !info.calls(value)
        && !info.undefined(value)
        && !decides(function, value)
        && matches!(function.expr(value), Some(Expr::Var(_)))
        && facts.top(def).is_some_and(|top| {
            read.iter().all(|&source| {
                !in_memory(function, source)
                    && settled
                        .get(source.0 as usize)
                        .copied()
                        .flatten()
                        .is_some_and(|from| from <= top)
            })
        })
}

/// `x = e; return x;`: the return reads `e`, the assignment goes (into
/// `moved_out`, to be removed); whether any did ([`returned`]).
fn fold_returns(
    function: &mut Function,
    info: &mut Info,
    guarded: &BTreeSet<StmtId>,
    touched: &BTreeSet<VarId>,
    moved_out: &mut Vec<StmtId>,
) -> bool {
    let mut pairs = Vec::new();
    returning(function, &function.body, &mut pairs);
    let mut changed = false;
    for (def, at) in pairs {
        if !moved_out.contains(&def) && returned(function, info, guarded, touched, def, at) {
            changed = true;
            moved_out.push(def);
        }
    }
    changed
}

/// Each assignment (or call of one result) directly followed in its block
/// by a `return` (`def`, `at`), into `out`.
fn returning(function: &Function, block: &Block, out: &mut Vec<(StmtId, StmtId)>) {
    for pair in block.windows(2) {
        if let &[def, at] = pair
            && matches!(function.stmt(at), Some(Stmt::Return(Some(_))))
            && matches!(
                function.stmt(def),
                Some(
                    Stmt::Assign {
                        place: Place::Var(_),
                        ..
                    } | Stmt::Call { .. }
                )
            )
        {
            out.push((def, at));
        }
    }
    for stmt in block.iter().filter_map(|&id| function.stmt(id)) {
        for nested in stmt.blocks() {
            returning(function, nested, out);
        }
    }
}

/// Whether `return` statement `at`, right after statement `def` giving a
/// local not in memory its value, now reads that value in its place
/// (`x = e; return x + 1;` is `return e + 1;`): nothing else reads what
/// `def` assigned, so it may go. A value that loads or calls moves only
/// into the one read, where C keeps its order ([`in_order`]) and always
/// evaluates it; a call in a `Try`'s body stays (`guarded`); a variable
/// whose reads this run already changed (`touched`) waits.
fn returned(
    function: &mut Function,
    info: &mut Info,
    guarded: &BTreeSet<StmtId>,
    touched: &BTreeSet<VarId>,
    def: StmtId,
    at: StmtId,
) -> bool {
    let var = match function.stmt(def) {
        Some(&Stmt::Assign {
            place: Place::Var(var),
            ..
        }) => var,
        Some(Stmt::Call { results, .. }) if !guarded.contains(&def) => match results.as_slice() {
            &[Place::Var(var)] => var,
            _ => return false,
        },
        Some(_) | None => return false,
    };
    let local = function
        .var(var)
        .is_some_and(|variable| variable.kind == VarKind::Local);
    if !local || touched.contains(&var) {
        return false;
    }
    let Some(&Stmt::Return(Some(returned))) = function.stmt(at) else {
        return false;
    };
    let count = var_reads(function, returned, var);
    if count == 0 {
        return false;
    }
    let Some(value) = assigned(function, info, def, var, 1) else {
        return false;
    };
    let effects = info.faults(value) || info.calls(value);
    if effects
        && (count != 1
            || read_conditionally(function, at, var, info.calls(value))
            || !in_order(function, info, at, var, value))
    {
        return false;
    }
    if !effects && count != 1 && !copied(function, info, value) {
        return false;
    }
    let value = typed_constant(function, info, var, value);
    substitute(function, info, at, var, value);
    true
}

/// Whether a node of `root` stands for a block's decision
/// ([`Origin::Block`]): moved into another block's condition it would
/// say that block decides there.
fn decides(function: &Function, root: ExprId) -> bool {
    let mut work = vec![root];
    while let Some(id) = work.pop() {
        if function
            .provenance
            .expr(id)
            .iter()
            .any(|origin| matches!(origin, Origin::Block(_)))
        {
            return true;
        }
        if let Some(expr) = function.expr(id) {
            work.extend(expr.operands(function));
        }
    }
    false
}

/// How many times `root` reads `var` (each use of a shared node counted).
fn var_reads(function: &Function, root: ExprId, var: VarId) -> usize {
    let mut count = 0;
    let mut work = vec![root];
    while let Some(id) = work.pop() {
        match function.expr(id) {
            Some(&Expr::Var(read)) => count += usize::from(read == var),
            Some(expr) => work.extend(expr.operands(function)),
            None => {}
        }
    }
    count
}

/// The nodes of a [`packed`] value at most, a shared one counted at each
/// use: four lanes, each part of a variable, are eleven.
const PACKED: usize = 16;

/// Whether `value` is only lanes put together or taken apart (variables,
/// constants and addresses extracted, extended and concatenated), of at
/// most [`PACKED`] nodes: its readers mostly take lanes back out of it.
/// The bound is on the tree C would spell, so values each made of the one
/// before do not grow without end as they move into each other.
fn packed(function: &Function, value: ExprId) -> bool {
    let mut work = vec![value];
    let mut nodes = 0;
    while let Some(id) = work.pop() {
        nodes += 1;
        if nodes > PACKED {
            return false;
        }
        match function.expr(id) {
            Some(
                expr @ (Expr::Const(_)
                | Expr::Var(_)
                | Expr::AddressOf(_)
                | Expr::Extract { .. }
                | Expr::Concat { .. }
                | Expr::Extend { .. }
                | Expr::Cast { .. }),
            ) => work.extend(expr.operands(function)),
            Some(_) | None => return false,
        }
    }
    true
}

/// Whether `value` moves into every reader ([`Propagate`]): a constant
/// (or a cast of one), an address, a copy of a variable not in memory, or
/// a value wider than C's integers that neither loads, calls nor has an
/// undefined part, where it is [`packed`] or no C variable could hold it
/// (C's vectors are of 256 or 512 bits).
fn copied(function: &Function, info: &Info, value: ExprId) -> bool {
    match function.expr(value) {
        Some(Expr::Const(_) | Expr::AddressOf(_)) => return true,
        Some(&Expr::Var(source)) if !in_memory(function, source) => return true,
        Some(&Expr::Cast { value: inner, .. })
            if matches!(function.expr(inner), Some(Expr::Const(_))) =>
        {
            return true;
        }
        Some(_) | None => {}
    }
    info.width(value).is_some_and(|width| {
        width > 128 && (!matches!(width, 256 | 512) || packed(function, value))
    }) && !info.faults(value)
        && !info.calls(value)
        && !info.undefined(value)
}

/// Whether `value` is an index scaled by an element's size: a variable
/// not in memory (or its extension or cast) shifted left by 1 to 4 or
/// multiplied by 2, 4, 8 or 16 (`(uint64_t)i << 3`). Where every reader
/// adds it to a pointer ([`address_terms`]), it moves into each, so the
/// printer sees the product and writes the index (`p[i]`, `p + i`), not
/// a byte offset in a variable (`*(T *)((uint8_t *)p + v)`).
fn scaled_index(function: &Function, value: ExprId) -> bool {
    let constant = |id| match function.expr(id) {
        Some(Expr::Const(bits)) => Some(bits.low_u128()),
        Some(_) | None => None,
    };
    let index = match function.expr(value) {
        Some(&Expr::Binary(Binary::Shl, x, c))
            if constant(c).is_some_and(|c| (1..=4).contains(&c)) =>
        {
            x
        }
        Some(&Expr::Binary(Binary::Mul, x, s)) if matches!(constant(s), Some(2 | 4 | 8 | 16)) => x,
        Some(&Expr::Binary(Binary::Mul, s, x)) if matches!(constant(s), Some(2 | 4 | 8 | 16)) => x,
        Some(_) | None => return false,
    };
    let index = match function.expr(index) {
        Some(&(Expr::Extend { value, .. } | Expr::Cast { value, .. })) => value,
        Some(_) | None => index,
    };
    matches!(function.expr(index), Some(&Expr::Var(var)) if !in_memory(function, var))
}

/// Whether statement `at` reads `var` only as a term of a sum of the
/// pointer's width whose other term is typed a pointer (`p + v`).
fn address_terms(function: &Function, info: &Info, at: StmtId, var: VarId) -> bool {
    let Some(stmt) = function.stmt(at) else {
        return false;
    };
    let pointer = function.types.pointer_width();
    let is_var = |id| matches!(function.expr(id), Some(&Expr::Var(read)) if read == var);
    let typed_pointer = |id| {
        let ty = match function.expr(id) {
            Some(&Expr::Var(read)) => function.var(read).map(|variable| variable.ty),
            Some(&(Expr::Load { ty, .. } | Expr::Cast { ty, .. })) => Some(ty),
            Some(Expr::AddressOf(_)) => return true,
            Some(_) | None => None,
        };
        ty.is_some_and(|ty| matches!(function.types.get(ty), Some(Type::Pointer(_))))
    };
    let mut work = roots(stmt);
    if work.iter().any(|&root| is_var(root)) {
        return false;
    }
    let mut seen = super::expr::Seen::default();
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(expr) = function.expr(id) else {
            continue;
        };
        for operand in expr.operands(function) {
            if !is_var(operand) {
                work.push(operand);
                continue;
            }
            let term = if let Expr::Binary(Binary::Add, x, y) = *expr {
                Some(if x == operand { y } else { x })
            } else {
                None
            };
            if info.width(id) != Some(pointer) || !term.is_some_and(typed_pointer) {
                return false;
            }
        }
    }
    true
}

/// The value statement `def` gives `var`, its one assignment: an
/// assignment's value, or, for a call whose one result is `var` and read
/// once (`count`, 0 where the call must stay a statement), the call as a
/// new [`Expr::Call`] (with the call's provenance but its block: it is no
/// decision).
fn assigned(
    function: &mut Function,
    info: &mut Info,
    def: StmtId,
    var: VarId,
    count: u32,
) -> Option<ExprId> {
    match function.stmt(def)? {
        &Stmt::Assign {
            place: Place::Var(target),
            value,
        } => (target == var).then_some(value),
        Stmt::Call { results, call } if count == 1 && results.as_slice() == [Place::Var(var)] => {
            let call = function.add_call(call.clone());
            let id = function.add_expr(Expr::Call(call));
            let origins: Vec<Origin> = function
                .provenance
                .stmt(def)
                .iter()
                .copied()
                .filter(|origin| !matches!(origin, Origin::Block(_)))
                .collect();
            function.provenance.set_expr(id, &origins);
            info.update(function);
            Some(id)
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
        | Stmt::Try { .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Label(_)
        | Stmt::Goto(_)
        | Stmt::Return(_)
        | Stmt::Trap(_)
        | Stmt::Unreachable
        | Stmt::Escape { .. }
        | Stmt::VaStart { .. } => None,
    }
}

/// Whether statement `at` has an effect of its own besides what it
/// evaluates that a call moved into it could not be ordered with (an
/// intrinsic, an escape; a call statement's call follows its arguments).
fn effectful(function: &Function, at: StmtId) -> bool {
    matches!(
        function.stmt(at),
        None | Some(Stmt::Intrinsic { .. } | Stmt::Escape { .. })
    )
}

/// The statements directly in a `Try`'s body (whose calls unwind to its
/// handlers).
fn guarded(function: &Function) -> BTreeSet<StmtId> {
    let mut out = BTreeSet::new();
    let mut work = vec![&function.body];
    while let Some(block) = work.pop() {
        for &id in block {
            let Some(stmt) = function.stmt(id) else {
                continue;
            };
            if let Stmt::Try { body, .. } = stmt {
                out.extend(body.iter().copied());
            }
            work.extend(stmt.blocks());
        }
    }
    out
}

/// Whether statement `at`, its one read of `var` replaced by `value` (a
/// value that loads or calls), keeps its calls in an order C fixes
/// ([`ordered`]): the read stands for what `value` reads and calls. Not
/// in the address of a call's, intrinsic's or escape's result, which C
/// evaluates in either order with the effect.
fn in_order(function: &Function, info: &Info, at: StmtId, var: VarId, value: ExprId) -> bool {
    let Some(stmt) = function.stmt(at) else {
        return false;
    };
    let roots = roots(stmt);
    // The nodes below the roots, then those of them reading `var`
    // (operands have smaller ids: ascending order sees them first).
    let mut nodes = BTreeSet::new();
    let mut work = roots.clone();
    while let Some(id) = work.pop() {
        if nodes.insert(id)
            && let Some(expr) = function.expr(id)
        {
            work.extend(expr.operands(function));
        }
    }
    let mut reading = BTreeSet::new();
    for &id in &nodes {
        let Some(expr) = function.expr(id) else {
            continue;
        };
        if matches!(*expr, Expr::Var(read) if read == var)
            || expr
                .operands(function)
                .any(|operand| reading.contains(&operand))
        {
            reading.insert(id);
        }
    }
    let moved = info.calls(value);
    let results = match stmt {
        Stmt::Call { results, .. }
        | Stmt::Intrinsic { results, .. }
        | Stmt::Escape { results, .. } => results.as_slice(),
        Stmt::Assign { .. }
        | Stmt::Expr(_)
        | Stmt::If { .. }
        | Stmt::While { .. }
        | Stmt::DoWhile { .. }
        | Stmt::For { .. }
        | Stmt::Switch { .. }
        | Stmt::Try { .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Label(_)
        | Stmt::Goto(_)
        | Stmt::Return(_)
        | Stmt::Trap(_)
        | Stmt::Unreachable
        | Stmt::VaStart { .. } => &[],
    };
    if results
        .iter()
        .any(|place| matches!(*place, Place::Memory { address, .. } if reading.contains(&address)))
    {
        return false;
    }
    let calls = |id: ExprId| info.calls(id) || (moved && reading.contains(&id));
    let reads = |id: ExprId| info.faults(id) || reading.contains(&id);
    ordered(function, &roots, &calls, &reads).is_ok()
}

/// Whether statement `at` reads `var` where it may not be evaluated: in
/// the right operand of an `&&`/`||`, evaluated only when the left does
/// not decide, and (with `arms`) in an arm of a select, which C
/// evaluates only when chosen. A load moved there would fault only
/// sometimes; a call would be made only sometimes.
fn read_conditionally(function: &Function, at: StmtId, var: VarId, arms: bool) -> bool {
    let Some(stmt) = function.stmt(at) else {
        return true;
    };
    let mut work: Vec<(ExprId, bool)> = roots(stmt).into_iter().map(|root| (root, false)).collect();
    let mut seen = BTreeSet::new();
    while let Some((id, conditional)) = work.pop() {
        if !seen.insert((id, conditional)) {
            continue;
        }
        match function.expr(id) {
            Some(&Expr::Var(read)) if read == var && conditional => return true,
            Some(&Expr::Logical(_, left, right)) => {
                work.push((left, conditional));
                work.push((right, true));
            }
            Some(&Expr::Select {
                condition,
                then,
                otherwise,
            }) => {
                work.push((condition, conditional));
                work.push((then, conditional || arms));
                work.push((otherwise, conditional || arms));
            }
            Some(expr) => work.extend(
                expr.operands(function)
                    .map(|operand| (operand, conditional)),
            ),
            None => {}
        }
    }
    false
}

/// Replaces the reads of `var` in the roots of statement `at` by `value`.
fn substitute(function: &mut Function, info: &mut Info, at: StmtId, var: VarId, value: ExprId) {
    let mut before = |function: &mut Function, _: &mut Info, id: ExprId| {
        matches!(function.expr(id), Some(&Expr::Var(read)) if read == var).then_some(value)
    };
    rewrite(function, info, at, &mut before);
}

/// `value`, the one value of `var`, as its readers take it: a constant
/// other than 0 of a `char *` local cast to that type, which says where
/// a string may be (the printer's literal); else `value` itself.
fn typed_constant(function: &mut Function, info: &mut Info, var: VarId, value: ExprId) -> ExprId {
    let Some(&Expr::Const(bits)) = function.expr(value) else {
        return value;
    };
    let Some(ty) = function.var(var).map(|variable| variable.ty) else {
        return value;
    };
    let character = match function.types.get(ty) {
        Some(&Type::Pointer(Some(target))) => {
            matches!(function.types.get(target), Some(Type::Char { .. }))
        }
        _ => false,
    };
    if !character || bits.is_zero() {
        return value;
    }
    let origins = function.provenance.expr(value).to_vec();
    let cast = function.add_expr(Expr::Cast { value, ty });
    function.provenance.set_expr(cast, &origins);
    info.update(function);
    cast
}

/// Rebuilds the roots of statement `at` with the nodes `before` replaces
/// replaced.
fn rewrite(
    function: &mut Function,
    info: &mut Info,
    at: StmtId,
    before: &mut dyn FnMut(&mut Function, &mut Info, ExprId) -> Option<ExprId>,
) {
    let Some(stmt) = function.stmt(at) else {
        return;
    };
    let mut memo = BTreeMap::new();
    for root in roots(stmt) {
        rebuild(function, info, root, &mut memo, before, &mut |_, _, _| None);
    }
    if let Some(stmt) = function.stmts.get_mut(at.0 as usize) {
        map_roots(stmt, &mut |root| memo.get(&root).copied().unwrap_or(root));
    }
}

/// Narrowing (pass `narrow`): a local of [`Type::Bits`] with no evidence,
/// or a deduced integer, assigned only by assignments, whose every read
/// takes low bits (`extract(v, 0, k)`) becomes a variable of the widest
/// such `k` bits (a deduced integer keeps its signedness and evidence; a
/// pointer or a float does not narrow): each assignment stores the low
/// bits of its value, each read reads the new variable (or its low bits).
/// So `v = zext.64(x); … extract(v, 0, 32)` reads `x`'s width, which
/// [`Rewrite`](super::rules::Rewrite) then simplifies. The old variable is
/// left unused.
///
/// Its dual: such a local (not narrowed so) whose every assignment is a
/// zero extension (or every one a sign extension) of a value of at most
/// `k` bits (8, 16, 32 or 64, narrower than its own), a constant that is
/// one, or an undefined value (which may be one), becomes a variable of
/// `k` bits, unsigned (signed), assigned the
/// low `k` bits of each value; each read reads its extension back. So
/// `v = zext.64(x32); f(v)` is `v = x32; f(zext.64(v))`, and C's own
/// conversions say the extension (`uint32_t v = x; f(v)`), where the
/// 64-bit variable needed a cast at each assignment. Preserves nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Narrow;

impl<'e> Pass<Function, L2Env<'e>> for Narrow {
    fn name(&self) -> &'static str {
        "narrow"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L2Env<'e>>,
    ) -> Result<Changed, Refusal> {
        let mut info = Info::of(function, cx);
        let facts = Facts::of(function, cx)?;
        let widths = narrow_widths(function, &facts);
        let extended = extended_widths(function, &facts, &widths);
        if widths.is_empty() && extended.is_empty() {
            return Ok(Changed::No);
        }
        cx.fuel.spend(size(function))?;
        let renamed = narrowed_variables(function, &facts, &widths, &extended);
        let live: Vec<StmtId> = (0..function.stmts.len())
            .map(|index| StmtId(u32::try_from(index).unwrap_or(u32::MAX)))
            .filter(|&id| facts.position(id).is_some())
            .collect();
        for at in live {
            let mut before = |function: &mut Function, info: &mut Info, id: ExprId| {
                if let Some(&Expr::Var(var)) = function.expr(id)
                    && let Some(&(new, _, Some(signed))) = renamed.get(&var)
                {
                    let own = function
                        .var(var)
                        .and_then(|variable| function.types.value_width(variable.ty))?;
                    let read = append(function, info, Expr::Var(new), id);
                    let extend = Expr::Extend {
                        signed,
                        value: read,
                        width: own,
                    };
                    return Some(append(function, info, extend, id));
                }
                let Some(&Expr::Extract {
                    value,
                    offset: 0,
                    width,
                }) = function.expr(id)
                else {
                    return None;
                };
                let Some(&Expr::Var(var)) = function.expr(value) else {
                    return None;
                };
                let &(new, narrow, None) = renamed.get(&var)? else {
                    return None;
                };
                let read = append(function, info, Expr::Var(new), value);
                Some(if width == narrow {
                    read
                } else {
                    let low = Expr::Extract {
                        value: read,
                        offset: 0,
                        width,
                    };
                    append(function, info, low, id)
                })
            };
            rewrite(function, &mut info, at, &mut before);
            let Some(&Stmt::Assign {
                place: Place::Var(var),
                value,
            }) = function.stmt(at)
            else {
                continue;
            };
            let Some(&(new, width, _)) = renamed.get(&var) else {
                continue;
            };
            let low = Expr::Extract {
                value,
                offset: 0,
                width,
            };
            let value = append(function, &mut info, low, value);
            if let Some(stmt) = function.stmts.get_mut(at.0 as usize) {
                *stmt = Stmt::Assign {
                    place: Place::Var(new),
                    value,
                };
            }
        }
        Ok(Changed::Yes)
    }
}

/// The new variables of the locals [`Narrow`] narrows (`widths`) and holds
/// at the width of their extensions (`extended`): per old variable, the new
/// one, its width, and for an extended one whether its reads sign-extend
/// it. One whose every assignment extends a `char` (a character loaded
/// with `movzx`) is a `char`, as what it holds is ([`characters`]).
fn narrowed_variables(
    function: &mut Function,
    facts: &Facts,
    widths: &BTreeMap<VarId, u16>,
    extended: &BTreeMap<VarId, (u16, bool)>,
) -> BTreeMap<VarId, (VarId, u16, Option<bool>)> {
    let mut renamed = BTreeMap::new();
    let wanted = widths
        .iter()
        .map(|(&var, &width)| (var, width, None))
        .chain(
            extended
                .iter()
                .map(|(&var, &(width, signed))| (var, width, Some(signed))),
        );
    for (var, width, extension) in wanted {
        let Some(old) = function.var(var) else {
            continue;
        };
        let (name, origins, evidence) = (old.name.clone(), old.origins.clone(), old.evidence);
        let character = characters(function, facts, var, width);
        let deduced = extension.is_some() || character.is_some();
        let narrowed = match (character, extension, function.types.get(old.ty)) {
            (Some(character), ..) => character,
            (None, Some(true), _) | (None, None, Some(&Type::Int(_))) => Type::Int(width),
            (None, Some(false), _) | (None, None, Some(&Type::UInt(_))) => Type::UInt(width),
            (None, None, Some(_) | None) => Type::Bits(width),
        };
        // The extension, or what is extended, is what the new type is
        // deduced from.
        let evidence = if deduced { Evidence::Deduced } else { evidence };
        let ty = function.types.intern(narrowed);
        let new = Variable {
            kind: VarKind::Local,
            name,
            ty,
            evidence,
            origins,
        };
        renamed.insert(var, (function.add_var(new), width, extension));
    }
    renamed
}

/// `char`, if every assignment of `var` extends a value of L2 type
/// `char` (a load's or a variable's) and `width` is 8: the type of what
/// the variable holds once it is narrowed to those bits.
fn characters(function: &Function, facts: &Facts, var: VarId, width: u16) -> Option<Type> {
    let defs = facts.defs.get(var.0 as usize)?;
    let mut found = None;
    for &def in defs {
        let &Stmt::Assign {
            place: Place::Var(target),
            value,
        } = function.stmt(def)?
        else {
            return None;
        };
        // What is extended, through an extension of an extension
        // (`movzx` to 32 bits, then the register's 64).
        let mut inner = value;
        while let Some(&Expr::Extend { value: from, .. }) = function.expr(inner) {
            inner = from;
        }
        if inner == value {
            return None;
        }
        let ty = if let Expr::Load { ty, .. } | Expr::Cast { ty, .. } = *function.expr(inner)? {
            ty
        } else if let Expr::Var(source) = *function.expr(inner)? {
            function.var(source)?.ty
        } else {
            return None;
        };
        let character @ Type::Char { .. } = function.types.get(ty)?.clone() else {
            return None;
        };
        if target != var || width != 8 || found.is_some_and(|other| other != character) {
            return None;
        }
        found = Some(character);
    }
    found
}

/// The locals [`Narrow`] narrows, with their new widths.
fn narrow_widths(function: &Function, facts: &Facts) -> BTreeMap<VarId, u16> {
    // Per variable: the widest low part read, or 0 for a read of another
    // kind.
    let mut widest: BTreeMap<VarId, u16> = BTreeMap::new();
    let mut other: BTreeSet<VarId> = BTreeSet::new();
    let mut seen = vec![false; function.exprs.len()];
    for (index, stmt) in function.stmts.iter().enumerate() {
        let id = StmtId(u32::try_from(index).unwrap_or(u32::MAX));
        if facts.position(id).is_none() {
            continue;
        }
        let mut work = Vec::new();
        for root in roots(stmt) {
            if let Some(&Expr::Var(var)) = function.expr(root) {
                other.insert(var);
            }
            work.push(root);
        }
        while let Some(at) = work.pop() {
            if !first_visit(&mut seen, at) {
                continue;
            }
            let Some(&expr) = function.expr(at) else {
                continue;
            };
            for operand in expr.operands(function) {
                work.push(operand);
                let Some(&Expr::Var(var)) = function.expr(operand) else {
                    continue;
                };
                if let Expr::Extract {
                    offset: 0, width, ..
                } = expr
                {
                    let slot = widest.entry(var).or_insert(0);
                    *slot = (*slot).max(width);
                } else {
                    other.insert(var);
                }
            }
        }
    }
    widest.retain(|&var, width| {
        let Some(variable) = function.var(var) else {
            return false;
        };
        let narrower = match (function.types.get(variable.ty), variable.evidence) {
            (Some(&Type::Bits(own)), Evidence::Default)
            | (Some(&(Type::Int(own) | Type::UInt(own))), Evidence::Deduced) => *width < own,
            _ => false,
        };
        let assigned = facts.defs.get(var.0 as usize).is_some_and(|defs| {
            defs.iter().all(|&def| {
                matches!(function.stmt(def), Some(&Stmt::Assign { place: Place::Var(target), .. }) if target == var)
            })
        });
        *width > 0
            && narrower
            && assigned
            && variable.kind == VarKind::Local
            && !other.contains(&var)
    });
    widest
}

/// The variables read as an address (loaded or stored through) or as the
/// value of a variable that is no integer: C converts a narrower integer
/// to a pointer only by a cast through the pointer-wide one, which the
/// wide variable did not need.
fn pointer_reads(function: &Function) -> BTreeSet<VarId> {
    let var_of = |id: ExprId| match function.expr(id) {
        Some(&Expr::Var(var)) => Some(var),
        Some(_) | None => None,
    };
    let integer = |var: VarId| {
        function.var(var).is_some_and(|variable| {
            matches!(
                function.types.get(variable.ty),
                Some(Type::Bits(_) | Type::Int(_) | Type::UInt(_) | Type::Char { .. })
            )
        })
    };
    let mut pointers: BTreeSet<VarId> = function
        .exprs
        .iter()
        .filter_map(|expr| {
            if let Expr::Load { address, .. } = *expr {
                var_of(address)
            } else {
                None
            }
        })
        .collect();
    for stmt in &function.stmts {
        let Stmt::Assign { place, value } = stmt else {
            continue;
        };
        match *place {
            Place::Var(target) if !integer(target) => pointers.extend(var_of(*value)),
            Place::Var(_) => {}
            Place::Memory { address, .. } => pointers.extend(var_of(address)),
        }
    }
    pointers
}

/// The locals [`Narrow`] holds at the width of what extends into them,
/// with that width and whether the extensions are signed (none of
/// `narrowed`, none read as an address or assigned to a variable that is
/// no integer, [`pointer_reads`]).
fn extended_widths(
    function: &Function,
    facts: &Facts,
    narrowed: &BTreeMap<VarId, u16>,
) -> BTreeMap<VarId, (u16, bool)> {
    let pointers = pointer_reads(function);
    let mut out = BTreeMap::new();
    for (index, defs) in facts.defs.iter().enumerate() {
        let var = VarId(u32::try_from(index).unwrap_or(u32::MAX));
        let Some(variable) = function.var(var) else {
            continue;
        };
        let ((Some(&Type::Bits(own)), Evidence::Default)
        | (Some(&(Type::Int(own) | Type::UInt(own))), Evidence::Deduced)) =
            (function.types.get(variable.ty), variable.evidence)
        else {
            continue;
        };
        if variable.kind != VarKind::Local
            || narrowed.contains_key(&var)
            || pointers.contains(&var)
            || defs.is_empty()
        {
            continue;
        }
        // The extensions' kind and widest source, and the constants.
        let mut kind = None;
        let mut widest = 0;
        let mut constants = Vec::new();
        let every = defs.iter().all(|&def| {
            let Some(&Stmt::Assign {
                place: Place::Var(target),
                value,
            }) = function.stmt(def)
            else {
                return false;
            };
            if target != var {
                return false;
            }
            match function.expr(value) {
                Some(&Expr::Extend {
                    signed,
                    value: source,
                    ..
                }) => {
                    let Some(width) = function.width(source) else {
                        return false;
                    };
                    widest = widest.max(width);
                    *kind.get_or_insert(signed) == signed
                }
                Some(&Expr::Const(bits)) => {
                    constants.push(bits);
                    true
                }
                // Not an unknown value, which held narrow would be chosen
                // to extend its low bits.
                Some(_) | None => false,
            }
        });
        let Some(signed) = kind else {
            continue;
        };
        let width = [8, 16, 32, 64].into_iter().find(|&width| width >= widest);
        let Some(width) = width.filter(|&width| width < own) else {
            continue;
        };
        let fits = |bits: Bits| {
            let low = bits.extract(0, width);
            bits == if signed { low.sext(own) } else { low.zext(own) }
        };
        if every && constants.into_iter().all(fits) {
            out.insert(var, (width, signed));
        }
    }
    out
}

/// Dead code (pass `dead-code`): an assignment to a variable not in memory
/// that nothing reads (but assignments to itself) is removed, but for the
/// loads in its value, each kept as an expression statement (for its
/// fault, in order; a call as a call statement, the value dropped); so is
/// a variable's assignment to itself (`a = a`,
/// what propagating a saved copy back leaves); a call whose results all
/// go to such variables drops them. A variable nothing reads any more is
/// then not printed. An assignment removed with nothing kept gives its
/// instructions (and its value's) to the nodes standing for the
/// instructions that read the L1 values it stood for ([`Feeds`]): where
/// what it computed went (a copy coalescing made `a = a`, to the
/// instruction reading the copy). Preserves nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Prune;

impl<'e> Pass<Function, L2Env<'e>> for Prune {
    fn name(&self) -> &'static str {
        "dead-code"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L2Env<'e>>,
    ) -> Result<Changed, Refusal> {
        let info = Info::of(function, cx);
        let facts = Facts::of(function, cx)?;
        let dead = |var: VarId| {
            let index = var.0 as usize;
            !in_memory(function, var)
                && facts.reads.get(index) == facts.own.get(index)
                && function.var(var).is_some_and(|variable| {
                    matches!(variable.kind, VarKind::Local | VarKind::Parameter)
                })
        };
        let mut replaced: BTreeMap<StmtId, Vec<ExprId>> = BTreeMap::new();
        let mut dropped: Vec<StmtId> = Vec::new();
        for (index, stmt) in function.stmts.iter().enumerate() {
            let id = StmtId(u32::try_from(index).unwrap_or(u32::MAX));
            if facts.position(id).is_none() {
                continue;
            }
            if let &Stmt::Assign {
                place: Place::Var(var),
                value,
            } = stmt
                && (dead(var)
                    || !in_memory(function, var)
                        && matches!(function.expr(value), Some(&Expr::Var(read)) if read == var))
            {
                replaced.insert(id, loads(function, &info, value));
            } else if let Stmt::Call { results, .. } = stmt
                && !results.is_empty()
                && results
                    .iter()
                    .all(|place| matches!(*place, Place::Var(var) if dead(var)))
            {
                dropped.push(id);
            }
        }
        if replaced.is_empty() && dropped.is_empty() {
            return Ok(Changed::No);
        }
        if let Some(feeds) = cx.env.feeds {
            let mut removed = Vec::new();
            super::rules::statements(function, &function.body, &mut removed);
            removed.retain(|id| replaced.get(id).is_some_and(Vec::is_empty));
            forward(function, &facts, feeds, &removed);
        }
        let mut kept: BTreeMap<StmtId, Vec<StmtId>> = BTreeMap::new();
        for (id, parts) in replaced {
            let origins = function.provenance.stmt(id).to_vec();
            let statements = parts
                .into_iter()
                .map(|part| {
                    let (stmt, own) = kept_part(function, part);
                    let new = function.add_stmt(stmt);
                    let all: Vec<Origin> = origins.iter().chain(&own).copied().collect();
                    if !all.is_empty() {
                        function.provenance.set_stmt(new, &all);
                    }
                    new
                })
                .collect();
            kept.insert(id, statements);
        }
        for id in dropped {
            if let Some(Stmt::Call { results, .. }) = function.stmts.get_mut(id.0 as usize) {
                results.clear();
            }
        }
        splice(&mut function.body, &kept);
        for (index, stmt) in function.stmts.iter_mut().enumerate() {
            let id = StmtId(u32::try_from(index).unwrap_or(u32::MAX));
            if facts.position(id).is_some() {
                for block in blocks_mut(stmt) {
                    splice(block, &kept);
                }
            }
        }
        Ok(Changed::Yes)
    }
}

/// The statement keeping `part` (an outermost load or call of a dead
/// value) for its fault or effect: a call as a call statement, its value
/// dropped (with the call's own origins, by which a call is known); else
/// an expression statement.
fn kept_part(function: &Function, part: ExprId) -> (Stmt, Vec<Origin>) {
    if let Some(&Expr::Call(id)) = function.expr(part)
        && let Some(call) = function.call(id)
    {
        let stmt = Stmt::Call {
            results: Vec::new(),
            call: call.clone(),
        };
        return (stmt, function.provenance.expr(part).to_vec());
    }
    (Stmt::Expr(part), Vec::new())
}

/// How many nodes of a removed assignment's value [`forward`] takes the
/// instructions of, at most.
const FORWARDED: usize = 256;

/// The nodes standing for each instruction: expressions, statements.
type Standing = (BTreeMap<u64, Vec<ExprId>>, BTreeMap<u64, Vec<StmtId>>);

/// The nodes of the statements in the body for which `take` holds (and
/// of their expressions) standing for each instruction.
fn standing(function: &Function, facts: &Facts, take: &dyn Fn(StmtId) -> bool) -> Standing {
    let (mut exprs, mut stmts): Standing = Default::default();
    let mut seen = vec![false; function.exprs.len()];
    for (index, stmt) in function.stmts.iter().enumerate() {
        let id = StmtId(u32::try_from(index).unwrap_or(u32::MAX));
        if facts.position(id).is_none() || !take(id) {
            continue;
        }
        for origin in function.provenance.stmt(id) {
            if let &Origin::Instruction(address) = origin {
                stmts.entry(address).or_default().push(id);
            }
        }
        let mut work = roots(stmt);
        while let Some(e) = work.pop() {
            if !first_visit(&mut seen, e) {
                continue;
            }
            for origin in function.provenance.expr(e) {
                if let &Origin::Instruction(address) = origin {
                    exprs.entry(address).or_default().push(e);
                }
            }
            if let Some(expr) = function.expr(e) {
                work.extend(expr.operands(function));
            }
        }
    }
    (exprs, stmts)
}

/// Gives the instructions each of the assignments `removed` and its
/// value's nodes stand for, and no node left does (an instruction still
/// standing elsewhere keeps its own line), to the nodes left standing
/// for the instructions that read its L1 values (`feeds`): an
/// expression's where one stands for such an instruction, else a
/// statement's; where a reader is another of `removed` (later: they are
/// in order), to that one, to pass on.
fn forward(function: &mut Function, facts: &Facts, feeds: &Feeds<'_>, removed: &[StmtId]) {
    let going: BTreeSet<StmtId> = removed.iter().copied().collect();
    let (exprs, stmts) = standing(function, facts, &|id| !going.contains(&id));
    let (_, passing) = standing(function, facts, &|id| going.contains(&id));
    let alive = |address: &u64| exprs.contains_key(address) || stmts.contains_key(address);
    let mut given: BTreeMap<StmtId, Vec<Origin>> = BTreeMap::new();
    for &id in removed {
        let own = function.provenance.stmt(id);
        let readers: Vec<u64> = own
            .iter()
            .filter_map(|origin| {
                if let Origin::Value(value) = *origin {
                    Some(feeds.readers(value))
                } else {
                    None
                }
            })
            .flatten()
            .collect();
        let mut folded: Vec<Origin> = own.to_vec();
        folded.extend(given.remove(&id).unwrap_or_default());
        if let Some(&Stmt::Assign { value, .. }) = function.stmt(id) {
            let mut nodes = BTreeSet::new();
            let mut work = vec![value];
            while let Some(e) = work.pop() {
                if nodes.len() >= FORWARDED || !nodes.insert(e) {
                    continue;
                }
                folded.extend_from_slice(function.provenance.expr(e));
                if let Some(expr) = function.expr(e) {
                    work.extend(expr.operands(function));
                }
            }
        }
        folded.retain(|origin| matches!(origin, Origin::Instruction(address) if !alive(address)));
        if folded.is_empty() {
            continue;
        }
        for address in readers {
            if let Some(targets) = exprs.get(&address) {
                for &target in targets {
                    function.provenance.absorb_expr(target, &folded);
                }
            } else if let Some(targets) = stmts.get(&address) {
                for &target in targets {
                    function.provenance.absorb_stmt(target, &folded);
                }
            } else {
                for &target in passing.get(&address).into_iter().flatten() {
                    if target != id {
                        given.entry(target).or_default().extend_from_slice(&folded);
                    }
                }
            }
        }
    }
}

/// `block` with each statement `replaced` maps replaced by its list.
fn splice(block: &mut Block, replaced: &BTreeMap<StmtId, Vec<StmtId>>) {
    if !block.iter().any(|id| replaced.contains_key(id)) {
        return;
    }
    let old = mem::take(block);
    for id in old {
        match replaced.get(&id) {
            Some(list) => block.extend(list.iter().copied()),
            None => block.push(id),
        }
    }
}

/// The blocks `stmt` holds, as [`Stmt::blocks`] lists them, to change.
fn blocks_mut(stmt: &mut Stmt) -> Vec<&mut Block> {
    match stmt {
        Stmt::If {
            then, otherwise, ..
        } => vec![then, otherwise],
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => vec![body],
        Stmt::For {
            init, step, body, ..
        } => vec![init, step, body],
        Stmt::Switch { arms, .. } => arms.iter_mut().map(|arm| &mut arm.body).collect(),
        Stmt::Try { body, handlers } => core::iter::once(body)
            .chain(handlers.iter_mut().map(|handler| &mut handler.body))
            .collect(),
        Stmt::Assign { .. }
        | Stmt::Call { .. }
        | Stmt::Intrinsic { .. }
        | Stmt::Expr(_)
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Label(_)
        | Stmt::Goto(_)
        | Stmt::Return(_)
        | Stmt::Trap(_)
        | Stmt::Unreachable
        | Stmt::Escape { .. }
        | Stmt::VaStart { .. } => Vec::new(),
    }
}

/// Marks `id` in `seen` (one flag per expression of the function, an id
/// past them never marked); whether it was not marked before.
fn first_visit(seen: &mut [bool], id: ExprId) -> bool {
    match seen.get_mut(id.0 as usize) {
        Some(flag) => !mem::replace(flag, true),
        None => true,
    }
}

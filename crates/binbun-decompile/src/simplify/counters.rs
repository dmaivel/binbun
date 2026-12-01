//! Counters of bytes stepped by an element's size, as counters of the
//! elements: [`Counters`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use binbun_ast::ir::{Expr, ExprId, Function, Place, Stmt, StmtId, VarId, VarKind, Variable};
use binbun_ast::types::{Evidence, Type, TypeId};
use binbun_semantics::bits::Bits;
use binbun_semantics::core::pass::{Changed, Cx, Pass, Refusal};
use binbun_semantics::ir::Binary;

use super::expr::{Info, append, map_roots, reads, rebuild, roots};
use super::rules::statements;
use crate::pass::{L2Env, size};

/// The pass `counters`: a local of the pointer's width that each of its
/// assignments sets to a constant, to a value times `s` (`v = n << 2`)
/// or steps by a constant (`v = v - 4`), and at least one steps, each
/// constant a whole number of `s` bytes, where `s` (2, 4, 8 or 16) is the
/// size of each element read or written at a pointer plus it
/// (`*(int32_t *)(p + v)`, at least one), becomes a new local `i` that
/// counts the elements (`i = 0`, `i = n`, `i = i - 1`), and each read of
/// `v` is `i << k` (`s = 2^k`): the printer then writes the element
/// (`p[i]`), not bytes (`*(int32_t *)((uint8_t *)p + v)`).
///
/// Exact, with no bound needed: by its assignments `v` is `s·n` modulo
/// 2^w where `i` is `n` (each constant divided by `s` as a signed number,
/// so a step back of 4 is `i - 1`; `n << k` is `n` times `s`), and `i <<
/// k` is that. `i` has no L1
/// counterpart, as [`ArrayLoops`](crate::structure::ArrayLoops)' index
/// has none: the differential check compares what the runs do, never
/// locals; `v`'s assignments become `i`'s, with their provenance. Not
/// where `v` is written otherwise (a call's result) or assigned in an
/// expression.
///
/// Preserves nothing. Fuel: a unit per statement; where a local steps by
/// an even number of bytes at each assignment, a unit per statement and
/// expression more.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters;

/// An assignment of a counter.
#[derive(Clone, Copy, Debug)]
enum Def {
    /// `v = c`.
    Const(u64),
    /// `v = v + c` (`v - c` as `v + -c`).
    Step(u64),
    /// `v = x · f` (`x << k` with `f = 2^k`): `f`. `x` is read from the
    /// statement when it is rewritten: rewriting another counter first
    /// may have rebuilt it (`v = u << 2` with `u` a counter too).
    Scaled(u64),
}

impl Def {
    /// Whether it is a whole number of elements of `size` bytes.
    fn whole(self, size: u64) -> bool {
        match self {
            Self::Const(c) | Self::Step(c) => c.cast_signed() % size.cast_signed() == 0,
            Self::Scaled(factor) => factor == size,
        }
    }

    /// Whether it is a whole number of elements of some size: an even
    /// number of bytes.
    fn even(self) -> bool {
        match self {
            Self::Const(c) | Self::Step(c) => c % 2 == 0,
            Self::Scaled(_) => true,
        }
    }
}

/// What the walk finds of a local.
#[derive(Debug, Default)]
struct Found {
    /// Its assignments.
    defs: Vec<(StmtId, Def)>,
    /// The size of the elements accessed at a pointer plus it, while they
    /// agree.
    size: Option<u64>,
    /// Whether it is no counter.
    bad: bool,
}

impl<'e> Pass<Function, L2Env<'e>> for Counters {
    fn name(&self) -> &'static str {
        "counters"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L2Env<'e>>,
    ) -> Result<Changed, Refusal> {
        let width = function.types.pointer_width();
        let mut list = Vec::new();
        statements(function, &function.body, &mut list);
        cx.fuel
            .spend(u64::try_from(list.len()).unwrap_or(u64::MAX))?;
        let mut found: BTreeMap<VarId, Found> = BTreeMap::new();
        for &at in &list {
            assignments(function, width, at, &mut found);
        }
        // A counter steps, and by an even number of bytes everywhere.
        found.retain(|_, found| {
            !found.bad
                && found
                    .defs
                    .iter()
                    .any(|&(_, def)| matches!(def, Def::Step(_)))
                && found.defs.iter().all(|&(_, def)| def.even())
        });
        if found.is_empty() {
            return Ok(Changed::No);
        }
        cx.fuel.spend(size(function))?;
        for &at in &list {
            uses(function, at, &mut found);
        }
        let mut info = Info::new(function);
        let mut changed = false;
        for (var, found) in found {
            let Some(size) = found.size else {
                continue;
            };
            if found.bad || !found.defs.iter().all(|&(_, def)| def.whole(size)) {
                continue;
            }
            rewrite(function, &mut info, &list, (var, &found.defs), size);
            changed = true;
        }
        Ok(changed.into())
    }
}

/// Whether `var` may be a counter: a local of `width` bits.
fn local(function: &Function, var: VarId, width: u16) -> bool {
    function.var(var).is_some_and(|variable| {
        variable.kind == VarKind::Local
            && function.types.width(variable.ty) == Some(u64::from(width))
    })
}

/// The constant of expression `id`, if it is one of `width` bits.
fn constant(function: &Function, id: ExprId, width: u16) -> Option<u64> {
    match function.expr(id) {
        Some(Expr::Const(bits)) if bits.width() == width => Some(bits.low_u64()),
        Some(_) | None => None,
    }
}

/// The locals statement `at` writes, into `found`: as a counter's
/// assignment ([`Def`]), or otherwise.
fn assignments(function: &Function, width: u16, at: StmtId, found: &mut BTreeMap<VarId, Found>) {
    let Some(stmt) = function.stmt(at) else {
        return;
    };
    for place in stmt.places() {
        let &Place::Var(var) = place else {
            continue;
        };
        if !local(function, var, width) {
            continue;
        }
        let entry = found.entry(var).or_default();
        match def(function, var, stmt, width) {
            Some(def) => entry.defs.push((at, def)),
            None => entry.bad = true,
        }
    }
}

/// What statement `at` tells of the locals in `found`: the elements
/// accessed at a pointer plus one, and an assignment of one in an
/// expression.
fn uses(function: &Function, at: StmtId, found: &mut BTreeMap<VarId, Found>) {
    let Some(stmt) = function.stmt(at) else {
        return;
    };
    for place in stmt.places() {
        if let Place::Memory { address, ty } = *place {
            access(function, address, ty, found);
        }
    }
    let mut work = roots(stmt);
    let mut seen = BTreeSet::new();
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(&expr) = function.expr(id) else {
            continue;
        };
        if let Expr::Assign { var, .. } = expr
            && let Some(entry) = found.get_mut(&var)
        {
            entry.bad = true;
        }
        if let Expr::Load { address, ty } = expr {
            access(function, address, ty, found);
        }
        work.extend(expr.operands(function));
    }
}

/// The counter's assignment `stmt` makes of `var`, if it is one.
fn def(function: &Function, var: VarId, stmt: &Stmt, width: u16) -> Option<Def> {
    let &Stmt::Assign {
        place: Place::Var(_),
        value,
    } = stmt
    else {
        return None;
    };
    if let Some(c) = constant(function, value, width) {
        return Some(Def::Const(c));
    }
    let &Expr::Binary(op, x, y) = function.expr(value)? else {
        return None;
    };
    let reads_var = |id: ExprId| {
        let mut read = BTreeSet::new();
        reads(function, id, &mut read);
        read.contains(&var)
    };
    match op {
        Binary::Add | Binary::Sub => {
            if !matches!(function.expr(x), Some(&Expr::Var(read)) if read == var) {
                return None;
            }
            let c = constant(function, y, width)?;
            Some(Def::Step(if op == Binary::Sub {
                c.wrapping_neg()
            } else {
                c
            }))
        }
        Binary::Shl => {
            let factor = 1u64.checked_shl(u32::try_from(constant(function, y, width)?).ok()?)?;
            (matches!(factor, 2 | 4 | 8 | 16) && !reads_var(x)).then_some(Def::Scaled(factor))
        }
        Binary::Mul => {
            let factor = constant(function, y, width)?;
            (matches!(factor, 2 | 4 | 8 | 16) && !reads_var(x)).then_some(Def::Scaled(factor))
        }
        Binary::UDiv
        | Binary::URem
        | Binary::SDiv
        | Binary::SRem
        | Binary::And
        | Binary::Or
        | Binary::Xor
        | Binary::LShr
        | Binary::AShr
        | Binary::Rol
        | Binary::Ror
        | Binary::Eq
        | Binary::Ne
        | Binary::ULt
        | Binary::ULe
        | Binary::SLt
        | Binary::SLe => None,
    }
}

/// An access of type `ty` at `address`: where that is a pointer plus a
/// local of `found`, the local's elements are its size.
fn access(function: &Function, address: ExprId, ty: TypeId, found: &mut BTreeMap<VarId, Found>) {
    let Some(&Expr::Binary(Binary::Add, x, y)) = function.expr(address) else {
        return;
    };
    let pointer = |id: ExprId| {
        let ty = match function.expr(id) {
            Some(&Expr::Var(var)) => function.var(var).map(|variable| variable.ty),
            Some(&(Expr::Load { ty, .. } | Expr::Cast { ty, .. })) => Some(ty),
            Some(_) | None => None,
        };
        ty.is_some_and(|ty| matches!(function.types.get(ty), Some(Type::Pointer(_))))
    };
    for (base, term) in [(x, y), (y, x)] {
        let Some(&Expr::Var(var)) = function.expr(term) else {
            continue;
        };
        if !pointer(base) {
            continue;
        }
        let Some(entry) = found.get_mut(&var) else {
            continue;
        };
        let bytes = function.types.width(ty).map(|bits| bits / 8);
        match bytes {
            Some(bytes @ (2 | 4 | 8 | 16)) if entry.size.is_none_or(|size| size == bytes) => {
                entry.size = Some(bytes);
            }
            Some(_) | None => entry.bad = true,
        }
    }
}

/// `var`, assigned by `defs`, as a new local counting elements of `size`
/// bytes: its assignments the new local's, each constant divided by
/// `size` and a scaled value unscaled, and each read of it in the
/// statements `list` the new local shifted back to bytes.
fn rewrite(
    function: &mut Function,
    info: &mut Info,
    list: &[StmtId],
    (var, defs): (VarId, &[(StmtId, Def)]),
    size: u64,
) {
    let width = function.types.pointer_width();
    let ty = function.types.intern(Type::UInt(width));
    let index = function.add_var(Variable {
        kind: VarKind::Local,
        name: None,
        ty,
        evidence: Evidence::Deduced,
        origins: Vec::new(),
    });
    let count = |c: u64| (c.cast_signed() / size.cast_signed()).cast_unsigned();
    for &(def, kind) in defs {
        let Some(&Stmt::Assign { value, .. }) = function.stmt(def) else {
            continue;
        };
        let new = match kind {
            // `v = v - 4` as `i = i + -1`, which prints `i--`.
            Def::Step(c) => {
                let read = append(function, info, Expr::Var(index), value);
                let k = append(
                    function,
                    info,
                    Expr::Const(Bits::from_u64(width, count(c))),
                    value,
                );
                append(function, info, Expr::Binary(Binary::Add, read, k), value)
            }
            Def::Const(c) => append(
                function,
                info,
                Expr::Const(Bits::from_u64(width, count(c))),
                value,
            ),
            // The scaled value as the statement now has it.
            Def::Scaled(_) => match function.expr(value) {
                Some(&Expr::Binary(Binary::Shl | Binary::Mul, x, _)) => x,
                _ => continue,
            },
        };
        if let Some(stmt) = function.stmts.get_mut(def.0 as usize) {
            *stmt = Stmt::Assign {
                place: Place::Var(index),
                value: new,
            };
        }
    }
    let shift = u64::from(size.trailing_zeros());
    for &at in list {
        if defs.iter().any(|&(def, _)| def == at) {
            continue;
        }
        let Some(stmt) = function.stmt(at) else {
            continue;
        };
        let mut memo = BTreeMap::new();
        for root in roots(stmt) {
            rebuild(
                function,
                info,
                root,
                &mut memo,
                &mut |function: &mut Function, info: &mut Info, id: ExprId| {
                    if !matches!(function.expr(id), Some(&Expr::Var(read)) if read == var) {
                        return None;
                    }
                    let read = append(function, info, Expr::Var(index), id);
                    let shift = append(
                        function,
                        info,
                        Expr::Const(Bits::from_u64(width, shift)),
                        id,
                    );
                    Some(append(
                        function,
                        info,
                        Expr::Binary(Binary::Shl, read, shift),
                        id,
                    ))
                },
                &mut |_, _, _| None,
            );
        }
        if let Some(stmt) = function.stmts.get_mut(at.0 as usize) {
            map_roots(stmt, &mut |root| memo.get(&root).copied().unwrap_or(root));
        }
    }
}

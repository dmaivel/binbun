//! Where a computed jump can go, when it reads a table: the guard that
//! bounds the index, then the jump's address computed for every index in
//! the bound, reading the table from memory known before the program runs.
//!
//! 1. Guards: walking up the dominators from the jump, a branch whose one
//!    side leads to the jump (that side's block has no other way in) tells
//!    a condition that holds there; read as a comparison
//!    ([`condition::comparison`]) of a value `y` with a constant, it bounds
//!    `y` (`y <= N` unsigned: `0..=N`; `y == N`: `N`). A condition made a
//!    number and tested again is read as the condition ([`guard`]).
//! 2. The address is computed for each `y` in the bound, nearest guard
//!    first, with `y` put in wherever the same value occurs (the same
//!    operation on the same operands, through stack slots: a switch index
//!    spilled and reloaded, or loaded twice with nothing stored between,
//!    is the same value), constants from
//!    [`constant`](crate::constant), table entries from [`ReadOnly`]
//!    memory. If any address depends on something else, the guard does not
//!    bound this jump.
//! 3. No guard: if the address of a table read depends on a narrow value
//!    zero-extended (`movzx ecx, byte [..]`, `ldrb w0, [..]`: an enum's
//!    discriminant, whose range the compiler knew from its type), its
//!    width bounds it. The table is
//!    rarely that long: its entries are computed until one cannot be, and
//!    the caller must decide where the table ends ([`Bound::Width`]), from
//!    where each entry was read ([`Entry::reads`]).
//! 4. Neither: no targets.
//!
//! [`Switches`] reads a resolved jump back as a switch: the jump goes to
//! the block its table's entry names for each value of the index, so it
//! is a switch on the index (or on the value the index is a constant away
//! from: `c - 'a'` is `c` with cases from `'a'`), each case the entry's
//! block. Where a guard bounds the index, those cases are every way the
//! jump is reached; where only its width does, the jump's address
//! computed is the way past them.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use binbun_semantics::bits::Bits;
use binbun_semantics::core::pass::{Analyses, Analysis};
use binbun_semantics::interpret::{self, Value as Bitvalue};
use binbun_semantics::ir::Binary;

use crate::condition::{self, Comparison, Relation, defining};
use crate::constant::{Constants, ReadOnly};
use crate::graph::{self, Dominators};
use crate::ir::{Block, BlockId, Definition, Function, Op, Terminator, Type, Value};
use crate::pass::L1Env;
use crate::stack::Stack;

/// The most entries a table may have.
pub const LIMIT: u64 = 4096;

/// What the analysis needs about the function.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The function.
    pub function: &'a Function,
    /// Its constants.
    pub constants: &'a Constants,
    /// Its stack.
    pub stack: &'a Stack,
}

/// What bounds a table's index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// A branch the jump is only reached through: the entries are those
    /// the jump can take.
    Guard,
    /// Only the index's width: the entries run past the table's end into
    /// whatever follows it.
    Width,
}

/// Where a computed jump goes for one value of its index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The jump's address.
    pub target: u64,
    /// The addresses of the memory reads it was computed from, in the
    /// order evaluation made them (the same order for every entry).
    pub reads: Vec<u64>,
    /// The loads that made those reads, and those that read the index
    /// again, by the values they define.
    pub loads: Vec<Value>,
}

/// Where a computed jump goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// An entry for each value of the index from [`low`](Self::low) on,
    /// in order.
    pub entries: Vec<Entry>,
    /// What bounds the index.
    pub bound: Bound,
    /// The index: the value the guard compares, or the narrow value whose
    /// width bounds it.
    pub index: Value,
    /// The index's value for the first entry (0 where its width bounds
    /// it).
    pub low: u64,
    /// The block the guard's way to the jump enters (none where the
    /// index's width bounds it): the guard holds in every block it
    /// dominates.
    pub guarded: Option<BlockId>,
    /// The block the guard's other way goes to: where the index's other
    /// values go (none where its width bounds it).
    pub outside: Option<BlockId>,
}

/// The table of the computed jump ending `block`, if a guard bounds its
/// index or its width does, to at most `limit` values; `None` if not
/// known.
pub fn targets(
    facts: Facts<'_>,
    memory: &dyn ReadOnly,
    block: BlockId,
    limit: u64,
) -> Option<Table> {
    let function = facts.function;
    let Terminator::IndirectJump { address, .. } = function.block(block)?.terminator else {
        return None;
    };
    let dominators = Dominators::new(function);
    let predecessors = graph::predecessors(function);
    let mut child = block;
    while let Some(parent) = dominators.parent(child) {
        let alone = predecessors
            .get(child.0 as usize)
            .is_some_and(|list| list.len() == 1);
        if let (
            true,
            Some(Terminator::Branch {
                condition,
                then,
                otherwise,
            }),
        ) = (alone, function.block(parent).map(|b| &b.terminator))
            && then.block != otherwise.block
            && let Some(comparison) = guard(facts, *condition)
        {
            let holds = then.block == child;
            let comparison = if holds {
                comparison
            } else {
                comparison.negate()
            };
            if let Some((index, low, high)) = bound(facts.constants, comparison)
                && high.checked_sub(low).is_some_and(|span| span < limit)
                && let Some(entries) = evaluate_all(facts, memory, address, index, low, high)
            {
                return Some(Table {
                    entries,
                    bound: Bound::Guard,
                    index,
                    low,
                    guarded: Some(child),
                    outside: Some(if holds { otherwise.block } else { then.block }),
                });
            }
        }
        child = parent;
    }
    let (index, high) = narrow(facts, address, limit)?;
    let entries = evaluate_prefix(facts, memory, address, index, high);
    (!entries.is_empty()).then_some(Table {
        entries,
        bound: Bound::Width,
        index,
        low: 0,
        guarded: None,
        outside: None,
    })
}

/// A computed jump whose table is known, read as a switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    /// The value switched on: the table's index, or the value the index is
    /// a constant away from.
    pub value: Value,
    /// The cases, in the index's order: a value of
    /// [`value`](Self::value) (of its width) and the address of the block
    /// the jump goes to for it, one of the jump's targets. Each target has
    /// one or more.
    pub cases: Vec<(u64, u64)>,
    /// Whether the cases are every value the jump is reached with (a guard
    /// bounds the index); if not, the jump's address is computed for the
    /// others.
    pub exhaustive: bool,
    /// The address of the block the guard sends the index's other values
    /// to, where it is [`exhaustive`](Self::exhaustive): cases going there
    /// go where every other value does.
    pub outside: Option<u64>,
    /// The loads that read its table (or the index again) where it is
    /// [`exhaustive`](Self::exhaustive), by the values they define, those
    /// run only where the guard holds: each reads memory known before the
    /// program runs for every case, or what the guard's own load read, so
    /// none can fault (none where it is not: the address read for the
    /// other values may).
    pub loads: BTreeSet<Value>,
}

/// The switches of a function's resolved computed jumps, by the block each
/// ends; a jump whose table cannot be read again (or does not give its
/// targets, each at least once) has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Switches(BTreeMap<BlockId, Switch>);

impl Switches {
    /// The switches of the function `facts` are of, its tables read from
    /// `memory`.
    pub fn new(facts: Facts<'_>, memory: &dyn ReadOnly) -> Self {
        let blocks = facts.function.blocks.iter().enumerate();
        Self(
            blocks
                .filter_map(|(index, _)| {
                    let block = BlockId(u32::try_from(index).ok()?);
                    Some((block, switch(facts, memory, block)?))
                })
                .collect(),
        )
    }

    /// The switch of the computed jump ending `block`, if known.
    pub fn get(&self, block: BlockId) -> Option<&Switch> {
        self.0.get(&block)
    }

    /// Whether `value` is the result of a load that reads an exhaustive
    /// switch's table ([`Switch::loads`]).
    pub fn reads_table(&self, value: Value) -> bool {
        self.0.values().any(|switch| switch.loads.contains(&value))
    }
}

impl<'e> Analysis<Function, L1Env<'e>> for Switches {
    fn compute(
        function: &Function,
        env: &L1Env<'e>,
        analyses: &mut Analyses<Function, L1Env<'e>>,
    ) -> Self {
        let constants = analyses.get::<Constants>(function, env);
        let stack = analyses.get::<Stack>(function, env);
        let facts = Facts {
            function,
            constants: &constants,
            stack: &stack,
        };
        Self::new(facts, env.memory)
    }
}

/// The switch of the computed jump ending `block`: its table read again,
/// the entries up to the guard's bound (or, bounded by the index's width,
/// those that are targets, up to the first that is not), which must give
/// every one of the jump's targets and only those.
fn switch(facts: Facts<'_>, memory: &dyn ReadOnly, block: BlockId) -> Option<Switch> {
    let function = facts.function;
    let Terminator::IndirectJump { targets: jumps, .. } = &function.block(block)?.terminator else {
        return None;
    };
    let known = jumps
        .iter()
        .map(|target| function.block(target.block).map(|b| b.address))
        .collect::<Option<BTreeSet<u64>>>()?;
    if known.is_empty() {
        return None;
    }
    let table = targets(facts, memory, block, LIMIT)?;
    let exhaustive = table.bound == Bound::Guard;
    let loads = if let Some(guarded) = table.guarded {
        let dominators = Dominators::new(function);
        let past = |inst| {
            function.blocks.iter().enumerate().any(|(index, b)| {
                b.insts.contains(&inst)
                    && u32::try_from(index)
                        .is_ok_and(|index| dominators.dominates(guarded, BlockId(index)))
            })
        };
        let read: BTreeSet<Value> = table
            .entries
            .iter()
            .flat_map(|entry| entry.loads.iter().copied())
            .collect();
        read.into_iter()
            .filter(|&load| {
                function.value(load).is_some_and(
                    |info| matches!(info.definition, Definition::Result { inst, .. } if past(inst)),
                )
            })
            .collect()
    } else {
        BTreeSet::new()
    };
    let entries: Vec<u64> = if exhaustive {
        table.entries.iter().map(|entry| entry.target).collect()
    } else {
        table
            .entries
            .iter()
            .map(|entry| entry.target)
            .take_while(|target| known.contains(target))
            .collect()
    };
    if entries.iter().copied().collect::<BTreeSet<u64>>() != known {
        return None;
    }
    let high = table
        .low
        .checked_add(u64::try_from(entries.len()).ok()?.checked_sub(1)?)?;
    let (value, delta) = rebase(facts, table.index, high);
    let Some(Type::Bits(width)) = function.ty(value) else {
        return None;
    };
    let mask = all_ones(width);
    let cases = (table.low..)
        .zip(entries)
        .map(|(index, target)| (index.wrapping_add(delta) & mask, target))
        .collect();
    Some(Switch {
        value,
        cases,
        exhaustive,
        outside: table
            .outside
            .and_then(|outside| function.block(onward(facts, outside)))
            .map(|b| b.address),
        loads,
    })
}

/// Where control entering `block` goes past blocks that only jump on,
/// values known to be constants aside (a branch's edge into the code it
/// names, with its address and the check that it is canonical), at most
/// [`DEPTH`] of them.
fn onward(facts: Facts<'_>, block: BlockId) -> BlockId {
    let function = facts.function;
    let only_constants = |b: &Block| {
        b.insts.iter().all(|&inst| {
            function.inst(inst).is_some_and(|i| {
                !i.results.is_empty()
                    && i.results
                        .iter()
                        .all(|&result| facts.constants.constant(result).is_some())
            })
        })
    };
    let mut at = block;
    for _ in 0..DEPTH {
        let Some(b) = function.block(at).filter(|b| only_constants(b)) else {
            break;
        };
        let Terminator::Jump(target) = &b.terminator else {
            break;
        };
        at = target.block;
    }
    at
}

/// `index` as a value of its width it is a constant away from, and that
/// constant: `x - c` is `x` where `x` is the index plus `c`, `x + c` is
/// `x` where `x` is the index minus `c`; any other is itself, plus 0.
/// So are the low bits of one, zero-extended or not where every index up
/// to `high` (the table's last) is a value of the narrower width (x86-64's
/// `lea edx, [r8 - 33]; cmp dl, 86; movzx edx, dl`): `x` is then the
/// value of that width the sum's operand is an extension of (or the low
/// bits of), the index plus `c` modulo the width, one to one.
fn rebase(facts: Facts<'_>, index: Value, high: u64) -> (Value, u64) {
    let function = facts.function;
    let index = plain(facts, index);
    let constant = |value: Value| facts.constants.constant(value).map(|bits| bits.low_u64());
    let offset = |value: Value| match defining(function, value) {
        Some(&Op::Binary(Binary::Sub, x, c)) if constant(x).is_none() => {
            constant(c).map(|c| (x, c))
        }
        Some(&Op::Binary(Binary::Add, x, y)) => match (constant(x), constant(y)) {
            (None, Some(c)) => Some((x, c.wrapping_neg())),
            (Some(c), None) => Some((y, c.wrapping_neg())),
            (Some(_), Some(_)) | (None, None) => None,
        },
        Some(_) | None => None,
    };
    if let Some((x, c)) = offset(index) {
        return (plain(facts, x), c);
    }
    let mut narrow = index;
    for _ in 0..DEPTH {
        let Some(&Op::Extend {
            signed: false,
            value: inner,
            ..
        }) = defining(function, narrow)
        else {
            break;
        };
        let Some(Type::Bits(width)) = function.ty(inner) else {
            break;
        };
        if high > all_ones(width) {
            break;
        }
        narrow = facts.stack.resolve(function, inner);
    }
    if let Some(Type::Bits(width)) = function.ty(narrow)
        && high <= all_ones(width)
        && let Some((x, c)) = offset(low_bits(facts, narrow, width))
        && let x = low_bits(facts, x, width)
        && function.ty(x) == Some(Type::Bits(width))
        && constant(x).is_none()
    {
        return (x, c & all_ones(width));
    }
    (index, 0)
}

/// The value nearest `value`'s definition whose low `width` bits are
/// `value`'s: through extensions and low parts that keep `width` bits or
/// more.
fn low_bits(facts: Facts<'_>, value: Value, width: u16) -> Value {
    let function = facts.function;
    let mut value = facts.stack.resolve(function, value);
    for _ in 0..DEPTH {
        let Some(
            &(Op::Extend { value: inner, .. }
            | Op::Extract {
                value: inner,
                offset: 0,
                ..
            }),
        ) = defining(function, value)
        else {
            break;
        };
        if !matches!(function.ty(inner), Some(Type::Bits(bits)) if bits >= width) {
            break;
        }
        value = facts.stack.resolve(function, inner);
    }
    value
}

/// The largest value of `width` bits.
fn all_ones(width: u16) -> u64 {
    1u64.checked_shl(u32::from(width))
        .map_or(u64::MAX, |n| n - 1)
}

/// A value `address` depends on that is zero-extended from at most
/// `limit` values, and its largest value: the nearest in a walk of
/// `address`'s operands through the arithmetic of indexing (sums, a
/// difference's first operand, products, left shifts, extensions, parts,
/// the addresses of loads, and both choices of a select: AArch64 clears a
/// branch target's top byte unless bit 55 is set), so that entries are
/// read at addresses that grow with it. Only a value inside a load's
/// address is one: a narrow value the walk meets before any load is the
/// entry read (an offset table's byte, `ldrb w2, [x1, w0, uxtw]`), not
/// what chooses it.
fn narrow(facts: Facts<'_>, address: Value, limit: u64) -> Option<(Value, u64)> {
    let function = facts.function;
    // Each value with its depth and whether it is inside a load's address.
    let mut work = vec![(address, 0, false)];
    let mut seen = BTreeSet::new();
    while let Some((value, depth, read)) = work.pop() {
        let value = facts.stack.resolve(function, value);
        if depth > DEPTH || !seen.insert((value, read)) {
            continue;
        }
        let Some(op) = defining(function, value) else {
            continue;
        };
        if read
            && let &Op::Extend {
                signed: false,
                value: inner,
                ..
            } = op
            && let Some(Type::Bits(width)) = function.ty(inner)
            && let Some(high) = 1u64.checked_shl(u32::from(width)).map(|n| n - 1)
            && high < limit
            && facts.constants.constant(inner).is_none()
        {
            return Some((inner, high));
        }
        let next: &[Value] = match op {
            Op::Binary(Binary::Add | Binary::Mul | Binary::Shl, a, b) => &[*a, *b],
            Op::Select {
                then, otherwise, ..
            } => &[*then, *otherwise],
            Op::Binary(Binary::Sub, a, _)
            | Op::Extend { value: a, .. }
            | Op::Extract { value: a, .. } => &[*a],
            Op::Load { address: a, .. } => {
                work.push((*a, depth + 1, true));
                continue;
            }
            Op::Const(_)
            | Op::Undefined(..)
            | Op::Unary(..)
            | Op::Binary(..)
            | Op::Flag(..)
            | Op::Concat { .. }
            | Op::Lanes { .. }
            | Op::Float { .. }
            | Op::Store { .. }
            | Op::Intrinsic { .. }
            | Op::Call { .. }
            | Op::SystemCall { .. }
            | Op::Landing { .. } => &[],
        };
        work.extend(next.iter().map(|&operand| (operand, depth + 1, read)));
    }
    None
}

/// What the branch condition `condition` says as a comparison
/// ([`condition::comparison`]), a condition made a number and tested
/// again read as that condition: the number compared with 1 or 0, or
/// its bit 0 taken (AArch64's `cset w8, hi` then `tbnz w8, #0`), and a
/// choice of 1 or 0 by it ([`number`]).
fn guard(facts: Facts<'_>, condition: Value) -> Option<Comparison> {
    let function = facts.function;
    let tested = |value: Value, holds: bool| {
        let (inner, positive) = number(facts, value, 0)?;
        let comparison = guard(facts, inner)?;
        Some(if positive == holds {
            comparison
        } else {
            comparison.negate()
        })
    };
    let constant = |value: Value| facts.constants.constant(value).map(|bits| bits.low_u64());
    let found = match defining(function, condition) {
        Some(&Op::Extract {
            value,
            offset: 0,
            width: 1,
        }) => tested(value, true),
        Some(&Op::Select {
            condition: inner,
            then,
            otherwise,
        }) => match (constant(then), constant(otherwise)) {
            (Some(1), Some(0)) => guard(facts, inner),
            (Some(0), Some(1)) => guard(facts, inner).map(Comparison::negate),
            _ => None,
        },
        Some(&Op::Binary(relation @ (Binary::Eq | Binary::Ne), x, y)) => {
            [(x, y), (y, x)].into_iter().find_map(|(n, c)| {
                let holds = match constant(c)? {
                    1 => relation == Binary::Eq,
                    0 => relation == Binary::Ne,
                    _ => return None,
                };
                tested(n, holds)
            })
        }
        Some(_) | None => None,
    };
    found.or_else(|| condition::comparison(function, facts.constants, condition))
}

/// The 1-bit condition `value` is a number of, through stack slots: 1
/// where it holds and 0 where not (`true`), or the other way round
/// (`false`). A 1-bit value is its own; a choice of 1 or 0 by a
/// condition, that condition's; a zero extension or the low bits of such
/// a number, the number's.
fn number(facts: Facts<'_>, value: Value, depth: u32) -> Option<(Value, bool)> {
    let function = facts.function;
    if depth > DEPTH {
        return None;
    }
    let value = facts.stack.resolve(function, value);
    if function.ty(value) == Some(Type::Bits(1)) {
        return facts
            .constants
            .constant(value)
            .is_none()
            .then_some((value, true));
    }
    let constant = |value: Value| facts.constants.constant(value).map(|bits| bits.low_u64());
    let op = defining(function, value)?;
    if let Op::Select {
        condition,
        then,
        otherwise,
    } = *op
    {
        return match (constant(then)?, constant(otherwise)?) {
            (1, 0) => Some((condition, true)),
            (0, 1) => Some((condition, false)),
            _ => None,
        };
    }
    if let Op::Extend {
        signed: false,
        value: inner,
        ..
    }
    | Op::Extract {
        value: inner,
        offset: 0,
        ..
    } = *op
    {
        return number(facts, inner, depth + 1);
    }
    None
}

/// The value a comparison with a constant bounds, and its bounds
/// (unsigned, inclusive).
fn bound(constants: &Constants, comparison: Comparison) -> Option<(Value, u64, u64)> {
    let (relation, value, constant) = match (
        constants.constant(comparison.left),
        constants.constant(comparison.right),
    ) {
        (None, Some(n)) => (comparison.relation, comparison.left, n),
        (Some(n), None) => (comparison.relation.swap(), comparison.right, n),
        (Some(_), Some(_)) | (None, None) => return None,
    };
    let n = constant.low_u64();
    match relation {
        Relation::ULe => Some((value, 0, n)),
        Relation::ULt => Some((value, 0, n.checked_sub(1)?)),
        Relation::Eq => Some((value, n, n)),
        Relation::Ne
        | Relation::UGt
        | Relation::UGe
        | Relation::SLt
        | Relation::SLe
        | Relation::SGt
        | Relation::SGe => None,
    }
}

/// `address` for every `index` from `low` to `high`, in order; `None` if
/// one cannot be computed.
fn evaluate_all(
    facts: Facts<'_>,
    memory: &dyn ReadOnly,
    address: Value,
    index: Value,
    low: u64,
    high: u64,
) -> Option<Vec<Entry>> {
    let width = match facts.function.ty(index)? {
        Type::Bits(width) => width,
        Type::Memory => return None,
    };
    (low..=high)
        .map(|i| evaluate(facts, memory, address, index, Bits::from_u64(width, i)))
        .collect()
}

/// `address` for `index` from 0 up to `high`, until one cannot be
/// computed.
fn evaluate_prefix(
    facts: Facts<'_>,
    memory: &dyn ReadOnly,
    address: Value,
    index: Value,
    high: u64,
) -> Vec<Entry> {
    let Some(Type::Bits(width)) = facts.function.ty(index) else {
        return Vec::new();
    };
    (0..=high)
        .map_while(|i| evaluate(facts, memory, address, index, Bits::from_u64(width, i)))
        .collect()
}

/// `address` with `index` set to `value`.
fn evaluate(
    facts: Facts<'_>,
    memory: &dyn ReadOnly,
    address: Value,
    index: Value,
    value: Bits,
) -> Option<Entry> {
    let mut evaluator = Evaluator {
        facts,
        memory,
        index,
        value,
        known: BTreeMap::new(),
        reads: Vec::new(),
        loads: Vec::new(),
    };
    let target = evaluator.evaluate(address, 0)?.low_u64();
    Some(Entry {
        target,
        reads: evaluator.reads,
        loads: evaluator.loads,
    })
}

/// Evaluates values with the index set.
struct Evaluator<'a> {
    facts: Facts<'a>,
    memory: &'a dyn ReadOnly,
    index: Value,
    value: Bits,
    known: BTreeMap<Value, Option<Bits>>,
    /// The addresses read so far.
    reads: Vec<u64>,
    /// The loads that read them, and those that read the index again.
    loads: Vec<Value>,
}

/// How deep evaluation and comparison go.
const DEPTH: u32 = 64;

impl Evaluator<'_> {
    fn evaluate(&mut self, value: Value, depth: u32) -> Option<Bits> {
        if depth > DEPTH {
            return None;
        }
        if let Some(&known) = self.known.get(&value) {
            return known;
        }
        let result = self.compute(value, depth);
        self.known.insert(value, result);
        result
    }

    fn compute(&mut self, value: Value, depth: u32) -> Option<Bits> {
        let facts = self.facts;
        if equivalent(facts, value, self.index, 0) {
            // The index read again (a load of what the guard's load read,
            // nothing stored between): it reads what that read.
            if matches!(defining(facts.function, value), Some(Op::Load { .. })) {
                self.loads.push(value);
            }
            return Some(self.value);
        }
        if let Some(bits) = facts.constants.constant(value) {
            return Some(bits);
        }
        let resolved = facts.stack.resolve(facts.function, value);
        if resolved != value {
            return self.evaluate(resolved, depth + 1);
        }
        let op = defining(facts.function, value)?.clone();
        let mut operands = Vec::new();
        if let Op::Load { address, bytes, .. } = op {
            let address = self.evaluate(address, depth + 1)?.low_u64();
            self.reads.push(address);
            self.loads.push(value);
            return self.memory.read(address, bytes);
        }
        if let Op::Select {
            condition,
            then,
            otherwise,
        } = op
        {
            let condition = self.evaluate(condition, depth + 1)?;
            let arm = if condition.is_zero() { otherwise } else { then };
            return self.evaluate(arm, depth + 1);
        }
        for operand in op.operands() {
            operands.push(Bitvalue::defined(self.evaluate(operand, depth + 1)?));
        }
        let result = match (op, operands.as_slice()) {
            (Op::Unary(unary, _), [a]) => interpret::unary(unary, *a),
            (Op::Binary(binary, ..), [a, b]) => interpret::binary(binary, *a, *b),
            (Op::Flag(flag, ..), [a, b, c]) => interpret::flag(flag, *a, *b, *c),
            (Op::Extract { offset, width, .. }, [a]) => interpret::extract(*a, offset, width),
            (Op::Concat { .. }, [high, low]) => interpret::concat(*high, *low),
            (Op::Extend { signed, width, .. }, [a]) => interpret::extend(signed, *a, width),
            (Op::Lanes { lanes, op, .. }, values) => interpret::lanes(op, lanes, values),
            (
                Op::Float {
                    op,
                    format,
                    lanes,
                    output,
                    ..
                },
                [rounding, values @ ..],
            ) => interpret::float(op, format, lanes, output, *rounding, values),
            (
                Op::Const(_)
                | Op::Undefined(..)
                | Op::Unary(..)
                | Op::Binary(..)
                | Op::Flag(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Select { .. }
                | Op::Float { .. }
                | Op::Load { .. }
                | Op::Store { .. }
                | Op::Intrinsic { .. }
                | Op::Call { .. }
                | Op::SystemCall { .. }
                | Op::Landing { .. },
                _,
            ) => return None,
        };
        result.known()
    }
}

/// Whether `a` and `b` are the same value: equal after following stack
/// slots, or the same pure operation on the same operands (a load being
/// pure for this: two loads of one memory, with nothing stored between,
/// from one address read the same).
fn equivalent(facts: Facts<'_>, a: Value, b: Value, depth: u32) -> bool {
    let function = facts.function;
    let a = plain(facts, a);
    let b = plain(facts, b);
    if a == b {
        return true;
    }
    if depth > DEPTH {
        return false;
    }
    let (Some(x), Some(y)) = (defining(function, a), defining(function, b)) else {
        return false;
    };
    let pure = |op: &Op| {
        matches!(
            op,
            Op::Const(_)
                | Op::Unary(..)
                | Op::Binary(..)
                | Op::Flag(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Select { .. }
                | Op::Load { .. }
        )
    };
    if !pure(x) || !pure(y) || shape(x) != shape(y) {
        return false;
    }
    x.operands()
        .into_iter()
        .zip(y.operands())
        .all(|(p, q)| equivalent(facts, p, q, depth + 1))
}

/// `value` with stack slots followed and views of a value at its own width
/// removed: the low bits of an extension back to the original width (x86:
/// `cmp eax` after a 32-bit write to `rax`) are the original value.
fn plain(facts: Facts<'_>, value: Value) -> Value {
    let function = facts.function;
    let mut value = facts.stack.resolve(function, value);
    for _ in 0..DEPTH {
        let Some(&Op::Extract {
            value: inner,
            offset: 0,
            width,
        }) = defining(function, value)
        else {
            break;
        };
        let Some(&Op::Extend {
            value: original, ..
        }) = defining(function, inner)
        else {
            break;
        };
        if function.ty(original) != Some(Type::Bits(width)) {
            break;
        }
        value = facts.stack.resolve(function, original);
    }
    value
}

/// `op` with its operands blanked: equal shapes differ only in operands.
fn shape(op: &Op) -> Op {
    let mut shape = op.clone();
    shape.map_values(&mut |_| Value(0));
    shape
}

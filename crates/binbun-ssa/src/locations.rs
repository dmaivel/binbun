//! What the builder records for the per-instruction location table
//! (`research/locations-design.md`), and its first product: the stack
//! pointer on arrival at each machine instruction.
//!
//! - [`Recording`]: built with [`build_recorded`], a function carries a
//!   log of the writes to every register (with their bits: a write of a
//!   part is followed by one of the whole, the part combined with the
//!   rest), each machine instruction's arrival (its block, the
//!   instruction counter, how much of the log came before it), and the
//!   value each register has at the start of a block where the builder
//!   made it a parameter. The builder never reads a variable to
//!   record (a read makes parameters and would number the values
//!   differently): the function is the one [`build`] builds, the
//!   recording beside it. [`Function::replace_values`] keeps its values
//!   those the passes leave.
//! - [`stack_pointer`]: per machine instruction, on arrival (before it
//!   runs), the stack pointer as the entry stack pointer plus an offset
//!   ([`Stack::offset`] of its value), else as the frame pointer's value
//!   at a known offset from the entry stack pointer (a frame sized at run
//!   time: `sub rsp, rax`), else unknown; unknown in a funclet built into
//!   the function (Microsoft x64), whose stack pointer L1 continues from
//!   the parent's. A block's state on entry is the register's value there
//!   where the builder made it a parameter, else its predecessors' common
//!   value at their end (an exception's edge from an invoke passes what
//!   the unwinder restores, not that: it is left out), else unknown. Each
//!   instruction also says which of the function's save slots
//!   ([`Save`]) hold their register's entry value there: a store to the
//!   slot ran on every path to it and the slot is not below the stack
//!   pointer.
//!
//! - [`registers`]: every register's value on arrival at each machine
//!   instruction: its last write in the instruction's block before it,
//!   else the block's state on entry (as for the stack pointer).
//!
//! [`build`]: crate::build::build
//! [`build_recorded`]: crate::build::build_recorded

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use binbun_semantics::ir::RegisterId;

use crate::graph;
use crate::ir::{BlockId, Function, InstId, Op, Terminator, Value};
use crate::stack::Stack;

/// What the builder recorded of the registers ([the module](self)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recording {
    /// Each register's width, by register (0 for one that is no bits).
    pub widths: Vec<u16>,
    /// Each machine instruction as the builder reached it, in the order
    /// built.
    pub arrivals: Vec<Arrival>,
    /// The writes to the registers, in the order made.
    pub writes: Vec<Write>,
    /// The value of a register at the start of each block where the
    /// builder made it a parameter (the parameter, or what replaced it).
    pub entries: Vec<Entry>,
}

/// A machine instruction as the builder reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// Its address.
    pub address: u64,
    /// The address after it.
    pub next: u64,
    /// The block its code starts in.
    pub block: BlockId,
    /// The function's instructions made before its own (`insts.len()`):
    /// those of its block numbered below run before it.
    pub counter: u32,
    /// How many of the [writes](Recording::writes) were made before it.
    pub writes: u32,
    /// Whether it is code of a funclet built into the function.
    pub funclet: bool,
}

/// A write to a register recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write {
    /// The function's instructions made before it (`insts.len()`).
    pub counter: u32,
    /// The block it is made in.
    pub block: BlockId,
    /// The register.
    pub register: RegisterId,
    /// The first bit written.
    pub offset: u16,
    /// How many bits: the register's width for a write of all of it (a
    /// write of a part is followed by one of the whole, the part combined
    /// with the rest).
    pub width: u16,
    /// The value written.
    pub value: Value,
}

/// A register's value at the start of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The block.
    pub block: BlockId,
    /// The register.
    pub register: RegisterId,
    /// Its value there.
    pub value: Value,
}

impl Recording {
    /// The recording of registers of `widths` (by register), nothing yet.
    pub fn new(widths: Vec<u16>) -> Self {
        Self {
            widths,
            ..Self::default()
        }
    }

    /// Whether `write` writes all of its register.
    pub fn whole(&self, write: &Write) -> bool {
        write.offset == 0
            && self
                .widths
                .get(usize::from(write.register.0))
                .is_some_and(|&width| width == write.width)
    }

    /// Replaces each value it names by `f` of it.
    pub(crate) fn map_values(&mut self, f: &mut impl FnMut(Value) -> Value) {
        for write in &mut self.writes {
            write.value = f(write.value);
        }
        for entry in &mut self.entries {
            entry.value = f(entry.value);
        }
    }
}

/// What the stack pointer is known as at an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Base {
    /// The entry stack pointer plus this offset.
    Entry(i64),
    /// Not known itself; `register` (the frame pointer) holds the entry
    /// stack pointer plus `offset`.
    Register {
        /// The register.
        register: RegisterId,
        /// Its value's offset from the entry stack pointer.
        offset: i64,
    },
}

/// A save slot: where the function saves a register its callers keep
/// (as lowering finds them: a slot of its own frame every store to which
/// stores that register's entry value, and no other register's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Save {
    /// The register.
    pub register: RegisterId,
    /// The slot's first byte, from the entry stack pointer.
    pub offset: i64,
    /// Its size in bytes.
    pub bytes: u16,
    /// The stores to it.
    pub stores: Vec<InstId>,
}

/// The most save slots a [`Row`] tells of: the first this many of those
/// given.
pub const SAVES: usize = 64;

/// One machine instruction's row of the table ([`stack_pointer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Its address.
    pub address: u64,
    /// The address after it.
    pub next: u64,
    /// The stack pointer on arrival.
    pub stack_pointer: Option<Base>,
    /// The save slots holding their register's entry value on arrival:
    /// bit `i` for the `i`th of those given (up to [`SAVES`]).
    pub saves: u64,
}

/// The state of a register on entry to a block, as the forward pass knows
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    /// No predecessor's yet.
    Unset,
    Value(Value),
    /// Predecessors' differ, or one's is not known.
    Mixed,
}

impl Known {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unset, x) | (x, Self::Unset) => x,
            (Self::Value(a), Self::Value(b)) if a == b => Self::Value(a),
            (Self::Value(_) | Self::Mixed, Self::Value(_) | Self::Mixed) => Self::Mixed,
        }
    }

    const fn value(self) -> Option<Value> {
        match self {
            Self::Value(value) => Some(value),
            Self::Unset | Self::Mixed => None,
        }
    }
}

/// The table of `function` built with a recording of the stack pointer
/// `sp` and the frame pointer `fp` ([the module](self)): a row per machine
/// instruction, sorted by address, by `function`'s `stack`; its `saves`
/// those of the function's save slots. `None` if it carries no recording.
pub fn stack_pointer(
    function: &Function,
    stack: &Stack,
    sp: RegisterId,
    fp: Option<RegisterId>,
    saves: &[Save],
) -> Option<Vec<Row>> {
    let recording = function.recording.as_deref()?;
    let predecessors = graph::predecessors(function);
    let registers: Vec<RegisterId> = core::iter::once(sp).chain(fp).collect();
    let entries = block_entries(function, recording, &predecessors, &registers);
    let stores = save_stores(function, saves);
    let executed = executed(function, &predecessors, &stores);
    let mut last: BTreeMap<(BlockId, RegisterId), Value> = BTreeMap::new();
    let mut written = recording.writes.iter();
    let mut made = 0;
    let mut rows = Vec::with_capacity(recording.arrivals.len());
    for arrival in &recording.arrivals {
        while made < arrival.writes {
            let Some(write) = written.next() else {
                break;
            };
            made += 1;
            if recording.whole(write) && registers.contains(&write.register) {
                last.insert((write.block, write.register), write.value);
            }
        }
        let block = arrival.block.0 as usize;
        let value = |index: usize, register: RegisterId| {
            last.get(&(arrival.block, register)).copied().or_else(|| {
                entries
                    .get(block)
                    .and_then(|known| known.get(index))
                    .and_then(|known| known.value())
            })
        };
        if arrival.funclet {
            rows.push(Row {
                address: arrival.address,
                next: arrival.next,
                stack_pointer: None,
                saves: 0,
            });
            continue;
        }
        let stack_pointer = value(0, sp)
            .and_then(|value| stack.offset(value))
            .map(Base::Entry)
            .or_else(|| {
                let fp = fp?;
                let offset = stack.offset(value(1, fp)?)?;
                Some(Base::Register {
                    register: fp,
                    offset,
                })
            });
        let mut mask = executed.get(block).copied().unwrap_or(0);
        for &(inst, bit) in stores.get(block).map_or(&[][..], Vec::as_slice) {
            if inst.0 < arrival.counter {
                mask |= bit;
            }
        }
        if let Some(Base::Entry(at)) = stack_pointer {
            for (index, save) in saves.iter().take(SAVES).enumerate() {
                if save.offset < at {
                    mask &= !(1 << index);
                }
            }
        }
        rows.push(Row {
            address: arrival.address,
            next: arrival.next,
            stack_pointer,
            saves: mask,
        });
    }
    rows.sort_by_key(|row| row.address);
    Some(rows)
}

/// Every register's value on arrival at each machine instruction of
/// `function` ([the module](self)): `visit` of each arrival, in the order
/// built, with the values by register (`None` where not known): the
/// register's last write of all of it in the arrival's block before it,
/// else its block's state on entry (the entry block's parameter, the
/// recording's entry, else the predecessors' common value at their end).
/// `false` if `function` carries no recording.
pub fn registers(function: &Function, mut visit: impl FnMut(&Arrival, &[Option<Value>])) -> bool {
    let Some(recording) = function.recording.as_deref() else {
        return false;
    };
    let predecessors = graph::predecessors(function);
    let all: Vec<RegisterId> = (0..recording.widths.len())
        .filter_map(|index| u16::try_from(index).ok())
        .map(RegisterId)
        .collect();
    let entries = block_entries(function, recording, &predecessors, &all);
    let on_entry = |block: BlockId| -> Vec<Option<Value>> {
        entries.get(block.0 as usize).map_or_else(
            || vec![None; all.len()],
            |row| row.iter().map(|known| known.value()).collect(),
        )
    };
    // Each block's values so far, made on its first write or arrival.
    let mut states: BTreeMap<BlockId, Vec<Option<Value>>> = BTreeMap::new();
    let mut written = recording.writes.iter();
    let mut made = 0;
    for arrival in &recording.arrivals {
        while made < arrival.writes {
            let Some(write) = written.next() else {
                break;
            };
            made += 1;
            if recording.whole(write) {
                let values = states
                    .entry(write.block)
                    .or_insert_with(|| on_entry(write.block));
                if let Some(slot) = values.get_mut(usize::from(write.register.0)) {
                    *slot = Some(write.value);
                }
            }
        }
        let values = states
            .entry(arrival.block)
            .or_insert_with(|| on_entry(arrival.block));
        visit(arrival, values);
    }
    true
}

/// Whether edge `edge` of `pred` is an invoke's exception edge.
fn unwinds(function: &Function, pred: BlockId, edge: usize) -> bool {
    edge == 1
        && matches!(
            function.block(pred).map(|block| &block.terminator),
            Some(Terminator::Invoke { .. })
        )
}

/// Each block's state on entry of each of `registers` (by position): the
/// entry block's parameter of it, else the recording's entry, else the
/// predecessors' common value at their end (their last write of it, else
/// their entry state), by a forward pass to a fixed point.
fn block_entries(
    function: &Function,
    recording: &Recording,
    predecessors: &[Vec<(BlockId, usize)>],
    registers: &[RegisterId],
) -> Vec<Vec<Known>> {
    let count = function.blocks.len();
    let mut entries = vec![vec![Known::Unset; registers.len()]; count];
    let mut fixed = vec![vec![false; registers.len()]; count];
    let mut last: Vec<Vec<Option<Value>>> = vec![vec![None; registers.len()]; count];
    // Each register's position in `registers`, by register.
    let mut positions: Vec<Option<usize>> = Vec::new();
    for (index, register) in registers.iter().enumerate() {
        let at = usize::from(register.0);
        if positions.len() <= at {
            positions.resize(at + 1, None);
        }
        if let Some(slot) = positions.get_mut(at) {
            *slot = Some(index);
        }
    }
    let position = |register: RegisterId| positions.get(usize::from(register.0)).copied().flatten();
    for write in &recording.writes {
        let Some(index) = position(write.register) else {
            continue;
        };
        if recording.whole(write)
            && let Some(slot) = last
                .get_mut(write.block.0 as usize)
                .and_then(|row| row.get_mut(index))
        {
            *slot = Some(write.value);
        }
    }
    let mut fix = |block: usize, index: usize, value: Value| {
        if let Some(slot) = entries.get_mut(block).and_then(|row| row.get_mut(index)) {
            *slot = Known::Value(value);
        }
        if let Some(slot) = fixed.get_mut(block).and_then(|row| row.get_mut(index)) {
            *slot = true;
        }
    };
    for (index, register) in registers.iter().enumerate() {
        if let Some(&value) = function
            .blocks
            .first()
            .and_then(|entry| entry.parameters.get(usize::from(register.0)))
        {
            fix(0, index, value);
        }
    }
    for entry in &recording.entries {
        if let Some(index) = position(entry.register) {
            fix(entry.block.0 as usize, index, entry.value);
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for block in 0..count {
            for index in 0..registers.len() {
                if fixed
                    .get(block)
                    .and_then(|row| row.get(index))
                    .copied()
                    .unwrap_or(true)
                {
                    continue;
                }
                let mut known = Known::Unset;
                for &(pred, edge) in predecessors.get(block).map_or(&[][..], Vec::as_slice) {
                    if unwinds(function, pred, edge) {
                        known = Known::Mixed;
                        continue;
                    }
                    let at = pred.0 as usize;
                    let exit = last
                        .get(at)
                        .and_then(|row| row.get(index))
                        .copied()
                        .flatten()
                        .map_or_else(
                            || {
                                entries
                                    .get(at)
                                    .and_then(|row| row.get(index))
                                    .copied()
                                    .unwrap_or(Known::Mixed)
                            },
                            Known::Value,
                        );
                    known = known.meet(exit);
                }
                if let Some(slot) = entries.get_mut(block).and_then(|row| row.get_mut(index))
                    && *slot != known
                {
                    *slot = known;
                    changed = true;
                }
            }
        }
    }
    entries
}

/// Per block, the stores of `saves` in it in order, each with its save's
/// bit (the first [`SAVES`] saves).
fn save_stores(function: &Function, saves: &[Save]) -> Vec<Vec<(InstId, u64)>> {
    let mut bits: BTreeMap<InstId, u64> = BTreeMap::new();
    for (index, save) in saves.iter().take(SAVES).enumerate() {
        for &store in &save.stores {
            *bits.entry(store).or_default() |= 1 << index;
        }
    }
    function
        .blocks
        .iter()
        .map(|block| {
            block
                .insts
                .iter()
                .filter(|&&inst| {
                    matches!(function.inst(inst).map(|i| &i.op), Some(Op::Store { .. }))
                })
                .filter_map(|&inst| Some((inst, *bits.get(&inst)?)))
                .collect()
        })
        .collect()
}

/// Per block, the saves a store of which ran on every path from the entry
/// to its start (`stores`: per block, its stores of saves): a must
/// analysis to a fixed point over the blocks the entry reaches; none in
/// those it does not.
fn executed(
    function: &Function,
    predecessors: &[Vec<(BlockId, usize)>],
    stores: &[Vec<(InstId, u64)>],
) -> Vec<u64> {
    let count = function.blocks.len();
    let mut reached = vec![false; count];
    let mut work = vec![0usize];
    while let Some(block) = work.pop() {
        match reached.get_mut(block) {
            Some(seen) if !*seen => *seen = true,
            Some(_) | None => continue,
        }
        if let Some(b) = function.blocks.get(block) {
            work.extend(b.terminator.targets().map(|t| t.block.0 as usize));
        }
    }
    let made: Vec<u64> = stores
        .iter()
        .map(|list| list.iter().fold(0, |mask, &(_, bit)| mask | bit))
        .collect();
    let mut entry: Vec<u64> = reached
        .iter()
        .enumerate()
        .map(|(block, &reached)| if reached && block != 0 { u64::MAX } else { 0 })
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for block in 1..count {
            if !reached.get(block).copied().unwrap_or(false) {
                continue;
            }
            let mut mask = u64::MAX;
            let mut any = false;
            for &(pred, _) in predecessors.get(block).map_or(&[][..], Vec::as_slice) {
                let at = pred.0 as usize;
                if !reached.get(at).copied().unwrap_or(false) {
                    continue;
                }
                any = true;
                mask &= entry.get(at).copied().unwrap_or(0) | made.get(at).copied().unwrap_or(0);
            }
            if !any {
                mask = 0;
            }
            if let Some(slot) = entry.get_mut(block)
                && *slot != mask
            {
                *slot = mask;
                changed = true;
            }
        }
    }
    entry
}

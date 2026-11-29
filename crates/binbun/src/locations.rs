//! Where things are at each instruction of a function, on demand
//! (`research/locations-design.md`): the stack pointer on arrival at each
//! machine instruction ([`SpTable`]) and the function's save slots. Made
//! when asked ([`Database::stack_pointer`]: a debugger's caller frame, a
//! view) by lifting the function again with the stack pointer and the
//! frame pointer recorded ([`binbun_ssa::locations`]) through the same L1
//! passes as the decompilation kept for it; nothing is recorded for every
//! function during analysis.
//!
//! [`Locations`] ([`Database::locations`]) adds where the variables of
//! the decompilation's L2 are on arrival at each instruction: rows of
//! (variable, addresses, place), the places [`Source`]s (a register's
//! bits, or bytes at the entry stack pointer plus an offset). No row
//! means not live there: nothing is guessed. The rows, by kind:
//!
//! - **Frame variables** (`VarKind::Frame`: memory a memory object holds
//!   its own value in) at their offset wherever the stack pointer is
//!   known.
//! - **Locals of a stack slot** (`Origin::Slot` with the slot's identity)
//!   by the current-value rule: at an instruction where every store to
//!   the slot's bytes reaching it is a store of that slot's (its own
//!   accesses, [`Mapping::accesses`]), and some does; before any, or
//!   where another reuse's store or a store of the variable elsewhere may
//!   have come last, none. Reaching stores are found by a forward pass
//!   over the final L1's blocks, each instruction placed in its block by
//!   the recorded arrivals.
//! - **Parameters** at the function's first instruction where
//!   [`Mapping::parameters`] says (registers, stack arguments); a stack
//!   argument further, by the same rule on its bytes, the entry its own
//!   store (no store reaching: it still holds the parameter). Where a
//!   register parameter is after the entry is not known yet: no row.
//!
//! A save slot ([`Save`]) is never a variable's place, and a place on
//! the stack only has rows where the stack pointer is known (none in a
//! funclet). [`stack_operands`] names each stack access by the variable
//! it is (the listing's operands), from the decompilation alone.
//!
//! [`Mapping::accesses`]: binbun_decompile::mapping::Mapping::accesses
//! [`Mapping::parameters`]: binbun_decompile::mapping::Mapping::parameters

pub use binbun_ssa::locations::{Base, Row, Save};

use std::collections::{BTreeMap, BTreeSet};

use binbun_ast::ir::{Expr, ExprId, Function as Ast, Origin, Place, StmtId, VarId, VarKind};
pub use binbun_decompile::mapping::{Piece, Source, StackAccess};
use binbun_ssa::Function;
use binbun_ssa::ir::{BlockId, InstId};
use binbun_ssa::locations::{self as l1, SAVES};

use crate::cfg::FunctionId;
use crate::database::Database;
use crate::decompile::{self, Decompiled, Prepared, View};
use crate::lift::ImageEnvironment;

/// A function's stack pointer per machine instruction, with its save
/// slots ([`Database::stack_pointer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpTable {
    /// A row per machine instruction, sorted by address.
    rows: Vec<Row>,
    /// The save slots the rows' `saves` count.
    saves: Vec<Save>,
}

impl SpTable {
    /// The stack pointer on arrival at the machine instruction containing
    /// `address`: none if the analysis does not know it, or no instruction
    /// of the function contains `address`.
    pub fn at(&self, address: u64) -> Option<Base> {
        self.row(address)?.stack_pointer
    }

    /// The save slots holding their register's entry value (the caller's)
    /// on arrival at the machine instruction containing `address`: a store
    /// to each ran on every path there, and none is below the stack
    /// pointer.
    pub fn saves_at(&self, address: u64) -> Vec<&Save> {
        let Some(row) = self.row(address) else {
            return Vec::new();
        };
        self.saves
            .iter()
            .take(SAVES)
            .enumerate()
            .filter(|&(index, _)| row.saves & (1 << index) != 0)
            .map(|(_, save)| save)
            .collect()
    }

    /// The rows, one per machine instruction, sorted by address.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The function's save slots (as lowering found them).
    pub fn saves(&self) -> &[Save] {
        &self.saves
    }

    /// The row of the instruction containing `address`.
    fn row(&self, address: u64) -> Option<&Row> {
        let after = self.rows.partition_point(|row| row.address <= address);
        let row = self.rows.get(after.checked_sub(1)?)?;
        (address < row.next).then_some(row)
    }
}

impl Database<'_> {
    /// Function `id`'s stack pointer per machine instruction in `view`
    /// (the L1 passes `disabled`), with the save slots of `kept`, its
    /// decompilation in that view under those passes: the function lifted
    /// again with the stack pointer and the frame pointer recorded, through
    /// the passes `kept`'s L1 went through (the same L1: a debug build
    /// checks it). `None` if it does not lift, or its architecture has no
    /// L1.
    pub fn stack_pointer(
        &self,
        id: FunctionId,
        view: View,
        disabled: &[String],
        kept: &Decompiled,
    ) -> Option<SpTable> {
        self.recorded(id, view, disabled, kept)
            .map(|(_, table)| table)
    }

    /// Function `id`'s [`Locations`] in `view` (the L1 passes
    /// `disabled`), of `kept`, its decompilation in that view under those
    /// passes: its stack pointer table ([`Self::stack_pointer`]), the
    /// rows of its L2's variables and its stack accesses. `None` where
    /// [`Self::stack_pointer`] is.
    pub fn locations(
        &self,
        id: FunctionId,
        view: View,
        disabled: &[String],
        kept: &Decompiled,
    ) -> Option<Locations> {
        let (prepared, sp) = self.recorded(id, view, disabled, kept)?;
        let rows = rows(&prepared.l1, &sp, kept);
        Some(Locations {
            sp,
            rows,
            accesses: kept.mapping.accesses.clone(),
        })
    }

    /// Function `id` lifted again with a recording, through the passes of
    /// `kept` ([`Self::stack_pointer`]), with its table.
    fn recorded(
        &self,
        id: FunctionId,
        view: View,
        disabled: &[String],
        kept: &Decompiled,
    ) -> Option<(Prepared, SpTable)> {
        let prepared = decompile::recorded_l1(
            self.image(),
            self.program(),
            id,
            self.summaries(),
            disabled,
            view,
        )
        .ok()?;
        debug_assert!(
            same_code(&prepared.l1, &kept.l1),
            "the L1 lifted again with a recording differs from the kept one"
        );
        let environment = ImageEnvironment::new(self.image(), &[]).ok()?;
        let saves = kept.mapping.saves.clone();
        let rows = l1::stack_pointer(
            &prepared.l1,
            &prepared.facts.stack,
            environment.stack_pointer(),
            environment.frame_pointer(),
            &saves,
        )?;
        Some((prepared, SpTable { rows, saves }))
    }
}

/// Whether `a` and `b` are the same L1 but for their recordings.
fn same_code(a: &Function, b: &Function) -> bool {
    a.entry == b.entry
        && a.blocks == b.blocks
        && a.insts == b.insts
        && a.values == b.values
        && a.held == b.held
}

/// Where a variable is on arrival at the machine instructions from
/// `start` to `end` ([`Locations`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    /// The variable, of the decompilation's final L2.
    pub variable: VarId,
    /// The first instruction's address.
    pub start: u64,
    /// Past the last instruction.
    pub end: u64,
    /// Where it is: bits of a register, or bytes at the entry stack
    /// pointer plus an offset (at most `u16::MAX` of them: a larger
    /// object's place is its first bytes, its type says its size).
    pub place: Source,
}

/// Where a function's variables are at each machine instruction, with
/// its stack pointer table and its stack accesses
/// ([`Database::locations`], [the module](self)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locations {
    /// The stack pointer per instruction, and the save slots.
    sp: SpTable,
    /// The rows, by start, then variable.
    rows: Vec<Location>,
    /// The stack accesses, by L1 instruction.
    accesses: Vec<StackAccess>,
}

impl Locations {
    /// The stack pointer per machine instruction, and the save slots.
    pub fn stack_pointer(&self) -> &SpTable {
        &self.sp
    }

    /// The rows, by start, then variable: no row of a variable at an
    /// instruction means it is not live there.
    pub fn rows(&self) -> &[Location] {
        &self.rows
    }

    /// The loads and stores of the function's own stack at known offsets,
    /// with their slots, by L1 instruction.
    pub fn accesses(&self) -> &[StackAccess] {
        &self.accesses
    }

    /// The rows live on arrival at the machine instruction containing
    /// `address` (none where no instruction of the function contains it).
    pub fn at(&self, address: u64) -> Vec<&Location> {
        let Some(row) = self.sp.row(address) else {
            return Vec::new();
        };
        self.rows
            .iter()
            .take_while(|location| location.start <= row.address)
            .filter(|location| row.address < location.end)
            .collect()
    }
}

/// A stack access as the variable it is: `offset` bytes into `variable`
/// ([`stack_operands`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operand {
    /// The variable, of the decompilation's final L2.
    pub variable: VarId,
    /// The access's first byte, from the variable's.
    pub offset: u64,
}

/// The variable each machine instruction's stack access is, by the
/// instruction's address, from `kept`'s own accesses
/// ([`Mapping::accesses`]): a local of the access's slot (its identity:
/// never another reuse's), else the frame variable or the stack parameter
/// whose bytes hold the access's. None for an access to a save slot, one
/// no variable of the L2 is (a slot nothing reads), or an instruction
/// whose accesses are of two.
///
/// [`Mapping::accesses`]: binbun_decompile::mapping::Mapping::accesses
pub fn stack_operands(kept: &Decompiled) -> BTreeMap<u64, Operand> {
    let vars = Vars::of(kept);
    let mut found: BTreeMap<u64, Option<Operand>> = BTreeMap::new();
    for access in &kept.mapping.accesses {
        let operand = vars.operand(access);
        found
            .entry(access.address)
            .and_modify(|known| {
                if *known != operand {
                    *known = None;
                }
            })
            .or_insert(operand);
    }
    found
        .into_iter()
        .filter_map(|(address, operand)| Some((address, operand?)))
        .collect()
}

/// The variables of a decompilation's final L2 that live on the stack.
struct Vars {
    /// The locals of each slot (by its identity), with the slot's offset.
    slots: BTreeMap<u32, Vec<(VarId, i64)>>,
    /// The frame variables: offset, bytes, variable.
    frames: Vec<(i64, u64, VarId)>,
    /// The parameters passed on the stack: offset, bytes, variable.
    stacked: Vec<(i64, u64, VarId)>,
    /// The parameters passed in registers: where, variable.
    registers: Vec<(Piece, VarId)>,
    /// The save slots' bytes: first, past the last.
    saves: Vec<(i64, i64)>,
}

impl Vars {
    /// Those of `kept`'s L2 its body uses (and its parameters).
    fn of(kept: &Decompiled) -> Self {
        let l2 = &kept.l2;
        let mut vars = Self {
            slots: BTreeMap::new(),
            frames: Vec::new(),
            stacked: Vec::new(),
            registers: Vec::new(),
            saves: kept
                .mapping
                .saves
                .iter()
                .map(|save| (save.offset, save.offset + i64::from(save.bytes)))
                .collect(),
        };
        for var in used_variables(l2) {
            let Some(variable) = l2.var(var) else {
                continue;
            };
            if let VarKind::Frame(offset) = variable.kind
                && let Some(width) = l2.types.width(variable.ty)
            {
                vars.frames.push((offset, width.div_ceil(8), var));
            }
            for origin in &variable.origins {
                if let Origin::Slot {
                    offset,
                    slot: Some(slot),
                } = *origin
                {
                    vars.slots.entry(slot).or_default().push((var, offset));
                }
            }
        }
        for (&var, source) in l2.parameters.iter().zip(&kept.mapping.parameters) {
            match *source {
                Source::Register(piece) => vars.registers.push((piece, var)),
                Source::Stack { offset, bytes } => {
                    vars.stacked.push((offset, u64::from(bytes), var));
                }
            }
        }
        vars
    }

    /// Whether the bytes `offset..end` overlap a save slot's.
    fn saved(&self, offset: i64, end: i64) -> bool {
        self.saves
            .iter()
            .any(|&(at, past)| at < end && offset < past)
    }

    /// The variable `access` is ([`stack_operands`]).
    fn operand(&self, access: &StackAccess) -> Option<Operand> {
        let end = access.offset + i64::from(access.bytes);
        if self.saved(access.offset, end) {
            return None;
        }
        let into = |start: i64, var: VarId| {
            Some(Operand {
                variable: var,
                offset: u64::try_from(access.offset - start).ok()?,
            })
        };
        if let Some(locals) = self.slots.get(&access.slot) {
            return match locals.as_slice() {
                &[(var, start)] => into(start, var),
                _ => None,
            };
        }
        let holding = |list: &[(i64, u64, VarId)]| {
            let mut holders = list.iter().filter(|&&(start, bytes, _)| {
                start <= access.offset && end <= start.saturating_add_unsigned(bytes)
            });
            match (holders.next(), holders.next()) {
                (Some(&(start, _, var)), None) => into(start, var),
                (Some(_), Some(_)) | (None, _) => None,
            }
        };
        holding(&self.frames).or_else(|| holding(&self.stacked))
    }
}

/// The variables `l2`'s body reads, writes or takes the address of, and
/// its parameters.
fn used_variables(l2: &Ast) -> BTreeSet<VarId> {
    let mut used: BTreeSet<VarId> = l2.parameters.iter().copied().collect();
    let mut seen: BTreeSet<ExprId> = BTreeSet::new();
    let mut stmts: Vec<StmtId> = l2.body.clone();
    let mut exprs: Vec<ExprId> = Vec::new();
    while let Some(id) = stmts.pop() {
        let Some(stmt) = l2.stmt(id) else {
            continue;
        };
        exprs.extend(stmt.roots());
        for place in stmt.places() {
            if let Place::Var(var) = *place {
                used.insert(var);
            }
        }
        stmts.extend(stmt.blocks().flatten().copied());
        while let Some(id) = exprs.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Some(expr) = l2.expr(id) else {
                continue;
            };
            if let Expr::Var(var) | Expr::AddressOf(var) | Expr::Assign { var, .. } = *expr {
                used.insert(var);
            }
            exprs.extend(expr.operands(l2));
        }
    }
    used
}

/// What makes a place a variable's on arrival at an instruction.
enum Rule {
    /// Wherever the stack pointer is known (a frame variable).
    Memory,
    /// At the function's first instruction (a parameter in a register).
    Entry,
    /// The stores reaching it, by the current-value rule (a slot's local,
    /// a parameter on the stack); the stack pointer known.
    Stores(Reaching),
}

/// The stores that matter to a place: each store's L1 instruction, with
/// whether it stores the variable there and whether it writes all of the
/// place's bytes; and whether the entry (what the caller left) is the
/// variable's.
struct Reaching {
    stores: BTreeMap<InstId, Def>,
    entry: bool,
}

/// A store that matters to a place ([`Reaching`]).
#[derive(Clone, Copy)]
struct Def {
    /// Whether it stores the variable there.
    own: bool,
    /// Whether it writes all of the place's bytes (else it may leave the
    /// last store of others).
    whole: bool,
}

/// Which stores may have come last to a place: one of the variable's
/// there, one of anything else's (or the entry, not its).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct State {
    own: bool,
    other: bool,
}

impl State {
    /// After `def`.
    const fn after(self, def: Def) -> Self {
        if def.whole {
            Self {
                own: def.own,
                other: !def.own,
            }
        } else {
            Self {
                own: self.own || def.own,
                other: self.other || !def.own,
            }
        }
    }

    /// Joined with `other`'s.
    const fn join(self, other: Self) -> Self {
        Self {
            own: self.own || other.own,
            other: self.other || other.other,
        }
    }

    /// Whether the place holds the variable: every store that may have
    /// come last is its, and one did.
    const fn holds(self) -> bool {
        self.own && !self.other
    }
}

/// A place whose rows are made: the variable, where, by what rule.
struct Tracked {
    variable: VarId,
    place: Source,
    rule: Rule,
}

/// The places of `kept`'s variables ([the module](self)), but those
/// overlapping a save slot.
fn tracked(kept: &Decompiled, vars: &Vars) -> Vec<Tracked> {
    let accesses = &kept.mapping.accesses;
    let stack = |offset: i64, bytes: u64| Source::Stack {
        offset,
        bytes: u16::try_from(bytes).unwrap_or(u16::MAX),
    };
    // The stores to the bytes `offset..end`, each its own where `own`
    // says.
    let stores_to = |offset: i64, end: i64, own: &dyn Fn(&StackAccess) -> bool| {
        accesses
            .iter()
            .filter(|a| a.store && a.offset < end && offset < a.offset + i64::from(a.bytes))
            .map(|a| {
                let whole = a.offset <= offset && end <= a.offset + i64::from(a.bytes);
                (a.inst, Def { own: own(a), whole })
            })
            .collect::<BTreeMap<InstId, Def>>()
    };
    let mut tracked = Vec::new();
    for &(offset, bytes, variable) in &vars.frames {
        tracked.push(Tracked {
            variable,
            place: stack(offset, bytes),
            rule: Rule::Memory,
        });
    }
    for &(piece, variable) in &vars.registers {
        tracked.push(Tracked {
            variable,
            place: Source::Register(piece),
            rule: Rule::Entry,
        });
    }
    for &(offset, bytes, variable) in &vars.stacked {
        let end = offset.saturating_add_unsigned(bytes);
        tracked.push(Tracked {
            variable,
            place: stack(offset, bytes),
            rule: Rule::Stores(Reaching {
                stores: stores_to(offset, end, &|_| false),
                entry: true,
            }),
        });
    }
    // Each variable's slots, for a store of it elsewhere.
    let mut identities: BTreeMap<VarId, BTreeSet<u32>> = BTreeMap::new();
    for (&slot, locals) in &vars.slots {
        for &(var, _) in locals {
            identities.entry(var).or_default().insert(slot);
        }
    }
    for (&slot, locals) in &vars.slots {
        let own = accesses.iter().filter(|a| a.slot == slot);
        let Some(offset) = own.clone().map(|a| a.offset).min() else {
            continue;
        };
        let Some(end) = own.map(|a| a.offset + i64::from(a.bytes)).max() else {
            continue;
        };
        for &(variable, _) in locals {
            let mut stores = stores_to(offset, end, &|a| a.slot == slot);
            // A store of the variable to another of its slots leaves this
            // one an older value.
            let elsewhere = identities.get(&variable);
            for access in accesses.iter().filter(|a| {
                a.store && a.slot != slot && elsewhere.is_some_and(|set| set.contains(&a.slot))
            }) {
                stores.entry(access.inst).or_insert(Def {
                    own: false,
                    whole: true,
                });
            }
            tracked.push(Tracked {
                variable,
                place: stack(offset, end.abs_diff(offset)),
                rule: Rule::Stores(Reaching {
                    stores,
                    entry: false,
                }),
            });
        }
    }
    tracked.retain(|t| match t.place {
        Source::Stack { offset, bytes } => !vars.saved(offset, offset + i64::from(bytes)),
        Source::Register(_) => true,
    });
    tracked
}

/// The rows of `kept`'s variables in `l1` (its L1 lifted again with a
/// recording, `sp` its table), [the module](self) says how.
fn rows(l1: &Function, sp: &SpTable, kept: &Decompiled) -> Vec<Location> {
    let Some(recording) = l1.recording.as_deref() else {
        return Vec::new();
    };
    let vars = Vars::of(kept);
    let tracked = tracked(kept, &vars);
    let block_of = block_of(l1);
    // Each place's state on entry to each block, and its stores per block
    // in order.
    let flows: Vec<Option<Flow>> = tracked
        .iter()
        .map(|t| match &t.rule {
            Rule::Stores(reaching) => Some(Flow::of(l1, &block_of, reaching)),
            Rule::Memory | Rule::Entry => None,
        })
        .collect();
    let mut arrivals: Vec<&l1::Arrival> = recording.arrivals.iter().collect();
    arrivals.sort_by_key(|arrival| arrival.address);
    let mut open: Vec<Option<(u64, u64)>> = vec![None; tracked.len()];
    let mut rows = Vec::new();
    let mut close = |index: usize, open: &mut Option<(u64, u64)>| {
        if let (Some((start, end)), Some(t)) = (open.take(), tracked.get(index)) {
            rows.push(Location {
                variable: t.variable,
                start,
                end,
                place: t.place,
            });
        }
    };
    for group in arrivals.chunk_by(|a, b| a.address == b.address) {
        let Some(first) = group.first() else {
            continue;
        };
        let (address, next) = (first.address, first.next);
        let known = sp.at(address).is_some();
        for (index, t) in tracked.iter().enumerate() {
            let live = match &t.rule {
                Rule::Memory => known,
                Rule::Entry => address == l1.entry,
                Rule::Stores(_) => {
                    known
                        && flows
                            .get(index)
                            .and_then(Option::as_ref)
                            .is_some_and(|flow| {
                                group.iter().all(|arrival| flow.at(arrival).holds())
                            })
                }
            };
            let Some(slot) = open.get_mut(index) else {
                continue;
            };
            match (live, *slot) {
                (true, Some((start, end))) if end == address => *slot = Some((start, next)),
                (true, _) => {
                    close(index, slot);
                    *slot = Some((address, next));
                }
                (false, _) => close(index, slot),
            }
        }
    }
    for (index, slot) in open.iter_mut().enumerate() {
        close(index, slot);
    }
    rows.sort_by_key(|row| (row.start, row.variable));
    rows
}

/// The block of each of `l1`'s instructions, by instruction.
fn block_of(l1: &Function) -> Vec<Option<BlockId>> {
    let mut of = vec![None; l1.insts.len()];
    for (index, block) in l1.blocks.iter().enumerate() {
        let Ok(id) = u32::try_from(index) else {
            continue;
        };
        for inst in &block.insts {
            if let Some(slot) = usize::try_from(inst.0).ok().and_then(|i| of.get_mut(i)) {
                *slot = Some(BlockId(id));
            }
        }
    }
    of
}

/// A place's stores per block and its state on entry to each block
/// ([`Rule::Stores`]).
struct Flow {
    /// Each block's stores that matter, in order.
    stores: Vec<Vec<(InstId, Def)>>,
    /// Each block's state on entry.
    entry: Vec<State>,
}

impl Flow {
    /// The forward pass over `l1`'s blocks for `reaching`, to a fixed
    /// point: the entry block starts with the entry's store, a block no
    /// path reaches with none.
    fn of(l1: &Function, block_of: &[Option<BlockId>], reaching: &Reaching) -> Self {
        let count = l1.blocks.len();
        let mut stores: Vec<Vec<(InstId, Def)>> = vec![Vec::new(); count];
        for (&inst, &def) in &reaching.stores {
            let block = usize::try_from(inst.0)
                .ok()
                .and_then(|i| block_of.get(i).copied().flatten());
            if let Some(list) = block.and_then(|b| stores.get_mut(b.0 as usize)) {
                list.push((inst, def));
            }
        }
        // In the block's order.
        for (list, block) in stores.iter_mut().zip(&l1.blocks) {
            list.sort_by_key(|&(inst, _)| block.insts.iter().position(|&i| i == inst));
        }
        let mut entry = vec![State::default(); count];
        let mut reached = vec![false; count];
        if let Some(first) = entry.first_mut() {
            *first = State {
                own: reaching.entry,
                other: !reaching.entry,
            };
        }
        if let Some(first) = reached.first_mut() {
            *first = true;
        }
        let mut work: Vec<usize> = vec![0];
        while let Some(index) = work.pop() {
            let (Some(block), Some(&state)) = (l1.blocks.get(index), entry.get(index)) else {
                continue;
            };
            let out = stores
                .get(index)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .fold(state, |state, &(_, def)| state.after(def));
            for target in block.terminator.targets() {
                let at = target.block.0 as usize;
                if let (Some(into), Some(seen)) = (entry.get_mut(at), reached.get_mut(at)) {
                    let joined = into.join(out);
                    if joined != *into || !*seen {
                        *into = joined;
                        *seen = true;
                        work.push(at);
                    }
                }
            }
        }
        Self { stores, entry }
    }

    /// The state on arrival at `arrival`: its block's on entry, after the
    /// block's stores made before it.
    fn at(&self, arrival: &l1::Arrival) -> State {
        let block = arrival.block.0 as usize;
        let state = self.entry.get(block).copied().unwrap_or_default();
        self.stores
            .get(block)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(|&&(inst, _)| inst.0 < arrival.counter)
            .fold(state, |state, &(_, def)| state.after(def))
    }
}

//! Where things are at each instruction of a function, on demand
//! (`research/locations-design.md`): the stack pointer on arrival at each
//! machine instruction ([`SpTable`]) and the function's save slots. Made
//! when asked ([`Database::stack_pointer`]: a debugger's caller frame, a
//! view) by lifting the function again with every register's writes
//! recorded ([`binbun_ssa::locations`]) through the same L1 passes as the
//! decompilation kept for it; nothing is recorded for every function
//! during analysis.
//!
//! [`Locations`] ([`Database::locations`]) adds where the variables of
//! the decompilation's L2 are on arrival at each instruction: rows of
//! (variable, addresses, place), the places [`Source`]s (a register's
//! bits, or bytes at the entry stack pointer plus an offset). No row
//! means not live there: nothing is guessed. A variable may be in two
//! places at once (a value copied from one register to another), each a
//! row. The rows, by kind:
//!
//! - **Frame variables** (`VarKind::Frame`: memory a memory object holds
//!   its own value in) at their offset wherever the stack pointer is
//!   known.
//! - **Variables in registers and stack slots, by the current-value
//!   rule**: a variable's members are the L1 values of its origins
//!   (`Origin::Value`; a parameter's or environment register's entry
//!   value by its `Origin::Register`) and a parameter's values lowering
//!   coalesced into it ([`Mapping::members`]),
//!   seen through the copies lowering sees through
//!   ([`Mapping::canon`]). On arrival at an instruction its current
//!   value is the member defined last on every path there (a forward
//!   pass over the final L1; a store to one of the variable's own slots
//!   is a definition too, of the member stored or of another value),
//!   none before any or where paths differ. A register holds it where
//!   the register's value there (the recorded writes: its last write in
//!   the instruction's block before it, else the block's state on entry,
//!   [`l1::registers`]) has the current value in its low bits (as far as
//!   copies, extensions and concatenations show: a 32-bit write is an
//!   extension of what it writes, a write of a part a concatenation with
//!   the rest); a dead member left in a register (after
//!   `lea rcx, [rax+1]` `rax` holds the old `i`) is no row. A stack slot
//!   ([`Mapping::accesses`]) holds it where the store that came last to
//!   its bytes on every path stored the current value: a spill (at
//!   `-O0`, a parameter's register stored in the frame).
//! - **Locals of a stack slot** (`Origin::Slot` with the slot's identity)
//!   by the current-value rule: at an instruction where every store to
//!   the slot's bytes reaching it is a store of that slot's (its own
//!   accesses, [`Mapping::accesses`]), and some does; before any, or
//!   where another reuse's store or a store of the variable elsewhere may
//!   have come last, none. Reaching stores are found by a forward pass
//!   over the final L1's blocks, each instruction placed in its block by
//!   the recorded arrivals.
//! - **Stack parameters** where [`Mapping::parameters`] says, from the
//!   entry by the same rule on their bytes, the entry their own store (no
//!   store reaching: it still holds the parameter).
//!
//! A save slot ([`Save`]) is never a variable's place, and a place on
//! the stack only has rows where the stack pointer is known (none in a
//! funclet). [`stack_operands`] names each stack access by the variable
//! it is (the listing's operands), from the decompilation alone: a
//! slot's local, a spill's variable, a frame variable or a stack
//! parameter.
//!
//! [`Mapping::accesses`]: binbun_decompile::mapping::Mapping::accesses
//! [`Mapping::canon`]: binbun_decompile::mapping::Mapping::canon
//! [`Mapping::members`]: binbun_decompile::mapping::Mapping::members
//! [`Mapping::parameters`]: binbun_decompile::mapping::Mapping::parameters

pub use binbun_ssa::locations::{Base, Row, Save};

use std::collections::{BTreeMap, BTreeSet, HashMap};

use binbun_ast::ir::{Expr, ExprId, Function as Ast, Origin, Place, StmtId, VarId, VarKind};
pub use binbun_decompile::mapping::{Piece, Source, StackAccess};
use binbun_semantics::ir::{Binary, RegisterId};
use binbun_ssa::Function;
use binbun_ssa::ir::{BlockId, Definition, InstId, Op, Type, Value};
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
    /// again with every register recorded, through the passes `kept`'s L1
    /// went through (the same L1: a debug build checks it). `None` if it
    /// does not lift, or its architecture has no L1.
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
struct Vars<'k> {
    /// The locals of each slot (by its identity), with the slot's offset.
    slots: BTreeMap<u32, Vec<(VarId, i64)>>,
    /// The frame variables: offset, bytes, variable.
    frames: Vec<(i64, u64, VarId)>,
    /// The parameters passed on the stack: offset, bytes, variable.
    stacked: Vec<(i64, u64, VarId)>,
    /// The save slots' bytes: first, past the last.
    saves: Vec<(i64, i64)>,
    /// The variables holding L1 values.
    members: Members<'k>,
    /// The slots no local is of whose every store stores one variable's
    /// value (a spill): the variable, and the slot's first byte.
    spills: BTreeMap<u32, (VarId, i64)>,
}

impl<'k> Vars<'k> {
    /// Those of `kept`'s L2 its body uses (and its parameters).
    fn of(kept: &'k Decompiled) -> Self {
        let l2 = &kept.l2;
        let used = used_variables(l2);
        let mut vars = Self {
            slots: BTreeMap::new(),
            frames: Vec::new(),
            stacked: Vec::new(),
            saves: kept
                .mapping
                .saves
                .iter()
                .map(|save| (save.offset, save.offset + i64::from(save.bytes)))
                .collect(),
            members: Members::of(kept, &used),
            spills: BTreeMap::new(),
        };
        for &var in &used {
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
            if let Source::Stack { offset, bytes } = *source {
                vars.stacked.push((offset, u64::from(bytes), var));
            }
        }
        vars.spills = vars.spills(kept);
        vars
    }

    /// The spills ([`Self::spills`]): each slot no local is of, but a
    /// save slot, all of whose stores store a value of one variable.
    fn spills(&self, kept: &Decompiled) -> BTreeMap<u32, (VarId, i64)> {
        let mut found: BTreeMap<u32, (Option<BTreeSet<usize>>, i64)> = BTreeMap::new();
        for access in &kept.mapping.accesses {
            if self.slots.contains_key(&access.slot)
                || self.saved(access.offset, access.offset + i64::from(access.bytes))
            {
                continue;
            }
            let entry = found.entry(access.slot).or_insert((None, access.offset));
            entry.1 = entry.1.min(access.offset);
            if !access.store {
                continue;
            }
            let stored = if let Some(&Op::Store { value, .. }) =
                kept.l1.inst(access.inst).map(|inst| &inst.op)
            {
                self.members.holding(value)
            } else {
                BTreeSet::new()
            };
            entry.0 = Some(match entry.0.take() {
                Some(before) => before.intersection(&stored).copied().collect(),
                None => stored,
            });
        }
        found
            .into_iter()
            .filter_map(|(slot, (stored, offset))| {
                let stored = stored?;
                let mut each = stored.iter();
                match (each.next(), each.next()) {
                    (Some(&index), None) => Some((slot, (self.members.vars.get(index)?.0, offset))),
                    (Some(_), Some(_)) | (None, _) => None,
                }
            })
            .collect()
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
        if let Some(&(var, start)) = self.spills.get(&access.slot) {
            return into(start, var);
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
            Rule::Memory => None,
        })
        .collect();
    // What the registers and the slots hold, per arrival in the order
    // built.
    let held = held(l1, kept, &vars);
    let mut arrivals: Vec<(usize, &l1::Arrival)> = recording.arrivals.iter().enumerate().collect();
    arrivals.sort_by_key(|&(_, arrival)| arrival.address);
    // The rows open, by variable and place: the place, start and end.
    let mut open: BTreeMap<(VarId, PlaceKey), (Source, u64, u64)> = BTreeMap::new();
    let mut rows = Vec::new();
    let close =
        |rows: &mut Vec<Location>, variable: VarId, (place, start, end): (Source, u64, u64)| {
            rows.push(Location {
                variable,
                start,
                end,
                place,
            });
        };
    for group in arrivals.chunk_by(|a, b| a.1.address == b.1.address) {
        let Some(&(first_index, first)) = group.first() else {
            continue;
        };
        let (address, next) = (first.address, first.next);
        let known = sp.at(address).is_some();
        let mut live: BTreeMap<(VarId, PlaceKey), Source> = BTreeMap::new();
        for (index, t) in tracked.iter().enumerate() {
            let holds = match &t.rule {
                Rule::Memory => known,
                Rule::Stores(_) => {
                    known
                        && flows
                            .get(index)
                            .and_then(Option::as_ref)
                            .is_some_and(|flow| {
                                group.iter().all(|&(_, arrival)| flow.at(arrival).holds())
                            })
                }
            };
            if holds {
                live.insert((t.variable, place_key(t.place)), t.place);
            }
        }
        // Held at every arrival of the instruction (a place on the stack
        // where the stack pointer is known).
        for &(variable, place) in held.get(first_index).map_or(&[][..], Vec::as_slice) {
            let stack = matches!(place, Source::Stack { .. });
            let everywhere = group.iter().all(|&(index, _)| {
                held.get(index)
                    .is_some_and(|list| list.contains(&(variable, place)))
            });
            if everywhere && (known || !stack) {
                live.insert((variable, place_key(place)), place);
            }
        }
        let ended: Vec<(VarId, PlaceKey)> = open
            .iter()
            .filter(|&(key, &(_, _, end))| end != address || !live.contains_key(key))
            .map(|(&key, _)| key)
            .collect();
        for key in ended {
            if let Some(row) = open.remove(&key) {
                close(&mut rows, key.0, row);
            }
        }
        for (key, place) in live {
            open.entry(key)
                .and_modify(|row| row.2 = next)
                .or_insert((place, address, next));
        }
    }
    for (key, row) in open {
        close(&mut rows, key.0, row);
    }
    rows.sort_by_key(|row| (row.start, row.variable, place_key(row.place)));
    rows
}

/// A place as a key: a register's (0, register, first bit and width) or
/// the stack's (1, offset, bytes).
type PlaceKey = (u8, i64, u32);

/// `place` as a key ([`PlaceKey`]).
fn place_key(place: Source) -> PlaceKey {
    match place {
        Source::Register(piece) => (
            0,
            i64::from(piece.register.0),
            (u32::from(piece.offset) << 16) | u32::from(piece.width),
        ),
        Source::Stack { offset, bytes } => (1, offset, u32::from(bytes)),
    }
}

/// The most steps [`Members::low`] takes.
const LOW_STEPS: usize = 64;

/// The variables of a decompilation's final L2 that hold L1 values
/// ([the module](self)): their members, seen through lowering's copies,
/// and their own slots.
struct Members<'k> {
    /// The decompilation's L1.
    l1: &'k Function,
    /// Lowering's copies seen through ([`Mapping::canon`]).
    ///
    /// [`Mapping::canon`]: binbun_decompile::mapping::Mapping::canon
    canon: &'k BTreeMap<Value, Value>,
    /// Each variable, with its width in bits.
    vars: Vec<(VarId, u16)>,
    /// Each member (as lowering sees it), with the variables it is of
    /// (by index).
    of: BTreeMap<Value, Vec<usize>>,
    /// Each slot (by identity) a variable is a local of, with the
    /// variables (by index).
    slots: BTreeMap<u32, Vec<usize>>,
    /// The low bits of each member at its variable's width
    /// ([`Self::low`]), with the variables (by index): what a place must
    /// hold to hold one of them.
    keys: BTreeMap<(Value, u16), Vec<usize>>,
    /// The variables' widths, each once.
    widths: Vec<u16>,
}

impl<'k> Members<'k> {
    /// Those of `kept`'s variables `used` that are no frame variable or
    /// global: their `Origin::Value`s, a parameter's (passed in a
    /// register's low bits) or environment register's entry value by its
    /// `Origin::Register`, their slots by `Origin::Slot`.
    fn of(kept: &'k Decompiled, used: &BTreeSet<VarId>) -> Self {
        let l1 = &kept.l1;
        let l2 = &kept.l2;
        let canon = &kept.mapping.canon;
        let entry = l1.blocks.first().map_or(&[][..], |block| &block.parameters);
        let mut members = Self {
            l1,
            canon,
            vars: Vec::new(),
            of: BTreeMap::new(),
            slots: BTreeMap::new(),
            keys: BTreeMap::new(),
            widths: Vec::new(),
        };
        for &var in used {
            let Some(variable) = l2.var(var) else {
                continue;
            };
            let position = l2.parameters.iter().position(|&parameter| parameter == var);
            let entered = match variable.kind {
                VarKind::Parameter => position
                    .and_then(|index| kept.mapping.parameters.get(index))
                    .is_some_and(
                        |source| matches!(source, Source::Register(piece) if piece.offset == 0),
                    ),
                VarKind::Environment(_) => true,
                VarKind::Local => false,
                VarKind::Frame(_) | VarKind::Global(_) => continue,
            };
            let Some(width) = l2
                .types
                .width(variable.ty)
                .and_then(|width| u16::try_from(width).ok())
                .filter(|&width| width > 0)
            else {
                continue;
            };
            let index = members.vars.len();
            members.vars.push((var, width));
            // A parameter's values, beside its origins.
            let held = position
                .and_then(|at| kept.mapping.members.get(at))
                .map_or(&[][..], Vec::as_slice);
            for &value in held {
                let value = canon.get(&value).copied().unwrap_or(value);
                members.of.entry(value).or_default().push(index);
            }
            for origin in &variable.origins {
                match *origin {
                    Origin::Value(value) => {
                        let value = canon.get(&value).copied().unwrap_or(value);
                        members.of.entry(value).or_default().push(index);
                    }
                    Origin::Register(register) if entered => {
                        if let Some(&value) = entry.get(usize::from(register.0)) {
                            members.of.entry(value).or_default().push(index);
                        }
                    }
                    Origin::Slot {
                        slot: Some(slot), ..
                    } => members.slots.entry(slot).or_default().push(index),
                    Origin::Register(_)
                    | Origin::Slot { slot: None, .. }
                    | Origin::Instruction(_)
                    | Origin::Held(_)
                    | Origin::Block(_)
                    | Origin::Absorbed(_)
                    | Origin::Proved => {}
                }
            }
        }
        for list in members.of.values_mut().chain(members.slots.values_mut()) {
            list.sort_unstable();
            list.dedup();
        }
        let mut keys: BTreeMap<(Value, u16), Vec<usize>> = BTreeMap::new();
        for (&value, list) in &members.of {
            for &index in list {
                if let Some(&(_, width)) = members.vars.get(index) {
                    let key = members.low(value, width);
                    keys.entry((key, width)).or_default().push(index);
                }
            }
        }
        for list in keys.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        members.keys = keys;
        let mut widths: Vec<u16> = members.vars.iter().map(|&(_, width)| width).collect();
        widths.sort_unstable();
        widths.dedup();
        members.widths = widths;
        members
    }

    /// The width of `value` in bits (0 for the memory).
    fn bits(&self, value: Value) -> u16 {
        match self.l1.ty(value) {
            Some(Type::Bits(width)) => width,
            Some(Type::Memory) | None => 0,
        }
    }

    /// The value whose low `width` bits are `value`'s, as far as the
    /// copies lowering sees through, extensions, concatenations and
    /// extractions of low bits, and operations with 0 that give their
    /// other operand (an address `[rbx]` is `rbx + 0`) show: two values
    /// with the same one have the same low `width` bits. (A 32-bit write
    /// of a register is an extension of what it writes, a write of a part
    /// a concatenation with the rest.)
    fn low(&self, value: Value, width: u16) -> Value {
        let canonical = |value: Value| self.canon.get(&value).copied().unwrap_or(value);
        let mut value = canonical(value);
        for _ in 0..LOW_STEPS {
            let next = match self.op(value) {
                Some(&(Op::Extend { value: inner, .. } | Op::Concat { low: inner, .. })) => {
                    Some(inner).filter(|&inner| self.bits(inner) >= width)
                }
                Some(&Op::Extract {
                    value: inner,
                    offset: 0,
                    width: part,
                }) => (part >= width).then_some(inner),
                Some(&Op::Binary(op, a, b)) => self.identity(op, a, b),
                Some(
                    Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Unary(..)
                    | Op::Flag(..)
                    | Op::Extract { .. }
                    | Op::Select { .. }
                    | Op::Lanes { .. }
                    | Op::Float { .. }
                    | Op::Load { .. }
                    | Op::Store { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. },
                )
                | None => None,
            };
            let Some(next) = next else {
                break;
            };
            value = canonical(next);
        }
        value
    }

    /// The instruction defining `value`'s operation, if one does.
    fn op(&self, value: Value) -> Option<&'k Op> {
        let l1 = self.l1;
        match l1.value(value)?.definition {
            Definition::Result { inst, .. } => l1.inst(inst).map(|inst| &inst.op),
            Definition::Parameter { .. } => None,
        }
    }

    /// The operand `a op b` is where the other is 0 and leaves it: `x + 0`,
    /// `0 | x`, `x - 0`, `x << 0`.
    fn identity(&self, op: Binary, a: Value, b: Value) -> Option<Value> {
        let zero = |value: Value| matches!(self.op(value), Some(Op::Const(bits)) if bits.is_zero());
        if matches!(op, Binary::Add | Binary::Or | Binary::Xor) && zero(a) {
            Some(b)
        } else if matches!(
            op,
            Binary::Add
                | Binary::Sub
                | Binary::Or
                | Binary::Xor
                | Binary::Shl
                | Binary::LShr
                | Binary::AShr
        ) && zero(b)
        {
            Some(a)
        } else {
            None
        }
    }

    /// The widths a place holding `value` may hold a variable at, each
    /// with what its low bits are there ([`Self::low`]): those some
    /// member has.
    fn relevant(&self, value: Value) -> Vec<(u16, Value)> {
        let bits = self.bits(value);
        self.widths
            .iter()
            .filter(|&&width| width <= bits)
            .map(|&width| (width, self.low(value, width)))
            .filter(|key| self.keys.contains_key(&(key.1, key.0)))
            .collect()
    }

    /// The variables (by index) one of whose members' low bits `value`
    /// has at the variable's width.
    fn holding(&self, value: Value) -> BTreeSet<usize> {
        self.relevant(value)
            .into_iter()
            .filter_map(|(width, key)| self.keys.get(&(key, width)))
            .flatten()
            .copied()
            .collect()
    }
}

/// What a variable's current value is on arrival at a point, or what a
/// stack slot holds ([`held`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Current {
    /// No path reaches it yet.
    Unreached,
    /// The same on every path: a variable's member (its low bits at the
    /// variable's width, [`Members::low`]), the value a slot's own store
    /// stored; none for a variable whose slot a store of another value
    /// came last to, a slot another store came last to.
    Is(Option<Value>),
    /// Not known: paths differ, or nothing defined it yet.
    Unknown,
}

impl Current {
    /// Joined with `other`.
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unreached, x) | (x, Self::Unreached) => x,
            (Self::Is(a), Self::Is(b)) if a == b => Self::Is(a),
            (Self::Is(_) | Self::Unknown, Self::Is(_) | Self::Unknown) => Self::Unknown,
        }
    }
}

/// A definition the current-value pass takes ([`held`]): at L1
/// instruction `inst` (none: the block's start, a parameter of it),
/// `target` (a variable by index, else a slot: the variables' count plus
/// its index) becomes [`Current::Is`] `value`.
#[derive(Clone, Copy, Debug)]
struct Event {
    inst: Option<InstId>,
    target: usize,
    value: Option<Value>,
}

/// A stack slot whose stores may store a variable's value: its identity
/// and bytes ([`Mapping::accesses`]).
///
/// [`Mapping::accesses`]: binbun_decompile::mapping::Mapping::accesses
#[derive(Clone, Copy, Debug)]
struct Slot {
    identity: u32,
    offset: i64,
    bytes: u16,
}

/// The slots of `kept`'s accesses, each its accesses' bytes, but those
/// overlapping a save slot.
fn slots(kept: &Decompiled, vars: &Vars<'_>) -> Vec<Slot> {
    let mut spans: BTreeMap<u32, (i64, i64)> = BTreeMap::new();
    for access in &kept.mapping.accesses {
        let end = access.offset + i64::from(access.bytes);
        spans
            .entry(access.slot)
            .and_modify(|span| *span = (span.0.min(access.offset), span.1.max(end)))
            .or_insert((access.offset, end));
    }
    spans
        .into_iter()
        .filter(|&(_, (offset, end))| !vars.saved(offset, end))
        .filter_map(|(identity, (offset, end))| {
            Some(Slot {
                identity,
                offset,
                bytes: u16::try_from(end - offset).ok()?,
            })
        })
        .collect()
}

/// Each block's definitions ([`Event`]), in the block's order: of the
/// members its parameters and instructions define (as lowering sees them:
/// a copy it sees through is none), its stores to a variable's own slot,
/// and its stores to the bytes of `slots`.
fn events(
    l1: &Function,
    kept: &Decompiled,
    members: &Members<'_>,
    slots: &[Slot],
) -> Vec<Vec<Event>> {
    let canon = &kept.mapping.canon;
    let count = members.vars.len();
    let width = |index: usize| members.vars.get(index).map_or(0, |&(_, width)| width);
    // Each store's effect on the slots: (target, what it stores there).
    let mut stored: BTreeMap<InstId, Vec<(usize, Option<Value>)>> = BTreeMap::new();
    for access in kept.mapping.accesses.iter().filter(|access| access.store) {
        let Some(&Op::Store { value, .. }) = l1.inst(access.inst).map(|inst| &inst.op) else {
            continue;
        };
        let value = canon.get(&value).copied().unwrap_or(value);
        let end = access.offset + i64::from(access.bytes);
        for (index, slot) in slots.iter().enumerate() {
            let past = slot.offset + i64::from(slot.bytes);
            if access.offset < past && slot.offset < end {
                let whole =
                    access.slot == slot.identity && access.offset <= slot.offset && past <= end;
                stored
                    .entry(access.inst)
                    .or_default()
                    .push((count + index, whole.then_some(value)));
            }
        }
        for &index in members
            .slots
            .get(&access.slot)
            .map_or(&[][..], Vec::as_slice)
        {
            let own = members
                .of
                .get(&value)
                .is_some_and(|list| list.contains(&index));
            stored
                .entry(access.inst)
                .or_default()
                .push((index, own.then(|| members.low(value, width(index)))));
        }
    }
    let defines = |inst: Option<InstId>, value: Value, out: &mut Vec<Event>| {
        if canon.contains_key(&value) {
            return;
        }
        for &index in members.of.get(&value).map_or(&[][..], Vec::as_slice) {
            out.push(Event {
                inst,
                target: index,
                value: Some(members.low(value, width(index))),
            });
        }
    };
    l1.blocks
        .iter()
        .map(|block| {
            let mut out = Vec::new();
            for &parameter in &block.parameters {
                defines(None, parameter, &mut out);
            }
            for &inst in &block.insts {
                let Some(i) = l1.inst(inst) else {
                    continue;
                };
                for &result in &i.results {
                    defines(Some(inst), result, &mut out);
                }
                for &(target, value) in stored.get(&inst).map_or(&[][..], Vec::as_slice) {
                    out.push(Event {
                        inst: Some(inst),
                        target,
                        value,
                    });
                }
            }
            out
        })
        .collect()
}

/// Each block's state on entry of each of `count` targets of `events`
/// ([`Current`]): a forward pass from the entry block, where nothing is
/// defined yet, to a fixed point.
fn currents(l1: &Function, events: &[Vec<Event>], count: usize) -> Vec<Vec<Current>> {
    let blocks = l1.blocks.len();
    let mut entry = vec![vec![Current::Unreached; count]; blocks];
    if let Some(first) = entry.first_mut() {
        *first = vec![Current::Unknown; count];
    }
    let mut queued = vec![false; blocks];
    let mut work = vec![0usize];
    while let Some(index) = work.pop() {
        if let Some(flag) = queued.get_mut(index) {
            *flag = false;
        }
        let (Some(block), Some(state)) = (l1.blocks.get(index), entry.get(index)) else {
            continue;
        };
        let mut out = state.clone();
        for event in events.get(index).map_or(&[][..], Vec::as_slice) {
            if let Some(slot) = out.get_mut(event.target) {
                *slot = Current::Is(event.value);
            }
        }
        for target in block.terminator.targets() {
            let at = target.block.0 as usize;
            let Some(into) = entry.get_mut(at) else {
                continue;
            };
            let mut changed = false;
            for (slot, &value) in into.iter_mut().zip(&out) {
                let joined = slot.join(value);
                if joined != *slot {
                    *slot = joined;
                    changed = true;
                }
            }
            if changed
                && let Some(flag) = queued.get_mut(at)
                && !*flag
            {
                *flag = true;
                work.push(at);
            }
        }
    }
    entry
}

/// What the registers and the stack slots hold of `vars`' variables on
/// arrival at each machine instruction of `l1` (its L1 lifted again with
/// a recording), [the module](self) says how: per arrival in the order
/// built, (variable, place).
fn held(l1: &Function, kept: &Decompiled, vars: &Vars<'_>) -> Vec<Vec<(VarId, Source)>> {
    let Some(recording) = l1.recording.as_deref() else {
        return Vec::new();
    };
    let members = &vars.members;
    let slots = slots(kept, vars);
    let count = members.vars.len();
    let events = events(l1, kept, members, &slots);
    let entries = currents(l1, &events, count + slots.len());
    let ordered: Vec<bool> = events
        .iter()
        .map(|list| list.is_sorted_by_key(|event| event.inst))
        .collect();
    let mut relevant: HashMap<Value, Vec<(u16, Value)>> = HashMap::new();
    let mut state: Vec<Current> = Vec::new();
    // The block `state` is of, and how many of its events it took.
    let mut at: Option<(BlockId, usize)> = None;
    let mut held = Vec::with_capacity(recording.arrivals.len());
    l1::registers(l1, |arrival, values| {
        let index = arrival.block.0 as usize;
        let list = events.get(index).map_or(&[][..], Vec::as_slice);
        let ordered = ordered.get(index).copied().unwrap_or(false);
        // The block's events before the arrival (its instructions
        // numbered below its counter), in the block's order: on from
        // those taken where they are in the instructions' order.
        let mut taken = match at {
            Some((block, taken)) if block == arrival.block && ordered => taken,
            Some(_) | None => {
                state = entries
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| vec![Current::Unknown; count + slots.len()]);
                0
            }
        };
        for event in list.iter().skip(taken) {
            if event.inst.is_some_and(|inst| inst.0 >= arrival.counter) {
                if ordered {
                    break;
                }
                continue;
            }
            if let Some(slot) = state.get_mut(event.target) {
                *slot = Current::Is(event.value);
            }
            taken += 1;
        }
        at = Some((arrival.block, taken));
        let mut here = Vec::new();
        let mut find = |value: Value, bits: u16, place: &dyn Fn(u16) -> Source| {
            let keys = relevant
                .entry(value)
                .or_insert_with(|| members.relevant(value));
            for &(width, key) in keys.iter().filter(|&&(width, _)| width <= bits) {
                for &index in members
                    .keys
                    .get(&(key, width))
                    .map_or(&[][..], Vec::as_slice)
                {
                    if state.get(index) == Some(&Current::Is(Some(key)))
                        && let Some(&(variable, _)) = members.vars.get(index)
                    {
                        here.push((variable, place(width)));
                    }
                }
            }
        };
        for (register, value) in values.iter().enumerate() {
            let (Some(value), Some(&bits), Ok(register)) = (
                *value,
                recording.widths.get(register),
                u16::try_from(register),
            ) else {
                continue;
            };
            find(value, bits, &|width| {
                Source::Register(Piece {
                    register: RegisterId(register),
                    offset: 0,
                    width,
                })
            });
        }
        for (offset, slot) in slots.iter().enumerate() {
            if let Some(&Current::Is(Some(value))) = state.get(count + offset) {
                find(value, slot.bytes.saturating_mul(8), &|_| Source::Stack {
                    offset: slot.offset,
                    bytes: slot.bytes,
                });
            }
        }
        held.push(here);
    });
    held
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

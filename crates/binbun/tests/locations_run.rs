#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]

//! The differential test of where variables are
//! (`research/locations-design.md`, decision 11): functions of fixtures
//! run on their machine code ([`binbun::run`], its path kept: every
//! register on each arrival at an instruction, the stores between), and
//! their L1 run beside it from the same state (calls answered with what
//! the machine had on their return, its memory too). At each instruction
//! the two reach in step, every row of [`Database::locations`] live there
//! is checked: its place (a register's bits in the machine's registers, a
//! stack place's bytes in its memory) holds the value its variable has in
//! the run: the value of the variable's member L1 defined last (its
//! members as the rows take them: `Origin::Value`s and a parameter's
//! `Mapping::members` seen through `Mapping::canon`, a register
//! parameter's entry value), or what a store
//! to one of its slots stored last; a stack parameter its bytes at the
//! entry until then. And where the instruction before, in the same L1
//! block, defined a variable's member and changed a register to its value
//! (one not 0, 1 or all ones), a row must say the variable is there: a
//! pass replacing a value without the recording
//! (`Function::replace_values`) loses that row. A failure names the
//! fixture, the function, the instruction, the variable and the place.
//! Frame variables (memory holding its own value) are not checked.
//!
//! The fixtures: the debugger's program at `-O2` and `-O0` and
//! `program-x86_64.elf` under no assumption, every function from random
//! states (imports stubbed); in the C under assumptions, `floats-x86_64.elf` and
//! `floats-aarch64.elf`, where the float folds replace values (on AArch64
//! ones a whole register holds: `root`'s `fsqrt d1, d0`). No
//! fixture function that decompiles reaches `AssumeAuthenticated` or
//! `AssumeEmptyX87` (`x87-x86_64.elf`'s `raised` has values over 128
//! bits, which C does not print).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::cfg::FunctionId;
use binbun::decompile::{Assumptions, Decompiled, Options as Decompiling};
use binbun::lift::lift_function_recorded;
use binbun::locations::{Locations, Piece, Source};
use binbun::run::state::{Stub, format_value, parse_value};
use binbun::run::{self, Arrived, ExampleState, Memory, Options};
use binbun::target::{convention, setup};
use binbun_ast::ir::{Expr, ExprId, Function as Ast, Origin, Place, StmtId, VarId, VarKind};
use binbun_decompile::lower::Convention;
use binbun_decompile::validate::{Link, Setup};
use binbun_loader::Image;
use binbun_semantics::Bits;
use binbun_semantics::interpret::{Fault, Machine, Value, extract};
use binbun_semantics::ir::{IntrinsicId, RegisterId, RegisterInfo, SiteId};
use binbun_ssa::interpret::{Calls, Outcome, run_calling};
use binbun_ssa::ir::{Block, BlockId, Definition, Function, InstId, Op, Type, Value as L1Value};
use binbun_ssa::locations::Arrival;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The variables `l2`'s body reads, writes or takes the address of, and
/// its parameters (an L2 pass leaves those it removed in the table).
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

/// The memory the L1 run and its calls' answers share.
struct Shared<'a>(Rc<RefCell<Memory<'a>>>);

impl Machine for Shared<'_> {
    fn read(&mut self, register: RegisterId) -> Value {
        self.0.borrow_mut().read(register)
    }

    fn write(&mut self, register: RegisterId, value: Value) {
        self.0.borrow_mut().write(register, value);
    }

    fn load(&mut self, address: u64, bytes: u16) -> Result<Value, Fault> {
        self.0.borrow_mut().load(address, bytes)
    }

    fn store(&mut self, address: u64, value: Value) -> Result<(), Fault> {
        self.0.borrow_mut().store(address, value)
    }

    fn intrinsic(
        &mut self,
        intrinsic: IntrinsicId,
        inputs: &[Value],
        outputs: &[u16],
    ) -> Vec<Value> {
        self.0.borrow_mut().intrinsic(intrinsic, inputs, outputs)
    }

    fn undefined_at(&mut self, address: u64, site: SiteId, inputs: &[Value], width: u16) -> Value {
        self.0
            .borrow_mut()
            .undefined_at(address, site, inputs, width)
    }
}

/// The L1 run's calls, answered in order with the machine's registers
/// and memory at each call's return.
struct Answers<'a> {
    memory: Rc<RefCell<Memory<'a>>>,
    returns: Vec<(Vec<Value>, Memory<'a>)>,
    next: usize,
}

impl Calls for Answers<'_> {
    fn call(
        &mut self,
        _address: u64,
        _target: Value,
        _registers: &[Value],
        changes: &[RegisterId],
    ) -> Option<Vec<Value>> {
        let (registers, memory) = self.returns.get(self.next)?;
        self.next += 1;
        self.memory.borrow_mut().clone_from(memory);
        changes
            .iter()
            .map(|register| registers.get(usize::from(register.0)).copied())
            .collect()
    }

    fn system_call(
        &mut self,
        _address: u64,
        _registers: &[Value],
        _changes: &[RegisterId],
    ) -> Option<Vec<Value>> {
        None
    }
}

/// What the test knows of a decompilation's variables: their members as
/// the rows take them, their slots, which to check.
struct Oracle {
    /// Each member, with its variables.
    members: BTreeMap<L1Value, Vec<VarId>>,
    /// Each slot (by identity), with the variables it is a local of.
    slots: BTreeMap<u32, Vec<VarId>>,
    /// The slot each store to the frame stores to.
    stores: BTreeMap<InstId, u32>,
    /// The copies lowering sees through.
    canon: BTreeMap<L1Value, L1Value>,
    /// The frame variables, not checked.
    frames: BTreeSet<VarId>,
    /// The parameters passed on the stack: offset, bytes.
    stacked: BTreeMap<VarId, (i64, u16)>,
    /// Names, for failures.
    names: BTreeMap<VarId, String>,
}

impl Oracle {
    fn of(kept: &Decompiled) -> Self {
        let l2 = &kept.l2;
        let used = used_variables(l2);
        let entry = kept
            .l1
            .blocks
            .first()
            .map_or(&[][..], |block| &block.parameters);
        let canon = kept.mapping.canon.clone();
        let mut oracle = Self {
            members: BTreeMap::new(),
            slots: BTreeMap::new(),
            stores: kept
                .mapping
                .accesses
                .iter()
                .filter(|access| access.store)
                .map(|access| (access.inst, access.slot))
                .collect(),
            canon,
            frames: BTreeSet::new(),
            stacked: BTreeMap::new(),
            names: BTreeMap::new(),
        };
        for (index, variable) in l2.variables.iter().enumerate() {
            let var = VarId(u32::try_from(index).unwrap());
            if !used.contains(&var) {
                continue;
            }
            let name = variable
                .name
                .as_ref()
                .map_or_else(|| format!("var{index}"), |name| name.text.clone());
            oracle.names.insert(var, name);
            let parameter = l2.parameters.iter().position(|&p| p == var);
            let source = parameter.and_then(|index| kept.mapping.parameters.get(index));
            let entered = match variable.kind {
                VarKind::Frame(_) => {
                    oracle.frames.insert(var);
                    continue;
                }
                VarKind::Global(_) | VarKind::Local => false,
                VarKind::Environment(_) => true,
                VarKind::Parameter => {
                    matches!(source, Some(Source::Register(piece)) if piece.offset == 0)
                }
            };
            if let Some(&Source::Stack { offset, bytes }) = source {
                oracle.stacked.insert(var, (offset, bytes));
            }
            let held = parameter
                .and_then(|index| kept.mapping.members.get(index))
                .map_or(&[][..], Vec::as_slice);
            for &value in held {
                let value = oracle.canon.get(&value).copied().unwrap_or(value);
                oracle.members.entry(value).or_default().push(var);
            }
            for origin in &variable.origins {
                match *origin {
                    Origin::Value(value) => {
                        let value = oracle.canon.get(&value).copied().unwrap_or(value);
                        oracle.members.entry(value).or_default().push(var);
                    }
                    Origin::Register(register) if entered => {
                        if let Some(&value) = entry.get(usize::from(register.0)) {
                            oracle.members.entry(value).or_default().push(var);
                        }
                    }
                    Origin::Slot {
                        slot: Some(slot), ..
                    } => oracle.slots.entry(slot).or_default().push(var),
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
        oracle
    }
}

/// What a run of one function checked, and what failed.
#[derive(Default)]
struct Report {
    functions: usize,
    runs: usize,
    arrivals: usize,
    registers: usize,
    stack: usize,
    written: usize,
    diverged: usize,
    failures: Vec<String>,
}

/// The machine's memory replayed along its path: the entry's, with each
/// arrival's stores.
struct Replay<'a> {
    memory: Memory<'a>,
}

impl Replay<'_> {
    fn arrive(&mut self, arrived: &Arrived) {
        for &(address, value) in &arrived.stores {
            // The machine made it: it does not fault.
            let _ = self.memory.store(address, value);
        }
    }
}

/// The context of one function's check.
struct Check<'r, 'a> {
    fixture: &'r str,
    function: &'r str,
    registers: &'r [RegisterInfo],
    kept: &'r Decompiled,
    locations: &'r Locations,
    oracle: &'r Oracle,
    path: &'r [Arrived],
    replay: Replay<'a>,
    stack: u64,
    report: &'r mut Report,
}

impl Check<'_, '_> {
    /// The width of `var` in bits.
    fn width(&self, var: VarId) -> u16 {
        self.kept
            .l2
            .var(var)
            .and_then(|variable| self.kept.l2.types.width(variable.ty))
            .and_then(|width| u16::try_from(width).ok())
            .unwrap_or(0)
    }

    /// Checks every row live at the `index`th arrival of the path with
    /// each variable's value `last`.
    fn rows(&mut self, index: usize, last: &BTreeMap<VarId, Value>) {
        let Some(arrived) = self.path.get(index) else {
            return;
        };
        let address = arrived.address;
        for row in self.locations.at(address) {
            let var = row.variable;
            if self.oracle.frames.contains(&var) {
                continue;
            }
            let name = &self.oracle.names[&var];
            let width = self.width(var);
            let actual = match row.place {
                Source::Register(piece) => {
                    self.report.registers += 1;
                    arrived
                        .registers
                        .get(usize::from(piece.register.0))
                        .map(|&value| extract(value, piece.offset, piece.width))
                }
                Source::Stack { offset, bytes } => {
                    self.report.stack += 1;
                    let bytes = bytes.min(width.div_ceil(8)).max(1);
                    self.replay
                        .memory
                        .load(self.stack.wrapping_add_signed(offset), bytes)
                        .ok()
                }
            };
            let Some(actual) = actual else {
                self.fail(address, name, row.place, "does not read");
                continue;
            };
            let Some(&expected) = last.get(&var) else {
                self.fail(
                    address,
                    name,
                    row.place,
                    &format!("holds {} where nothing defined it yet", run::show(&actual)),
                );
                continue;
            };
            let low = actual.width().min(width).min(expected.width());
            if low == 0 {
                continue;
            }
            let (a, e) = (extract(actual, 0, low), extract(expected, 0, low));
            if !run::same(&a, &e) {
                self.fail(
                    address,
                    name,
                    row.place,
                    &format!("holds {} where it is {}", run::show(&a), run::show(&e)),
                );
            }
        }
    }

    /// Checks that each variable `defined` (with its value) by the
    /// instruction before the `index`th arrival, in the same L1 block, is
    /// in each register that instruction changed to the value's low bits
    /// (a value other than 0, 1 or all ones, which another write may give
    /// too): its current value just written, which a row must say. A
    /// write whose value a pass replaced without the recording would
    /// leave none.
    fn lost(&mut self, index: usize, defined: &[(VarId, Value)]) {
        let (Some(before), Some(arrived)) = (
            index
                .checked_sub(1)
                .and_then(|before| self.path.get(before)),
            self.path.get(index),
        ) else {
            return;
        };
        let rows = self.locations.at(arrived.address);
        for &(var, bits) in defined {
            let width = self.width(var);
            if self.oracle.frames.contains(&var) || width == 0 || bits.width() < width {
                continue;
            }
            let value = extract(bits, 0, width);
            let Some(known) = value.known() else {
                continue;
            };
            let ones = u64::MAX >> (64 - width.min(64));
            if known.is_zero() || (width <= 64 && [1, ones].contains(&known.low_u64())) {
                continue;
            }
            for (register, (now, then)) in
                arrived.registers.iter().zip(&before.registers).enumerate()
            {
                if now == then || now.width() < width || extract(*now, 0, width) != value {
                    continue;
                }
                let place = Source::Register(Piece {
                    register: RegisterId(u16::try_from(register).unwrap()),
                    offset: 0,
                    width,
                });
                self.report.written += 1;
                if !rows
                    .iter()
                    .any(|row| row.variable == var && row.place == place)
                {
                    let name = self.oracle.names[&var].clone();
                    self.fail(
                        arrived.address,
                        &name,
                        place,
                        "holds the value just written, with no row",
                    );
                }
            }
        }
    }

    fn fail(&mut self, address: u64, name: &str, place: Source, why: &str) {
        let place = match place {
            Source::Register(piece) => format!(
                "{}[{}..{}]",
                self.registers
                    .get(usize::from(piece.register.0))
                    .map_or("?", |info| info.name),
                piece.offset,
                piece.offset + piece.width
            ),
            Source::Stack { offset, bytes } => format!("stack {offset:+#x} ({bytes} bytes)"),
        };
        self.report.failures.push(format!(
            "{} {} at {address:#x}: {name} in {place} {why}",
            self.fixture, self.function
        ));
    }
}

/// The instruction defining `value`, if one does.
fn defined_by(l1: &Function, value: L1Value) -> Option<InstId> {
    match l1.value(value)?.definition {
        Definition::Result { inst, .. } => Some(inst),
        Definition::Parameter { .. } => None,
    }
}

/// Whether `value` is a parameter of `block`.
fn parameter_of(l1: &Function, value: L1Value, block: BlockId) -> bool {
    matches!(
        l1.value(value).map(|info| info.definition),
        Some(Definition::Parameter { block: b, .. }) if b == block
    )
}

/// Takes L1 value `value` defined in the run as `bits`: the value of each
/// variable it is a member of (but a copy lowering sees through).
fn define(
    oracle: &Oracle,
    runtime: &mut HashMap<L1Value, Value>,
    last: &mut BTreeMap<VarId, Value>,
    value: L1Value,
    bits: Value,
) {
    runtime.insert(value, bits);
    if oracle.canon.contains_key(&value) {
        return;
    }
    for &var in oracle.members.get(&value).map_or(&[][..], Vec::as_slice) {
        last.insert(var, bits);
    }
}

/// The variables `block`'s instructions numbered from `from` to below `to`
/// define a member of (as [`define`] takes them), each with its value in
/// the run; one they define twice left out.
fn defined_between(
    l1: &Function,
    block: &Block,
    oracle: &Oracle,
    runtime: &HashMap<L1Value, Value>,
    from: u32,
    to: u32,
) -> Vec<(VarId, Value)> {
    let mut found: BTreeMap<VarId, Option<Value>> = BTreeMap::new();
    for &inst in block
        .insts
        .iter()
        .filter(|inst| (from..to).contains(&inst.0))
    {
        for &result in l1.inst(inst).map_or(&[][..], |i| i.results.as_slice()) {
            let Some(&bits) = runtime.get(&result) else {
                continue;
            };
            if oracle.canon.contains_key(&result) {
                continue;
            }
            for &var in oracle.members.get(&result).map_or(&[][..], Vec::as_slice) {
                found
                    .entry(var)
                    .and_modify(|once| *once = None)
                    .or_insert(Some(bits));
            }
        }
    }
    found
        .into_iter()
        .filter_map(|(var, bits)| Some((var, bits?)))
        .collect()
}

/// Runs function `id` (named `function`) of `database` under `assume` from
/// `state` on its machine code and its L1, checking its rows at every
/// instruction both reach in step ([the module](self)).
#[expect(
    clippy::too_many_lines,
    reason = "one walk of both runs in step, read top to bottom"
)]
fn check(
    database: &Database<'_>,
    fixture: &str,
    function: &str,
    id: FunctionId,
    assume: Assumptions,
    state: &ExampleState,
    report: &mut Report,
) {
    let decompiling = Decompiling {
        style: None,
        assume,
        ..Decompiling::default()
    };
    let Ok(kept) = database.decompile(id, &decompiling).result else {
        return;
    };
    let Some(locations) = database.locations(id, assume, &[], &kept) else {
        return;
    };
    let options = Options {
        assume,
        steps: 20_000,
        depth: 3,
        path: true,
        ..Options::default()
    };
    let Ok(ran) = run::run_decompiled(database, &kept, state, &options, &AtomicBool::new(false))
    else {
        return;
    };
    let Some(machine) = ran.machine else {
        return;
    };
    let image = database.image();
    let entry_address = kept.l1.entry;
    let setup = setup(image, entry_address).unwrap();
    let convention = convention(image, setup.declarations);
    let names = |name: &str| {
        database
            .names()
            .iter()
            .find(|(_, candidate)| *candidate == name)
            .map(|(&address, _)| address)
    };
    let Ok(entry) = state.entry(image, &setup, &convention, &kept.mapping, &names) else {
        return;
    };
    // What the machine had at each call's return.
    let mut replay = Replay {
        memory: entry.memory.clone(),
    };
    let mut returns = Vec::new();
    for (index, arrived) in machine.path.iter().enumerate() {
        replay.arrive(arrived);
        if index > 0 && machine.path[index - 1].called {
            returns.push((arrived.registers.clone(), replay.memory.clone()));
        }
    }
    let memory = Rc::new(RefCell::new(entry.memory.clone()));
    let mut answers = Answers {
        memory: Rc::clone(&memory),
        returns,
        next: 0,
    };
    let l1 = &kept.l1;
    let (outcome, trace) = run_calling(
        l1,
        setup.declarations,
        &entry.registers,
        &mut Shared(Rc::clone(&memory)),
        100_000,
        &mut answers,
    );
    if matches!(outcome, Outcome::Malformed) {
        report
            .failures
            .push(format!("{fixture} {function}: L1 does not run"));
        return;
    }
    // Each block's arrivals, by counter.
    let recorded =
        lift_function_recorded(image, database.program(), id, database.summaries(), true).unwrap();
    let mut arrivals: BTreeMap<BlockId, Vec<Arrival>> = BTreeMap::new();
    for arrival in &recorded.recording.as_ref().unwrap().arrivals {
        arrivals.entry(arrival.block).or_default().push(*arrival);
    }
    for list in arrivals.values_mut() {
        list.sort_by_key(|arrival| arrival.counter);
    }
    let oracle = Oracle::of(&kept);
    let mut check = Check {
        fixture,
        function,
        registers: setup.declarations.registers,
        kept: &kept,
        locations: &locations,
        oracle: &oracle,
        path: &machine.path,
        replay: Replay {
            memory: entry.memory.clone(),
        },
        stack: entry.stack,
        report,
    };
    // Each variable's value in the run so far.
    let mut last: BTreeMap<VarId, Value> = BTreeMap::new();
    for (&var, &(offset, bytes)) in &oracle.stacked {
        if let Ok(value) = check
            .replay
            .memory
            .load(entry.stack.wrapping_add_signed(offset), bytes)
        {
            last.insert(var, value);
        }
    }
    let mut runtime: HashMap<L1Value, Value> = HashMap::new();
    let mut values = trace.values.iter().peekable();
    let mut step = 0;
    let mut previous: Option<u64> = None;
    'blocks: for &block in &trace.blocks {
        while let Some(&&(value, bits)) = values.peek()
            && parameter_of(l1, value, block)
        {
            define(&oracle, &mut runtime, &mut last, value, bits);
            values.next();
        }
        let Some(b) = l1.block(block) else {
            break;
        };
        let pending = arrivals.get(&block).map_or(&[][..], Vec::as_slice);
        let mut emitted = 0;
        // The counter of the arrival before in this run of the block.
        let mut before: Option<u32> = None;
        // The least instruction number from each position on: an arrival
        // is reached once every instruction numbered below its counter
        // ran.
        let mut lowest = vec![u32::MAX; b.insts.len() + 1];
        for (index, inst) in b.insts.iter().enumerate().rev() {
            lowest[index] = lowest[index + 1].min(inst.0);
        }
        for (position, &floor) in lowest.iter().enumerate() {
            while let Some(arrival) = pending.get(emitted)
                && arrival.counter <= floor
            {
                emitted += 1;
                let Some(arrived) = check.path.get(step) else {
                    break 'blocks;
                };
                if arrived.address != arrival.address {
                    // An instruction whose code loops in L1 (a string
                    // instruction) arrives again where the machine ran it
                    // once.
                    if previous == Some(arrival.address) {
                        continue;
                    }
                    check.report.diverged += 1;
                    check.report.failures.push(format!(
                        "{fixture} {function}: the runs part at {:#x} (L1 at {:#x})",
                        arrived.address, arrival.address
                    ));
                    break 'blocks;
                }
                check.replay.arrive(arrived);
                check.rows(step, &last);
                if let Some(from) = before {
                    let defined = defined_between(l1, b, &oracle, &runtime, from, arrival.counter);
                    check.lost(step, &defined);
                }
                before = Some(arrival.counter);
                check.report.arrivals += 1;
                previous = Some(arrival.address);
                step += 1;
            }
            let Some(&inst) = b.insts.get(position) else {
                break;
            };
            let Some(i) = l1.inst(inst) else {
                continue;
            };
            let mut ran = false;
            while let Some(&&(value, bits)) = values.peek()
                && defined_by(l1, value) == Some(inst)
            {
                define(&oracle, &mut runtime, &mut last, value, bits);
                values.next();
                ran = true;
            }
            let computes = i
                .results
                .iter()
                .any(|&result| matches!(l1.ty(result), Some(Type::Bits(_))));
            if computes && !ran {
                // The run stopped before it.
                break 'blocks;
            }
            if let Op::Store { value, .. } = i.op
                && let Some(slot) = oracle.stores.get(&inst)
                && let Some(&bits) = runtime.get(&value)
            {
                for &var in oracle.slots.get(slot).map_or(&[][..], Vec::as_slice) {
                    last.insert(var, bits);
                }
            }
        }
    }
    check.report.runs += 1;
}

/// The `seed`th random state of `setup` whose 64-bit registers (but the
/// stack pointer and the fixed ones) are aligned addresses in the lower
/// half, so the code's loads through them read the hashed memory rather
/// than fault; the floating-point controls and the x87 unit as a process
/// starts with them (`convention`'s), as the assumptions take.
fn random_state(setup: &Setup<'_>, convention: &Convention, seed: u64) -> ExampleState {
    let mut state = ExampleState::random(setup, seed, "random");
    let name = |id: RegisterId| {
        setup
            .declarations
            .registers
            .get(usize::from(id.0))
            .map(|info| info.name)
    };
    let mut started: Vec<RegisterId> = convention
        .float_control
        .iter()
        .map(|control| control.register)
        .collect();
    if let Some(x87) = &convention.x87 {
        started.extend(&x87.registers);
        started.extend([x87.tags, x87.top]);
        started.extend(&x87.words);
    }
    let started: Vec<&str> = started.into_iter().filter_map(name).collect();
    state
        .registers
        .retain(|register| !started.contains(&register.name.as_str()));
    let link = match setup.link {
        Link::Register(register) => Some((register, 0)),
        Link::Stack { .. } => None,
    };
    let fixed: Vec<&str> = setup
        .fixed
        .iter()
        .chain(core::iter::once(&(setup.stack_pointer, 0)))
        .chain(link.as_ref())
        .filter_map(|&(id, _)| setup.declarations.registers.get(usize::from(id.0)))
        .map(|info| info.name)
        .collect();
    for register in &mut state.registers {
        if fixed.contains(&register.name.as_str()) {
            continue;
        }
        let Ok(value) = parse_value(&register.value, 64) else {
            continue;
        };
        if let Some(bits) = value.known().filter(|_| value.width() == 64) {
            let address = bits.low_u64() & 0x0000_3fff_ffff_fff8;
            register.value = format_value(&Value::defined(Bits::from_u64(64, address)));
        }
    }
    state
}

/// Every function of fixture `name` under `assume`, from `seeds` random states
/// ([`random_state`]) with every import stubbed (returning its first
/// argument).
fn every_function(name: &str, assume: Assumptions, seeds: u64, report: &mut Report) {
    let data = fixture(name);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let stubs: Vec<Stub> = image
        .imports
        .iter()
        .map(|import| Stub {
            target: import.name.clone(),
            returns: Some("arg0".to_owned()),
            copy: None,
        })
        .collect();
    let functions: Vec<(FunctionId, String, u64)> = database
        .functions()
        .map(|(id, function)| {
            let entry = function.entry;
            let label = database
                .name(entry)
                .map_or_else(|| format!("{entry:#x}"), str::to_owned);
            (id, label, entry)
        })
        .collect();
    for (id, label, entry) in functions {
        let Ok(setup) = setup(&image, entry) else {
            continue;
        };
        report.functions += 1;
        let convention = convention(&image, setup.declarations);
        for seed in 0..seeds {
            let mut state = random_state(&setup, &convention, seed + 1);
            state.stubs.clone_from(&stubs);
            check(&database, name, &label, id, assume, &state, report);
        }
    }
}

fn summary(report: &Report) -> String {
    let mut text = format!(
        "{} functions, {} runs, {} arrivals in step, {} register rows and {} stack rows checked, {} registers just written, {} parted",
        report.functions,
        report.runs,
        report.arrivals,
        report.registers,
        report.stack,
        report.written,
        report.diverged
    );
    for failure in report.failures.iter().take(40) {
        let _ = write!(text, "\n  {failure}");
    }
    text
}

#[test]
fn every_row_holds_its_variables_value_in_runs_of_the_debuggee() {
    let mut report = Report::default();
    every_function("debuggee-x86_64.elf", Assumptions::NONE, 2, &mut report);
    eprintln!("debuggee -O2: {}", summary(&report));
    assert!(report.failures.is_empty(), "{}", summary(&report));
    assert!(
        report.registers > 2000 && report.written > 50,
        "{}",
        summary(&report)
    );
    let mut report = Report::default();
    every_function("debuggee-O0-x86_64.elf", Assumptions::NONE, 2, &mut report);
    eprintln!("debuggee -O0: {}", summary(&report));
    assert!(report.failures.is_empty(), "{}", summary(&report));
    assert!(report.stack > 1500, "{}", summary(&report));
}

#[test]
fn every_row_holds_its_variables_value_in_runs_of_the_program() {
    let mut report = Report::default();
    every_function("program-x86_64.elf", Assumptions::NONE, 2, &mut report);
    eprintln!("program: {}", summary(&report));
    assert!(report.failures.is_empty(), "{}", summary(&report));
    assert!(report.registers > 200, "{}", summary(&report));
}

#[test]
fn every_row_holds_its_variables_value_where_values_were_replaced() {
    for name in ["floats-x86_64.elf", "floats-aarch64.elf"] {
        let mut report = Report::default();
        every_function(name, Assumptions::ALL, 2, &mut report);
        eprintln!("{name}: {}", summary(&report));
        assert!(report.failures.is_empty(), "{}", summary(&report));
        assert!(report.registers > 0, "{}", summary(&report));
    }
}

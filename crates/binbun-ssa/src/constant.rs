//! Constant propagation: which values are the same constant on every path
//! that can run, and which blocks can run at all.
//!
//! Sparse conditional constant propagation (Wegman and Zadeck, "Constant
//! Propagation with Conditional Branches", 1991): each value starts not yet
//! known and only moves down, to a constant and then to "varies"; a block
//! is reached only along edges its predecessor can take (a branch on a
//! constant takes one side). Pure operations are evaluated by L0's own
//! evaluation ([`binbun_semantics::interpret`]), so L1 constants agree with
//! L0 bit for bit; a result with undefined bits varies. Loads fold where
//! [`ReadOnly`] knows the memory; calls, intrinsics and the function's
//! inputs vary. An operand that absorbs the other makes the result
//! constant whatever the other is: `x & 0` is 0 and `x | ~0` is `~0` (the
//! `or eax, -1` that returns -1 reads `eax` only in form).
//! So does an operation of a value with itself that gives one result
//! whatever the value: `xor eax, eax` and `sub eax, eax` are 0,
//! `pcmpeqd xmm0, xmm0` all ones (dependency-breaking idioms).
//!
//! Under the pass manager, [`Constants`] is an [`Analysis`] (in an
//! [`L1Env`], over its memory) and [`FoldBranches`] the pass that turns the
//! branches it proves constant into jumps.

use alloc::vec;
use alloc::vec::Vec;

use binbun_semantics::bits::Bits;
use binbun_semantics::core::pass::{Analyses, Analysis, Changed, Cx, Pass, Preserved, Refusal};
use binbun_semantics::interpret::{self, Value as Bitvalue};
use binbun_semantics::ir::{Binary, LaneOp};

use crate::groups::Groups;
use crate::ir::{BlockId, Definition, Function, InstId, Op, Target, Terminator, Type, Value};
use crate::pack::{Reader, Writer};
use crate::pass::{L1Env, blocks};

/// What constant propagation knows about a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lattice {
    /// Nothing yet (no path that defines it has been found to run).
    Unknown,
    /// The same constant on every path that runs.
    Constant(Bits),
    /// Different values, or one not known.
    Varies,
}

impl Lattice {
    /// The greatest lower bound of `self` and `other`.
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, x) | (x, Self::Unknown) => x,
            (Self::Constant(a), Self::Constant(b)) if a == b => Self::Constant(a),
            (Self::Constant(_) | Self::Varies, Self::Constant(_) | Self::Varies) => Self::Varies,
        }
    }
}

/// Memory whose contents are known before the program runs and never
/// change (read-only parts of the file, without relocations).
pub trait ReadOnly {
    /// `bytes` bytes at `address`, if all are known read-only memory.
    fn read(&self, address: u64, bytes: u16) -> Option<Bits>;

    /// Whether the `bytes` bytes at `address` hold, from the moment the
    /// program starts, an address of the process that never changes but
    /// is not known here: an import slot the loader fills and makes
    /// read-only (an ELF GOT entry under `BIND_NOW` in RELRO, a PE IAT
    /// entry in a read-only section). Such an address is mapped, so
    /// canonical. None by default.
    fn fixed_address(&self, _address: u64, _bytes: u16) -> bool {
        false
    }
}

/// No memory is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoMemory;

impl ReadOnly for NoMemory {
    fn read(&self, _: u64, _: u16) -> Option<Bits> {
        None
    }
}

/// What is known of a value as propagation keeps it: a constant is its
/// place among the constants found ([`Constants::bits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    Unknown,
    Constant(u32),
    Varies,
}

/// The result: a [`Lattice`] per value and whether each block can run.
#[derive(Clone, Debug)]
pub struct Constants {
    values: Vec<Known>,
    /// The constants [`Known::Constant`] names.
    bits: Vec<Bits>,
    reachable: Vec<bool>,
}

impl PartialEq for Constants {
    fn eq(&self, other: &Self) -> bool {
        self.reachable == other.reachable
            && self.values.len() == other.values.len()
            && (0..self.values.len()).all(|index| {
                let value = Value(u32::try_from(index).unwrap_or(u32::MAX));
                self.lattice(value) == other.lattice(value)
            })
    }
}

impl Eq for Constants {}

impl Constants {
    /// Writes it as [`pack`](crate::pack) packs a function's parts.
    pub fn pack(&self, out: &mut Writer) {
        out.count(self.values.len());
        for known in &self.values {
            out.u(match *known {
                Known::Unknown => 0,
                Known::Varies => 1,
                Known::Constant(index) => u64::from(index) + 2,
            });
        }
        out.count(self.bits.len());
        for bits in &self.bits {
            out.bits(bits);
        }
        out.count(self.reachable.len());
        for &reachable in &self.reachable {
            out.bool(reachable);
        }
    }

    /// What [`Self::pack`] wrote: `None` if `from` does not read that.
    pub fn unpack(from: &mut Reader<'_>) -> Option<Self> {
        let count = from.count()?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(match from.u()? {
                0 => Known::Unknown,
                1 => Known::Varies,
                index => Known::Constant(u32::try_from(index - 2).ok()?),
            });
        }
        let count = from.count()?;
        let mut bits = Vec::with_capacity(count);
        for _ in 0..count {
            bits.push(from.bits()?);
        }
        let count = from.count()?;
        let mut reachable = Vec::with_capacity(count);
        for _ in 0..count {
            reachable.push(from.bool()?);
        }
        Some(Self {
            values,
            bits,
            reachable,
        })
    }

    /// What is known about `value`.
    pub fn lattice(&self, value: Value) -> Lattice {
        match self.values.get(value.0 as usize) {
            Some(Known::Unknown) => Lattice::Unknown,
            Some(&Known::Constant(index)) => self
                .bits
                .get(index as usize)
                .map_or(Lattice::Varies, |&bits| Lattice::Constant(bits)),
            Some(Known::Varies) | None => Lattice::Varies,
        }
    }

    /// `value`'s constant, if it has one.
    pub fn constant(&self, value: Value) -> Option<Bits> {
        match self.values.get(value.0 as usize) {
            Some(&Known::Constant(index)) => self.bits.get(index as usize).copied(),
            Some(Known::Unknown | Known::Varies) | None => None,
        }
    }

    /// Whether `block` can run.
    pub fn reachable(&self, block: BlockId) -> bool {
        self.reachable
            .get(block.0 as usize)
            .copied()
            .unwrap_or(false)
    }
}

impl<'e> Analysis<Function, L1Env<'e>> for Constants {
    fn compute(
        function: &Function,
        env: &L1Env<'e>,
        _: &mut Analyses<Function, L1Env<'e>>,
    ) -> Self {
        propagate(function, env.memory)
    }
}

/// Where a value is used.
#[derive(Clone, Copy, Debug)]
enum User {
    Inst(InstId, BlockId),
    /// The condition of a branch or the address of an indirect jump.
    Terminator(BlockId),
    /// An argument of an edge ([`Propagation::edges`]) to this parameter.
    Argument(u32, Value),
}

/// The pass `fold-branches`: every branch whose condition [`Constants`]
/// proves constant becomes a jump along the edge it takes. A block only
/// the other edge reached becomes unreachable, so analyses and lowering
/// that follow the graph from the entry skip it; no block or value is
/// removed or renumbered, and every path the function can run is kept.
///
/// Preserves [`Constants`]: propagation already took only that edge out of
/// such a branch, so over the folded function it reaches the same blocks
/// with the same values. The graph changes, so nothing built on it
/// survives ([`Dominators`](crate::graph::Dominators),
/// [`Stack`](crate::stack::Stack), which holds the predecessors). Fuel: a
/// unit per block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FoldBranches;

impl<'e> Pass<Function, L1Env<'e>> for FoldBranches {
    fn name(&self) -> &'static str {
        "fold-branches"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L1Env<'e>>,
    ) -> Result<Changed, Refusal> {
        cx.fuel.spend(blocks(function))?;
        let constants = cx.analysis::<Constants>(function);
        Ok(Changed::from(fold_branches(function, &constants) > 0))
    }

    fn preserves(&self, preserved: &mut Preserved) {
        preserved.keep::<Constants>();
    }
}

/// [`FoldBranches`] with `function`'s `constants`: how many branches were
/// folded.
fn fold_branches(function: &mut Function, constants: &Constants) -> usize {
    let mut folded = 0;
    for block in &mut function.blocks {
        let Terminator::Branch {
            condition,
            then,
            otherwise,
        } = &block.terminator
        else {
            continue;
        };
        let Some(taken) = constants.constant(*condition) else {
            continue;
        };
        let target = if taken.is_zero() { otherwise } else { then }.clone();
        block.terminator = Terminator::Jump(target);
        folded += 1;
    }
    folded
}

/// Constant propagation over `function`, folding loads `memory` knows.
pub fn propagate(function: &Function, memory: &dyn ReadOnly) -> Constants {
    // Every (operand, user) pair, then the users of each value. Edges are
    // numbered by block, then target position; an edge's arguments reach
    // its parameters when it is first taken and, after that, each time one
    // of them changes (not each time the block's terminator is looked at).
    let mut pairs: Vec<(usize, User)> = Vec::new();
    let mut first_edge = Vec::with_capacity(function.blocks.len());
    let mut edges = 0_u32;
    for (index, block) in function.blocks.iter().enumerate() {
        let id = BlockId(u32::try_from(index).unwrap_or(u32::MAX));
        for &inst in &block.insts {
            if let Some(i) = function.inst(inst) {
                pairs.extend(
                    i.op.operands()
                        .into_iter()
                        .map(|operand| (operand.0 as usize, User::Inst(inst, id))),
                );
            }
        }
        match &block.terminator {
            Terminator::Branch { condition, .. } => {
                pairs.push((condition.0 as usize, User::Terminator(id)));
            }
            Terminator::IndirectJump { address, .. } => {
                pairs.push((address.0 as usize, User::Terminator(id)));
            }
            Terminator::Jump(_)
            | Terminator::Invoke { .. }
            | Terminator::Return { .. }
            | Terminator::Leave { .. }
            | Terminator::Trap(_)
            | Terminator::Stop
            | Terminator::Open => {}
        }
        first_edge.push(edges);
        for target in block.terminator.targets() {
            let parameters = function
                .block(target.block)
                .map_or(&[][..], |b| b.parameters.as_slice());
            pairs.extend(parameters.iter().zip(&target.arguments).map(
                |(&parameter, &argument)| (argument.0 as usize, User::Argument(edges, parameter)),
            ));
            edges += 1;
        }
    }
    let users = Groups::new(function.values.len(), pairs.iter().copied());
    drop(pairs);
    let mut p = Propagation {
        function,
        memory,
        values: vec![Known::Unknown; function.values.len()],
        bits: Vec::new(),
        reachable: vec![false; function.blocks.len()],
        first_edge,
        taken: vec![false; edges as usize],
        blocks: Vec::new(),
        changed: Vec::new(),
    };
    // The function's inputs vary.
    if let Some(entry) = function.blocks.first() {
        for &parameter in &entry.parameters {
            p.set(parameter, Known::Varies);
        }
    }
    if let Some(entry) = p.reachable.first_mut() {
        *entry = true;
        p.blocks.push(BlockId(0));
    }
    loop {
        if let Some(block) = p.blocks.pop() {
            p.visit(block);
        } else if let Some(value) = p.changed.pop() {
            for &user in users.get(value.0 as usize) {
                match user {
                    User::Inst(inst, block) if p.is_reachable(block) => p.evaluate(inst),
                    User::Terminator(block) if p.is_reachable(block) => p.terminator(block),
                    User::Argument(edge, parameter) if p.is_taken(edge) => {
                        let lattice = p.get(value);
                        p.set(parameter, lattice);
                    }
                    User::Inst(..) | User::Terminator(_) | User::Argument(..) => {}
                }
            }
        } else {
            break;
        }
    }
    Constants {
        values: p.values,
        bits: p.bits,
        reachable: p.reachable,
    }
}

struct Propagation<'a> {
    function: &'a Function,
    memory: &'a dyn ReadOnly,
    values: Vec<Known>,
    /// The constants found ([`Known::Constant`]).
    bits: Vec<Bits>,
    reachable: Vec<bool>,
    /// The number of each block's first edge (its targets in order).
    first_edge: Vec<u32>,
    /// Whether each edge has been taken.
    taken: Vec<bool>,
    /// Blocks newly reachable, to visit.
    blocks: Vec<BlockId>,
    /// Values whose lattice changed, whose users need another look.
    changed: Vec<Value>,
}

impl Propagation<'_> {
    fn is_reachable(&self, block: BlockId) -> bool {
        self.reachable
            .get(block.0 as usize)
            .copied()
            .unwrap_or(false)
    }

    fn is_taken(&self, edge: u32) -> bool {
        self.taken.get(edge as usize).copied().unwrap_or(false)
    }

    fn get(&self, value: Value) -> Known {
        self.values
            .get(value.0 as usize)
            .copied()
            .unwrap_or(Known::Varies)
    }

    /// `value`'s constant, if it has one.
    fn constant(&self, value: Value) -> Option<&Bits> {
        match self.get(value) {
            Known::Constant(index) => self.bits.get(index as usize),
            Known::Unknown | Known::Varies => None,
        }
    }

    /// What is known of `value`, as a [`Lattice`].
    fn lattice(&self, value: Value) -> Lattice {
        match self.get(value) {
            Known::Unknown => Lattice::Unknown,
            Known::Constant(_) => self
                .constant(value)
                .map_or(Lattice::Varies, |&bits| Lattice::Constant(bits)),
            Known::Varies => Lattice::Varies,
        }
    }

    /// Lowers `value` to `known` (met with what it was).
    fn set(&mut self, value: Value, known: Known) {
        // The top: it lowers nothing.
        if known == Known::Unknown {
            return;
        }
        let Some(&slot) = self.values.get(value.0 as usize) else {
            return;
        };
        let lowered = match (slot, known) {
            // The bottom: nothing lowers it (and comparing constants costs).
            (Known::Varies, _) => return,
            (Known::Unknown, known) => known,
            (Known::Constant(a), Known::Constant(b))
                if a == b || self.bits.get(a as usize) == self.bits.get(b as usize) =>
            {
                return;
            }
            (Known::Constant(_), Known::Constant(_) | Known::Varies | Known::Unknown) => {
                Known::Varies
            }
        };
        if let Some(slot) = self.values.get_mut(value.0 as usize) {
            *slot = lowered;
        }
        self.changed.push(value);
    }

    /// Lowers `value` to `lattice` (met with what it was).
    fn set_lattice(&mut self, value: Value, lattice: Lattice) {
        match lattice {
            Lattice::Unknown => {}
            Lattice::Varies => self.set(value, Known::Varies),
            Lattice::Constant(bits) => match self.get(value) {
                Known::Varies => {}
                Known::Constant(_) if self.constant(value) == Some(&bits) => {}
                Known::Constant(_) => self.set(value, Known::Varies),
                Known::Unknown => {
                    let index = u32::try_from(self.bits.len()).unwrap_or(u32::MAX);
                    self.bits.push(bits);
                    self.set(value, Known::Constant(index));
                }
            },
        }
    }

    fn visit(&mut self, block: BlockId) {
        let Some(b) = self.function.block(block) else {
            return;
        };
        for &inst in &b.insts {
            self.evaluate(inst);
        }
        self.terminator(block);
    }

    /// Takes edge `edge`, to `target`, if not taken before: marks its block
    /// reachable and passes the arguments to its parameters (later changes
    /// to them pass on as they come).
    fn take(&mut self, edge: u32, target: &Target) {
        match self.taken.get_mut(edge as usize) {
            Some(taken) if !*taken => *taken = true,
            Some(_) | None => return,
        }
        let to = target.block;
        let parameters = self
            .function
            .block(to)
            .map_or(&[][..], |b| b.parameters.as_slice());
        for (&parameter, &argument) in parameters.iter().zip(&target.arguments) {
            let lattice = self.get(argument);
            self.set(parameter, lattice);
        }
        if let Some(reached) = self.reachable.get_mut(to.0 as usize)
            && !*reached
        {
            *reached = true;
            self.blocks.push(to);
        }
    }

    fn terminator(&mut self, block: BlockId) {
        let function = self.function;
        let Some(b) = function.block(block) else {
            return;
        };
        let first = self.first_edge.get(block.0 as usize).copied().unwrap_or(0);
        match &b.terminator {
            Terminator::Jump(target) => self.take(first, target),
            Terminator::Branch {
                condition,
                then,
                otherwise,
            } => match self.get(*condition) {
                Known::Constant(_) => {
                    if self
                        .constant(*condition)
                        .is_some_and(|bits| bits.low_u64() != 0)
                    {
                        self.take(first, then);
                    } else {
                        self.take(first + 1, otherwise);
                    }
                }
                Known::Varies => {
                    self.take(first, then);
                    self.take(first + 1, otherwise);
                }
                Known::Unknown => {}
            },
            // The callee may return or throw.
            Terminator::Invoke { normal, unwind } => {
                self.take(first, normal);
                self.take(first + 1, unwind);
            }
            Terminator::IndirectJump { address, targets } => {
                let lattice = self.lattice(*address);
                for (edge, target) in (first..).zip(targets) {
                    let taken = match lattice {
                        Lattice::Constant(bits) => function
                            .block(target.block)
                            .is_some_and(|t| t.address == bits.low_u64()),
                        Lattice::Varies => true,
                        Lattice::Unknown => false,
                    };
                    if taken {
                        self.take(edge, target);
                    }
                }
            }
            Terminator::Return { .. }
            | Terminator::Leave { .. }
            | Terminator::Trap(_)
            | Terminator::Stop
            | Terminator::Open => {}
        }
    }

    fn evaluate(&mut self, inst: InstId) {
        let Some(i) = self.function.inst(inst) else {
            return;
        };
        let result = match &i.op {
            Op::Intrinsic { .. }
            | Op::Call { .. }
            | Op::SystemCall { .. }
            | Op::Store { .. }
            | Op::Landing { .. } => {
                // Values the processor, a callee, the system or the
                // unwinder supply.
                for &value in &i.results {
                    self.set(value, Known::Varies);
                }
                return;
            }
            Op::Undefined(..) => Lattice::Varies,
            Op::Const(bits) => Lattice::Constant(*bits),
            Op::Load { address, bytes, .. } => match self.get(*address) {
                Known::Constant(_) => self
                    .constant(*address)
                    .and_then(|bits| self.memory.read(bits.low_u64(), *bytes))
                    .map_or(Lattice::Varies, Lattice::Constant),
                Known::Unknown => Lattice::Unknown,
                Known::Varies => Lattice::Varies,
            },
            op @ (Op::Unary(..)
            | Op::Binary(..)
            | Op::Flag(..)
            | Op::Extract { .. }
            | Op::Concat { .. }
            | Op::Extend { .. }
            | Op::Select { .. }
            | Op::Lanes { .. }
            | Op::Float { .. }) => self.pure(op),
        };
        if let Some(&value) = i.results.first() {
            let memory = self.function.ty(value) == Some(Type::Memory);
            self.set_lattice(value, if memory { Lattice::Varies } else { result });
        }
    }

    /// A pure operation on what is known of its operands.
    fn pure(&self, op: &Op) -> Lattice {
        // A select on a known condition needs only that arm.
        if let Op::Select {
            condition,
            then,
            otherwise,
        } = op
        {
            return match self.get(*condition) {
                Known::Constant(_) => {
                    if self
                        .constant(*condition)
                        .is_some_and(|bits| bits.low_u64() != 0)
                    {
                        self.lattice(*then)
                    } else {
                        self.lattice(*otherwise)
                    }
                }
                Known::Varies => self.lattice(*then).meet(self.lattice(*otherwise)),
                Known::Unknown => Lattice::Unknown,
            };
        }
        if let Op::Binary(binary @ (Binary::And | Binary::Or), a, b) = op {
            for side in [*a, *b] {
                if let Some(bits) = self.constant(side)
                    && absorbs(*binary, bits)
                {
                    return Lattice::Constant(*bits);
                }
            }
        }
        if let Some(bits) = self.idiom(op) {
            return Lattice::Constant(bits);
        }
        // At most four operands (a float operation's rounding and three).
        let mut operands = [Bitvalue::defined(Bits::zero(1)); 4];
        let mut count = 0;
        for operand in op.operands() {
            match self.get(operand) {
                Known::Constant(_) => {
                    let (Some(slot), Some(&bits)) =
                        (operands.get_mut(count), self.constant(operand))
                    else {
                        return Lattice::Varies;
                    };
                    *slot = Bitvalue::defined(bits);
                    count += 1;
                }
                Known::Varies => return Lattice::Varies,
                Known::Unknown => return Lattice::Unknown,
            }
        }
        evaluate(op, operands.get(..count).unwrap_or_default())
            .and_then(|value| value.known())
            .map_or(Lattice::Varies, Lattice::Constant)
    }

    /// A dependency-breaking idiom: an operation of a value with itself
    /// whose result is the same whatever the value (`xor eax, eax` and
    /// `sub eax, eax` are 0, `pcmpeqd xmm0, xmm0` and `vpcmpeqd ymm3,
    /// ymm3, ymm3` all ones, `pcmpgtb` 0), so it reads nothing: its
    /// constant.
    fn idiom(&self, op: &Op) -> Option<Bits> {
        let (binary, a, b, lanes) = if let Op::Binary(binary, a, b) = *op {
            (binary, a, b, None)
        } else if let Op::Lanes {
            lanes,
            op: LaneOp::Binary(binary),
            operands: [a, b, _],
        } = *op
        {
            (binary, a, b, Some(lanes))
        } else {
            return None;
        };
        let constant = matches!(
            binary,
            Binary::Xor
                | Binary::Sub
                | Binary::Eq
                | Binary::Ne
                | Binary::ULt
                | Binary::ULe
                | Binary::SLt
                | Binary::SLe
        );
        if !constant || !self.same(a, b, SAME_DEPTH) {
            return None;
        }
        let Some(Type::Bits(width)) = self.function.ty(a) else {
            return None;
        };
        // Any value gives the same: 0's.
        let zero = Bitvalue::defined(Bits::zero(width));
        let value = match lanes {
            Some(lanes) => interpret::lanes(LaneOp::Binary(binary), lanes, &[zero, zero]),
            None => interpret::binary(binary, zero, zero),
        };
        value.known()
    }

    /// Whether `a` and `b` are one value: the same, or each the result of
    /// the same pure operation of the same values (a register read twice:
    /// two extractions of its value), looking `depth` operations deep.
    fn same(&self, a: Value, b: Value, depth: u8) -> bool {
        if a == b {
            return true;
        }
        let function = self.function;
        let defining = |v: Value| match function.value(v)?.definition {
            Definition::Result { inst, index: 0 } => function.inst(inst).map(|i| &i.op),
            Definition::Result { .. } | Definition::Parameter { .. } => None,
        };
        let (Some(x), Some(y)) = (defining(a), defining(b)) else {
            return false;
        };
        let pure = matches!(
            x,
            Op::Unary(..)
                | Op::Binary(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Lanes { .. }
        );
        let (Some(depth), true) = (depth.checked_sub(1), pure) else {
            return false;
        };
        // `y` with `x`'s values is `x`: the same operation; then each pair
        // of values is one value.
        let mut xs = Vec::new();
        x.clone().map_values(&mut |v| {
            xs.push(v);
            v
        });
        let mut ys = Vec::new();
        let mut renamed = y.clone();
        renamed.map_values(&mut |v| {
            let at = xs.get(ys.len()).copied().unwrap_or(v);
            ys.push(v);
            at
        });
        renamed == *x
            && xs.len() == ys.len()
            && xs.iter().zip(&ys).all(|(&p, &q)| self.same(p, q, depth))
    }
}

/// How many operations deep [`Propagation::idiom`] looks for one value read
/// twice.
const SAME_DEPTH: u8 = 3;

/// The pure operation `op` of `operands` (its [`Op::operands`], in
/// order), by L0's own evaluation; `None` for an operation that is not
/// pure, or not of that many operands.
pub(crate) fn evaluate(op: &Op, operands: &[Bitvalue]) -> Option<Bitvalue> {
    Some(match (op, operands) {
        (Op::Unary(unary, _), [a]) => interpret::unary(*unary, *a),
        (Op::Binary(binary, ..), [a, b]) => interpret::binary(*binary, *a, *b),
        (Op::Flag(flag, ..), [a, b, c]) => interpret::flag(*flag, *a, *b, *c),
        (Op::Extract { offset, width, .. }, [a]) => interpret::extract(*a, *offset, *width),
        (Op::Concat { .. }, [high, low]) => interpret::concat(*high, *low),
        (Op::Extend { signed, width, .. }, [a]) => interpret::extend(*signed, *a, *width),
        (Op::Select { .. }, [condition, then, otherwise]) => {
            interpret::select(*condition, *then, *otherwise)
        }
        (Op::Lanes { lanes, op, .. }, values) => interpret::lanes(*op, *lanes, values),
        (
            Op::Float {
                op,
                format,
                lanes,
                output,
                ..
            },
            [rounding, values @ ..],
        ) => interpret::float(*op, *format, *lanes, *output, *rounding, values),
        _ => return None,
    })
}

/// Whether constant `bits` absorbs the other operand of `binary`: 0 for
/// `&`, all ones for `|`.
fn absorbs(binary: Binary, bits: &Bits) -> bool {
    match binary {
        Binary::And => bits.is_zero(),
        Binary::Or => *bits == Bits::ones(bits.width()),
        Binary::Xor
        | Binary::Add
        | Binary::Sub
        | Binary::Mul
        | Binary::UDiv
        | Binary::URem
        | Binary::SDiv
        | Binary::SRem
        | Binary::Shl
        | Binary::LShr
        | Binary::AShr
        | Binary::Rol
        | Binary::Ror
        | Binary::Eq
        | Binary::Ne
        | Binary::ULt
        | Binary::ULe
        | Binary::SLt
        | Binary::SLe => false,
    }
}

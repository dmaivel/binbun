//! A function's L1 in a compact byte form ([`Packed`]), for keeping many
//! functions between whole-program passes: about a tenth of the memory of
//! the [`Function`], read back into the same function on use.
//!
//! Numbers are LEB128, signed ones zigzagged. A value is written as its
//! distance from the last value an instruction or block defined (those of
//! an instruction's operands are a few back, its results the next ones);
//! an instruction's address as its distance from the one before, and the
//! addresses its unknowns name from its own; a block's instructions as
//! runs of consecutive ids. The writer ([`Writer`]) and the reader
//! ([`Reader`]) are also what the analyses kept with a function pack
//! themselves with.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use binbun_semantics::bits::Bits;
use binbun_semantics::ir::{
    Binary, Flag, FloatOp, FloatOutput, Format, IntrinsicId, LaneOp, RegisterId, SiteId, Trap,
    Unary,
};

use crate::ir::{
    Block, BlockId, Definition, Function, Inst, InstId, Op, State, Target, Terminator, Type,
    Unknown, Value, ValueInfo,
};
use crate::locations::Recording;

/// A [`Function`] packed ([`Packed::new`]), to unpack once needed
/// ([`Packed::unpack`]). What the builder recorded of the registers, if
/// it did, is kept as it is.
#[derive(Clone, Debug, Default)]
pub struct Packed {
    bytes: Box<[u8]>,
    recording: Option<Box<Recording>>,
}

impl Packed {
    /// `function` packed.
    pub fn new(function: Function) -> Self {
        let Function {
            entry,
            blocks,
            insts,
            values,
            held,
            recording,
            passive,
            reads,
        } = function;
        // About what it takes: few reallocations.
        let mut out = Writer {
            bytes: Vec::with_capacity(
                insts.len() * 12 + values.len() * 3 + blocks.len() * 16 + held.len() * 3 + 16,
            ),
            ..Writer::default()
        };
        out.u(entry);
        out.registers(&passive);
        out.registers(&reads);
        out.count(insts.len());
        for inst in &insts {
            out.inst(inst);
        }
        out.count(blocks.len());
        for (at, block) in blocks.iter().enumerate() {
            out.block(at, block);
        }
        out.count(values.len());
        for info in &values {
            out.ty(info.ty);
        }
        // The definitions, unless they are where the instructions and
        // blocks define them (as they are once built).
        let derived = definitions(&insts, &blocks, values.len());
        let same = values
            .iter()
            .zip(&derived)
            .all(|(info, &definition)| Some(info.definition) == definition);
        out.bool(same);
        if !same {
            let (mut block, mut inst) = (0, 0);
            for info in &values {
                match info.definition {
                    Definition::Parameter { block: at, index } => {
                        out.u(u64::from(index) << 1);
                        out.s(i64::from(at.0) - block);
                        block = i64::from(at.0);
                    }
                    Definition::Result { inst: at, index } => {
                        out.u((u64::from(index) << 1) | 1);
                        out.s(i64::from(at.0) - inst);
                        inst = i64::from(at.0);
                    }
                }
            }
        }
        out.count(held.len());
        let mut last = 0;
        for (&value, &register) in &held {
            out.u(u64::from(value.0 - last));
            out.u(u64::from(register.0));
            last = value.0;
        }
        Self {
            bytes: out.bytes.into_boxed_slice(),
            recording,
        }
    }

    /// The function it packs: `None` only if its bytes are not a packed
    /// function's (they always are).
    pub fn unpack(&self) -> Option<Function> {
        let mut from = Reader::new(&self.bytes);
        let entry = from.u()?;
        let passive = from.registers()?;
        let reads = from.registers()?;
        let count = from.count()?;
        let mut insts = Vec::with_capacity(count);
        for _ in 0..count {
            insts.push(from.inst()?);
        }
        let count = from.count()?;
        let mut blocks = Vec::with_capacity(count);
        for at in 0..count {
            blocks.push(from.block(at)?);
        }
        let count = from.count()?;
        let mut types = Vec::with_capacity(count);
        for _ in 0..count {
            types.push(from.ty()?);
        }
        let values = if from.bool()? {
            let derived = definitions(&insts, &blocks, count);
            types
                .into_iter()
                .zip(derived)
                .map(|(ty, definition)| {
                    Some(ValueInfo {
                        ty,
                        definition: definition?,
                    })
                })
                .collect::<Option<Vec<_>>>()?
        } else {
            let (mut block, mut inst) = (0, 0);
            let mut values = Vec::with_capacity(count);
            for ty in types {
                let kind = from.u()?;
                let index = u32::try_from(kind >> 1).ok()?;
                let definition = if kind & 1 == 0 {
                    block = from.next(block)?;
                    Definition::Parameter {
                        block: BlockId(block),
                        index,
                    }
                } else {
                    inst = from.next(inst)?;
                    Definition::Result {
                        inst: InstId(inst),
                        index,
                    }
                };
                values.push(ValueInfo { ty, definition });
            }
            values
        };
        let count = from.count()?;
        let mut sorted = Vec::with_capacity(count);
        let mut last = 0u32;
        for _ in 0..count {
            last = last.checked_add(from.u32()?)?;
            sorted.push((Value(last), RegisterId(from.u16()?)));
        }
        // In order: built at once, not entry by entry.
        let held: BTreeMap<Value, RegisterId> = sorted.into_iter().collect();
        Some(Function {
            entry,
            blocks,
            insts,
            values,
            held,
            recording: self.recording.clone(),
            passive,
            reads,
        })
    }

    /// How many bytes it takes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether it takes no bytes (it never does).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// The definition of each of `count` values where `insts` and `blocks`
/// define them: `None` for a value neither defines, or more than one.
fn definitions(insts: &[Inst], blocks: &[Block], count: usize) -> Vec<Option<Definition>> {
    let mut definitions = vec![None; count];
    let mut twice = false;
    let mut define = |value: Value, definition| {
        if let Some(slot) = definitions.get_mut(value.0 as usize) {
            twice |= slot.replace(definition).is_some();
        }
    };
    for (at, inst) in (0u32..).zip(insts) {
        for (index, &value) in (0u32..).zip(&inst.results) {
            define(
                value,
                Definition::Result {
                    inst: InstId(at),
                    index,
                },
            );
        }
    }
    for (at, block) in (0u32..).zip(blocks) {
        for (index, &value) in (0u32..).zip(&block.parameters) {
            define(
                value,
                Definition::Parameter {
                    block: BlockId(at),
                    index,
                },
            );
        }
    }
    if twice {
        definitions.fill(None);
    }
    definitions
}

/// Writes numbers and an L1 function's parts as [`Packed`] does.
#[derive(Debug, Default)]
pub struct Writer {
    /// What is written.
    pub bytes: Vec<u8>,
    /// The last value an instruction or block defined.
    value: u32,
    /// The address of the last instruction written.
    address: u64,
}

impl Writer {
    /// `number`, LEB128.
    #[inline]
    pub fn u(&mut self, mut number: u64) {
        if number < 0x80 {
            self.bytes.push(u8::try_from(number).unwrap_or_default());
            return;
        }
        while number >= 0x80 {
            self.bytes
                .push(u8::try_from(number & 0x7f).unwrap_or_default() | 0x80);
            number >>= 7;
        }
        self.bytes.push(u8::try_from(number).unwrap_or_default());
    }

    /// `number`, zigzagged.
    #[inline]
    pub fn s(&mut self, number: i64) {
        self.u(((number << 1) ^ (number >> 63)).cast_unsigned());
    }

    /// `flag`.
    pub fn bool(&mut self, flag: bool) {
        self.bytes.push(u8::from(flag));
    }

    /// A length (of what follows).
    pub fn count(&mut self, len: usize) {
        self.u(len as u64);
    }

    /// `option`, 0 for none.
    fn option(&mut self, option: Option<u64>) {
        self.u(option.map_or(0, |number| number + 1));
    }

    /// Value `value`, from the last defined.
    #[inline]
    pub fn value(&mut self, value: Value) {
        self.s(i64::from(value.0) - i64::from(self.value));
    }

    /// `values`, the next ones defined.
    fn defined(&mut self, values: &[Value]) {
        self.count(values.len());
        for &value in values {
            self.s(i64::from(value.0) - i64::from(self.value) - 1);
            self.value = value.0;
        }
    }

    /// `values`, used.
    pub fn values(&mut self, values: &[Value]) {
        self.count(values.len());
        for &value in values {
            self.value(value);
        }
    }

    /// `registers`.
    fn registers(&mut self, registers: &[RegisterId]) {
        self.count(registers.len());
        for register in registers {
            self.u(u64::from(register.0));
        }
    }

    /// `bits`.
    pub fn bits(&mut self, bits: &Bits) {
        let width = bits.width();
        self.u(u64::from(width));
        if width <= 64 {
            self.u(bits.low_u64());
        } else {
            self.bytes.extend(bits.to_le_bytes());
        }
    }

    /// Type `ty`.
    fn ty(&mut self, ty: Type) {
        self.u(match ty {
            Type::Memory => 0,
            Type::Bits(width) => u64::from(width) + 1,
        });
    }

    /// An address, from the instruction's.
    fn address(&mut self, address: u64) {
        self.s(address.wrapping_sub(self.address).cast_signed());
    }

    /// `inst`.
    fn inst(&mut self, inst: &Inst) {
        self.address(inst.address);
        self.address = inst.address;
        self.op(&inst.op);
        self.defined(&inst.results);
    }

    /// `op`.
    #[expect(clippy::too_many_lines, reason = "one arm per operation")]
    fn op(&mut self, op: &Op) {
        match op {
            Op::Const(bits) => {
                self.u(0);
                self.bits(bits);
            }
            Op::Undefined(unknown, inputs) => {
                self.u(1);
                self.unknown(*unknown);
                self.values(inputs);
            }
            Op::Unary(unary, value) => {
                self.u(2);
                self.u(unary_code(*unary));
                self.value(*value);
            }
            Op::Binary(binary, left, right) => {
                self.u(3);
                self.u(binary_code(*binary));
                self.value(*left);
                self.value(*right);
            }
            Op::Flag(flag, a, b, c) => {
                self.u(4);
                self.u(flag_code(*flag));
                self.value(*a);
                self.value(*b);
                self.value(*c);
            }
            Op::Extract {
                value,
                offset,
                width,
            } => {
                self.u(5);
                self.value(*value);
                self.u(u64::from(*offset));
                self.u(u64::from(*width));
            }
            Op::Concat { high, low } => {
                self.u(6);
                self.value(*high);
                self.value(*low);
            }
            Op::Extend {
                signed,
                value,
                width,
            } => {
                self.u(7);
                self.bool(*signed);
                self.value(*value);
                self.u(u64::from(*width));
            }
            Op::Select {
                condition,
                then,
                otherwise,
            } => {
                self.u(8);
                self.value(*condition);
                self.value(*then);
                self.value(*otherwise);
            }
            Op::Lanes {
                lanes,
                op,
                operands,
            } => {
                self.u(9);
                self.u(u64::from(*lanes));
                self.lane_op(*op);
                self.values(operands);
            }
            Op::Float {
                op,
                format,
                lanes,
                output,
                rounding,
                operands,
            } => {
                self.u(10);
                self.float_op(*op);
                self.u(format_code(*format));
                self.u(u64::from(*lanes));
                self.bool(matches!(output, FloatOutput::Status));
                self.value(*rounding);
                self.values(operands);
            }
            Op::Load {
                memory,
                address,
                bytes,
                atomic,
            } => {
                self.u(11);
                self.value(*memory);
                self.value(*address);
                self.u(u64::from(*bytes));
                self.option(atomic.map(u64::from));
            }
            Op::Store {
                memory,
                address,
                value,
                atomic,
            } => {
                self.u(12);
                self.value(*memory);
                self.value(*address);
                self.value(*value);
                self.option(atomic.map(u64::from));
            }
            Op::Intrinsic {
                intrinsic,
                memory,
                inputs,
            } => {
                self.u(13);
                self.u(u64::from(intrinsic.0));
                self.value(*memory);
                self.values(inputs);
            }
            Op::Call {
                target,
                return_address,
                memory,
                registers,
                changes,
            } => {
                self.u(14);
                self.value(*target);
                self.value(*return_address);
                self.value(*memory);
                self.values(registers);
                self.registers(changes);
            }
            Op::SystemCall {
                memory,
                registers,
                changes,
            } => {
                self.u(15);
                self.value(*memory);
                self.values(registers);
                self.registers(changes);
            }
            Op::Landing { memory, receives } => {
                self.u(16);
                self.value(*memory);
                self.registers(receives);
            }
        }
    }

    /// `unknown`.
    fn unknown(&mut self, unknown: Unknown) {
        match unknown {
            Unknown::Architecture {
                address,
                register,
                site,
            } => {
                self.u(0);
                self.address(address);
                self.option(register.map(|register| u64::from(register.0)));
                self.option(site.map(|site| u64::from(site.0)));
            }
            Unknown::Parameter => self.u(1),
            Unknown::Call { address, register } => {
                self.u(2);
                self.address(address);
                self.u(u64::from(register.0));
            }
            Unknown::Landing => self.u(3),
            Unknown::Leftover => self.u(4),
            Unknown::Entry { register } => {
                self.u(5);
                self.option(register.map(|register| u64::from(register.0)));
            }
            Unknown::Unwritten => self.u(6),
            Unknown::Lowering => self.u(7),
        }
    }

    /// `op`.
    fn lane_op(&mut self, op: LaneOp) {
        match op {
            LaneOp::Unary(unary) => {
                self.u(0);
                self.u(unary_code(unary));
            }
            LaneOp::Binary(binary) => {
                self.u(1);
                self.u(binary_code(binary));
            }
            LaneOp::Extract { offset, width } => {
                self.u(2);
                self.u(u64::from(offset));
                self.u(u64::from(width));
            }
            LaneOp::Extend { signed, width } => {
                self.u(3);
                self.bool(signed);
                self.u(u64::from(width));
            }
            LaneOp::Select => self.u(4),
        }
    }

    /// `op`.
    fn float_op(&mut self, op: FloatOp) {
        match op {
            FloatOp::Add => self.u(0),
            FloatOp::Sub => self.u(1),
            FloatOp::Mul => self.u(2),
            FloatOp::Div => self.u(3),
            FloatOp::Sqrt => self.u(4),
            FloatOp::MulAdd => self.u(5),
            FloatOp::RoundToIntegral => self.u(6),
            FloatOp::Compare { signaling } => {
                self.u(7);
                self.bool(signaling);
            }
            FloatOp::Convert(format) => {
                self.u(8);
                self.u(format_code(format));
            }
            FloatOp::FromInt { signed } => {
                self.u(9);
                self.bool(signed);
            }
            FloatOp::ToInt { signed, width } => {
                self.u(10);
                self.bool(signed);
                self.u(u64::from(width));
            }
        }
    }

    /// Block `block`, number `at`.
    fn block(&mut self, at: usize, block: &Block) {
        let Block {
            address,
            end,
            parameters,
            insts,
            terminator,
        } = block;
        self.address(*address);
        self.address = *address;
        self.address(*end);
        self.address = *end;
        self.defined(parameters);
        // Runs of consecutive instructions.
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for inst in insts {
            match runs.last_mut() {
                Some((start, len)) if start.checked_add(*len) == Some(inst.0) => *len += 1,
                _ => runs.push((inst.0, 1)),
            }
        }
        self.count(runs.len());
        for (start, len) in runs {
            self.u(u64::from(start));
            self.u(u64::from(len));
        }
        self.terminator(at, terminator);
    }

    /// `target`, of block number `at`.
    fn target(&mut self, at: usize, target: &Target) {
        self.s(i64::from(target.block.0) - i64::try_from(at).unwrap_or(i64::MAX));
        self.values(&target.arguments);
    }

    /// `state`.
    fn state(&mut self, state: &State) {
        self.values(&state.registers);
        self.value(state.memory);
    }

    /// `terminator`, of block number `at`.
    fn terminator(&mut self, at: usize, terminator: &Terminator) {
        match terminator {
            Terminator::Jump(target) => {
                self.u(0);
                self.target(at, target);
            }
            Terminator::Branch {
                condition,
                then,
                otherwise,
            } => {
                self.u(1);
                self.value(*condition);
                self.target(at, then);
                self.target(at, otherwise);
            }
            Terminator::IndirectJump { address, targets } => {
                self.u(2);
                self.value(*address);
                self.count(targets.len());
                for target in targets {
                    self.target(at, target);
                }
            }
            Terminator::Return { address, state } => {
                self.u(3);
                self.value(*address);
                self.state(state);
            }
            Terminator::Leave {
                address,
                state,
                returns,
            } => {
                self.u(4);
                self.value(*address);
                self.state(state);
                self.bool(*returns);
            }
            Terminator::Trap(trap) => {
                self.u(5);
                self.u(match trap {
                    Trap::Divide => 0,
                    Trap::InvalidInstruction => 1,
                    Trap::Breakpoint => 2,
                    Trap::Protection => 3,
                    Trap::Stack => 4,
                    Trap::FloatingPoint => 5,
                    Trap::Authentication => 6,
                    Trap::Alignment => 7,
                    Trap::Interrupt(vector) => 8 + u64::from(*vector),
                });
            }
            Terminator::Stop => self.u(6),
            Terminator::Invoke { normal, unwind } => {
                self.u(7);
                self.target(at, normal);
                self.target(at, unwind);
            }
            Terminator::Open => self.u(8),
        }
    }
}

/// Reads what a [`Writer`] wrote, in the same order; `None` past the end
/// or where the bytes are not what it writes.
#[derive(Debug)]
pub struct Reader<'b> {
    bytes: &'b [u8],
    /// The last value an instruction or block defined.
    value: u32,
    /// The address of the last instruction read.
    address: u64,
}

impl<'b> Reader<'b> {
    /// A reader of `bytes`, from the start.
    pub fn new(bytes: &'b [u8]) -> Self {
        Self {
            bytes,
            value: 0,
            address: 0,
        }
    }

    /// A number, LEB128.
    #[inline]
    pub fn u(&mut self) -> Option<u64> {
        let (&first, rest) = self.bytes.split_first()?;
        if first < 0x80 {
            self.bytes = rest;
            return Some(u64::from(first));
        }
        let mut number = 0u64;
        let mut shift = 0;
        loop {
            let (&byte, rest) = self.bytes.split_first()?;
            self.bytes = rest;
            number |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte < 0x80 {
                return Some(number);
            }
            shift += 7;
        }
    }

    /// A number, zigzagged.
    #[inline]
    pub fn s(&mut self) -> Option<i64> {
        let number = self.u()?;
        Some((number >> 1).cast_signed() ^ -(number & 1).cast_signed())
    }

    /// A `u32`.
    #[inline]
    pub fn u32(&mut self) -> Option<u32> {
        u32::try_from(self.u()?).ok()
    }

    /// A `u16`.
    #[inline]
    pub fn u16(&mut self) -> Option<u16> {
        u16::try_from(self.u()?).ok()
    }

    /// The next `len` bytes.
    pub fn bytes(&mut self, len: usize) -> Option<&'b [u8]> {
        let (bytes, rest) = self.bytes.split_at_checked(len)?;
        self.bytes = rest;
        Some(bytes)
    }

    /// A flag.
    pub fn bool(&mut self) -> Option<bool> {
        Some(self.u()? != 0)
    }

    /// A length: no more than the bytes left could hold.
    pub fn count(&mut self) -> Option<usize> {
        let len = usize::try_from(self.u()?).ok()?;
        (len <= self.bytes.len().saturating_mul(8)).then_some(len)
    }

    /// An option, 0 for none, of what `make` makes of the number.
    #[expect(
        clippy::option_option,
        reason = "none past the end, else the option read"
    )]
    fn option<T>(&mut self, make: impl FnOnce(u64) -> Option<T>) -> Option<Option<T>> {
        match self.u()?.checked_sub(1) {
            None => Some(None),
            Some(number) => make(number).map(Some),
        }
    }

    /// `last` and a distance from it.
    #[inline]
    fn next(&mut self, last: u32) -> Option<u32> {
        u32::try_from(i64::from(last).checked_add(self.s()?)?).ok()
    }

    /// A value, from the last defined.
    #[inline]
    pub fn value(&mut self) -> Option<Value> {
        self.next(self.value).map(Value)
    }

    /// Values, the next ones defined.
    fn defined(&mut self) -> Option<Vec<Value>> {
        let len = self.count()?;
        let mut values = Vec::with_capacity(len);
        for _ in 0..len {
            let value = self.next(self.value.checked_add(1)?)?;
            self.value = value;
            values.push(Value(value));
        }
        Some(values)
    }

    /// Values, used.
    pub fn values(&mut self) -> Option<Vec<Value>> {
        let len = self.count()?;
        let mut values = Vec::with_capacity(len);
        for _ in 0..len {
            values.push(self.value()?);
        }
        Some(values)
    }

    /// Three values, used.
    fn three(&mut self) -> Option<[Value; 3]> {
        let values = self.values()?;
        values.try_into().ok()
    }

    /// Registers.
    fn registers(&mut self) -> Option<Vec<RegisterId>> {
        let len = self.count()?;
        let mut registers = Vec::with_capacity(len);
        for _ in 0..len {
            registers.push(RegisterId(self.u16()?));
        }
        Some(registers)
    }

    /// An optional register.
    #[expect(
        clippy::option_option,
        reason = "none past the end, else the option read"
    )]
    fn register(&mut self) -> Option<Option<RegisterId>> {
        self.option(|register| u16::try_from(register).ok().map(RegisterId))
    }

    /// A constant.
    pub fn bits(&mut self) -> Option<Bits> {
        let width = self.u16()?;
        if width <= 64 {
            return Some(Bits::from_u64(width, self.u()?));
        }
        let len = usize::from(width).div_ceil(8);
        Some(Bits::from_le_bytes(width, self.bytes(len)?))
    }

    /// A type.
    fn ty(&mut self) -> Option<Type> {
        Some(match self.u16()? {
            0 => Type::Memory,
            width => Type::Bits(width - 1),
        })
    }

    /// An address, from the instruction's.
    fn address(&mut self) -> Option<u64> {
        Some(self.address.wrapping_add(self.s()?.cast_unsigned()))
    }

    /// An instruction.
    fn inst(&mut self) -> Option<Inst> {
        let address = self.address()?;
        self.address = address;
        let op = self.op()?;
        let results = self.defined()?;
        Some(Inst {
            op,
            results,
            address,
        })
    }

    /// An atomic group, if any.
    #[expect(
        clippy::option_option,
        reason = "none past the end, else the option read"
    )]
    fn atomic(&mut self) -> Option<Option<u32>> {
        self.option(|group| u32::try_from(group).ok())
    }

    /// An operation.
    fn op(&mut self) -> Option<Op> {
        Some(match self.u()? {
            0 => Op::Const(self.bits()?),
            1 => {
                let unknown = self.unknown()?;
                Op::Undefined(unknown, self.values()?)
            }
            2 => {
                let unary = unary_of(self.u()?)?;
                Op::Unary(unary, self.value()?)
            }
            3 => {
                let binary = binary_of(self.u()?)?;
                Op::Binary(binary, self.value()?, self.value()?)
            }
            4 => {
                let flag = flag_of(self.u()?)?;
                Op::Flag(flag, self.value()?, self.value()?, self.value()?)
            }
            5 => Op::Extract {
                value: self.value()?,
                offset: self.u16()?,
                width: self.u16()?,
            },
            6 => Op::Concat {
                high: self.value()?,
                low: self.value()?,
            },
            7 => Op::Extend {
                signed: self.bool()?,
                value: self.value()?,
                width: self.u16()?,
            },
            8 => Op::Select {
                condition: self.value()?,
                then: self.value()?,
                otherwise: self.value()?,
            },
            9 => Op::Lanes {
                lanes: self.u16()?,
                op: self.lane_op()?,
                operands: self.three()?,
            },
            10 => Op::Float {
                op: self.float_op()?,
                format: format_of(self.u()?)?,
                lanes: self.u16()?,
                output: if self.bool()? {
                    FloatOutput::Status
                } else {
                    FloatOutput::Value
                },
                rounding: self.value()?,
                operands: self.three()?,
            },
            11 => Op::Load {
                memory: self.value()?,
                address: self.value()?,
                bytes: self.u16()?,
                atomic: self.atomic()?,
            },
            12 => Op::Store {
                memory: self.value()?,
                address: self.value()?,
                value: self.value()?,
                atomic: self.atomic()?,
            },
            13 => Op::Intrinsic {
                intrinsic: IntrinsicId(self.u16()?),
                memory: self.value()?,
                inputs: self.values()?,
            },
            14 => Op::Call {
                target: self.value()?,
                return_address: self.value()?,
                memory: self.value()?,
                registers: self.values()?,
                changes: self.registers()?,
            },
            15 => Op::SystemCall {
                memory: self.value()?,
                registers: self.values()?,
                changes: self.registers()?,
            },
            16 => Op::Landing {
                memory: self.value()?,
                receives: self.registers()?,
            },
            _ => return None,
        })
    }

    /// An unknown.
    fn unknown(&mut self) -> Option<Unknown> {
        Some(match self.u()? {
            0 => Unknown::Architecture {
                address: self.address()?,
                register: self.register()?,
                site: self.option(|site| u16::try_from(site).ok().map(SiteId))?,
            },
            1 => Unknown::Parameter,
            2 => Unknown::Call {
                address: self.address()?,
                register: RegisterId(self.u16()?),
            },
            3 => Unknown::Landing,
            4 => Unknown::Leftover,
            5 => Unknown::Entry {
                register: self.register()?,
            },
            6 => Unknown::Unwritten,
            7 => Unknown::Lowering,
            _ => return None,
        })
    }

    /// A lane operation.
    fn lane_op(&mut self) -> Option<LaneOp> {
        Some(match self.u()? {
            0 => LaneOp::Unary(unary_of(self.u()?)?),
            1 => LaneOp::Binary(binary_of(self.u()?)?),
            2 => LaneOp::Extract {
                offset: self.u16()?,
                width: self.u16()?,
            },
            3 => LaneOp::Extend {
                signed: self.bool()?,
                width: self.u16()?,
            },
            4 => LaneOp::Select,
            _ => return None,
        })
    }

    /// A floating-point operation.
    fn float_op(&mut self) -> Option<FloatOp> {
        Some(match self.u()? {
            0 => FloatOp::Add,
            1 => FloatOp::Sub,
            2 => FloatOp::Mul,
            3 => FloatOp::Div,
            4 => FloatOp::Sqrt,
            5 => FloatOp::MulAdd,
            6 => FloatOp::RoundToIntegral,
            7 => FloatOp::Compare {
                signaling: self.bool()?,
            },
            8 => FloatOp::Convert(format_of(self.u()?)?),
            9 => FloatOp::FromInt {
                signed: self.bool()?,
            },
            10 => FloatOp::ToInt {
                signed: self.bool()?,
                width: self.u16()?,
            },
            _ => return None,
        })
    }

    /// Block number `at`.
    fn block(&mut self, at: usize) -> Option<Block> {
        let address = self.address()?;
        self.address = address;
        let end = self.address()?;
        self.address = end;
        let parameters = self.defined()?;
        let mut insts = Vec::new();
        for _ in 0..self.count()? {
            let start = self.u32()?;
            let len = self.u32()?;
            insts.extend((start..start.checked_add(len)?).map(InstId));
        }
        let terminator = self.terminator(at)?;
        Some(Block {
            address,
            end,
            parameters,
            insts,
            terminator,
        })
    }

    /// A jump of block number `at`.
    fn target(&mut self, at: usize) -> Option<Target> {
        let block = u32::try_from(i64::try_from(at).ok()?.checked_add(self.s()?)?).ok()?;
        Some(Target {
            block: BlockId(block),
            arguments: self.values()?,
        })
    }

    /// An exit's state.
    fn state(&mut self) -> Option<State> {
        Some(State {
            registers: self.values()?,
            memory: self.value()?,
        })
    }

    /// The terminator of block number `at`.
    fn terminator(&mut self, at: usize) -> Option<Terminator> {
        Some(match self.u()? {
            0 => Terminator::Jump(self.target(at)?),
            1 => Terminator::Branch {
                condition: self.value()?,
                then: self.target(at)?,
                otherwise: self.target(at)?,
            },
            2 => {
                let address = self.value()?;
                let len = self.count()?;
                let mut targets = Vec::with_capacity(len);
                for _ in 0..len {
                    targets.push(self.target(at)?);
                }
                Terminator::IndirectJump { address, targets }
            }
            3 => Terminator::Return {
                address: self.value()?,
                state: self.state()?,
            },
            4 => Terminator::Leave {
                address: self.value()?,
                state: self.state()?,
                returns: self.bool()?,
            },
            5 => Terminator::Trap(match self.u()? {
                0 => Trap::Divide,
                1 => Trap::InvalidInstruction,
                2 => Trap::Breakpoint,
                3 => Trap::Protection,
                4 => Trap::Stack,
                5 => Trap::FloatingPoint,
                6 => Trap::Authentication,
                7 => Trap::Alignment,
                vector => Trap::Interrupt(u8::try_from(vector.checked_sub(8)?).ok()?),
            }),
            6 => Terminator::Stop,
            7 => Terminator::Invoke {
                normal: self.target(at)?,
                unwind: self.target(at)?,
            },
            8 => Terminator::Open,
            _ => return None,
        })
    }
}

/// `unary`'s number.
fn unary_code(unary: Unary) -> u64 {
    match unary {
        Unary::Not => 0,
        Unary::Neg => 1,
        Unary::Popcount => 2,
        Unary::LeadingZeros => 3,
        Unary::TrailingZeros => 4,
        Unary::ByteSwap => 5,
        Unary::EvenParity8 => 6,
    }
}

/// The unary operation numbered `code`.
fn unary_of(code: u64) -> Option<Unary> {
    Some(match code {
        0 => Unary::Not,
        1 => Unary::Neg,
        2 => Unary::Popcount,
        3 => Unary::LeadingZeros,
        4 => Unary::TrailingZeros,
        5 => Unary::ByteSwap,
        6 => Unary::EvenParity8,
        _ => return None,
    })
}

/// The binary operations, by number.
const BINARY: [Binary; 21] = [
    Binary::Add,
    Binary::Sub,
    Binary::Mul,
    Binary::UDiv,
    Binary::URem,
    Binary::SDiv,
    Binary::SRem,
    Binary::And,
    Binary::Or,
    Binary::Xor,
    Binary::Shl,
    Binary::LShr,
    Binary::AShr,
    Binary::Rol,
    Binary::Ror,
    Binary::Eq,
    Binary::Ne,
    Binary::ULt,
    Binary::ULe,
    Binary::SLt,
    Binary::SLe,
];

/// `binary`'s number.
fn binary_code(binary: Binary) -> u64 {
    match binary {
        Binary::Add => 0,
        Binary::Sub => 1,
        Binary::Mul => 2,
        Binary::UDiv => 3,
        Binary::URem => 4,
        Binary::SDiv => 5,
        Binary::SRem => 6,
        Binary::And => 7,
        Binary::Or => 8,
        Binary::Xor => 9,
        Binary::Shl => 10,
        Binary::LShr => 11,
        Binary::AShr => 12,
        Binary::Rol => 13,
        Binary::Ror => 14,
        Binary::Eq => 15,
        Binary::Ne => 16,
        Binary::ULt => 17,
        Binary::ULe => 18,
        Binary::SLt => 19,
        Binary::SLe => 20,
    }
}

/// The binary operation numbered `code`.
fn binary_of(code: u64) -> Option<Binary> {
    BINARY.get(usize::try_from(code).ok()?).copied()
}

/// `flag`'s number.
fn flag_code(flag: Flag) -> u64 {
    match flag {
        Flag::AddCarry => 0,
        Flag::AddOverflow => 1,
        Flag::SubBorrow => 2,
        Flag::SubOverflow => 3,
        Flag::NibbleCarry => 4,
    }
}

/// The flag computation numbered `code`.
fn flag_of(code: u64) -> Option<Flag> {
    Some(match code {
        0 => Flag::AddCarry,
        1 => Flag::AddOverflow,
        2 => Flag::SubBorrow,
        3 => Flag::SubOverflow,
        4 => Flag::NibbleCarry,
        _ => return None,
    })
}

/// `format`'s number.
fn format_code(format: Format) -> u64 {
    match format {
        Format::Half => 0,
        Format::Single => 1,
        Format::Double => 2,
        Format::Extended => 3,
    }
}

/// The format numbered `code`.
fn format_of(code: u64) -> Option<Format> {
    Some(match code {
        0 => Format::Half,
        1 => Format::Single,
        2 => Format::Double,
        3 => Format::Extended,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A function with every operation, unknown and terminator, values
    /// far apart and constants of every size.
    #[expect(clippy::too_many_lines, reason = "one of each")]
    fn every_kind() -> Function {
        let v = Value;
        let r = RegisterId;
        let ops = [
            Op::Const(Bits::from_u64(32, 0xdead_beef)),
            Op::Const(Bits::from_u128(128, u128::MAX - 7)),
            Op::Const(Bits::ones(512)),
            Op::Undefined(
                Unknown::Architecture {
                    address: 0x40_1000,
                    register: Some(r(3)),
                    site: Some(SiteId(9)),
                },
                vec![v(1), v(70_000)],
            ),
            Op::Undefined(
                Unknown::Architecture {
                    address: 3,
                    register: None,
                    site: None,
                },
                vec![],
            ),
            Op::Undefined(Unknown::Parameter, vec![]),
            Op::Undefined(
                Unknown::Call {
                    address: u64::MAX,
                    register: r(0),
                },
                vec![],
            ),
            Op::Undefined(Unknown::Landing, vec![]),
            Op::Undefined(Unknown::Leftover, vec![]),
            Op::Undefined(Unknown::Entry { register: None }, vec![]),
            Op::Undefined(
                Unknown::Entry {
                    register: Some(r(7)),
                },
                vec![],
            ),
            Op::Undefined(Unknown::Unwritten, vec![]),
            Op::Undefined(Unknown::Lowering, vec![]),
            Op::Unary(Unary::EvenParity8, v(2)),
            Op::Binary(Binary::SLe, v(2), v(u32::MAX)),
            Op::Binary(Binary::Add, v(0), v(1)),
            Op::Flag(Flag::NibbleCarry, v(1), v(2), v(3)),
            Op::Extract {
                value: v(4),
                offset: 8,
                width: 8,
            },
            Op::Concat {
                high: v(5),
                low: v(6),
            },
            Op::Extend {
                signed: true,
                value: v(7),
                width: 64,
            },
            Op::Select {
                condition: v(8),
                then: v(9),
                otherwise: v(10),
            },
            Op::Lanes {
                lanes: 4,
                op: LaneOp::Extend {
                    signed: false,
                    width: 16,
                },
                operands: [v(1), v(1), v(1)],
            },
            Op::Lanes {
                lanes: 2,
                op: LaneOp::Binary(Binary::Rol),
                operands: [v(1), v(2), v(1)],
            },
            Op::Lanes {
                lanes: 8,
                op: LaneOp::Extract {
                    offset: 1,
                    width: 2,
                },
                operands: [v(1), v(1), v(1)],
            },
            Op::Lanes {
                lanes: 1,
                op: LaneOp::Unary(Unary::Neg),
                operands: [v(1), v(1), v(1)],
            },
            Op::Lanes {
                lanes: 1,
                op: LaneOp::Select,
                operands: [v(1), v(2), v(3)],
            },
            Op::Float {
                op: FloatOp::ToInt {
                    signed: true,
                    width: 32,
                },
                format: Format::Extended,
                lanes: 1,
                output: FloatOutput::Status,
                rounding: v(11),
                operands: [v(1), v(1), v(1)],
            },
            Op::Float {
                op: FloatOp::Convert(Format::Half),
                format: Format::Double,
                lanes: 2,
                output: FloatOutput::Value,
                rounding: v(11),
                operands: [v(1), v(1), v(1)],
            },
            Op::Float {
                op: FloatOp::Compare { signaling: true },
                format: Format::Single,
                lanes: 1,
                output: FloatOutput::Value,
                rounding: v(11),
                operands: [v(1), v(2), v(1)],
            },
            Op::Float {
                op: FloatOp::FromInt { signed: false },
                format: Format::Single,
                lanes: 1,
                output: FloatOutput::Value,
                rounding: v(11),
                operands: [v(1), v(1), v(1)],
            },
            Op::Load {
                memory: v(12),
                address: v(13),
                bytes: 8,
                atomic: Some(0),
            },
            Op::Store {
                memory: v(12),
                address: v(13),
                value: v(14),
                atomic: None,
            },
            Op::Intrinsic {
                intrinsic: IntrinsicId(300),
                memory: v(12),
                inputs: vec![v(15), v(16)],
            },
            Op::Call {
                target: v(17),
                return_address: v(18),
                memory: v(12),
                registers: (0..20).map(Value).collect(),
                changes: vec![r(0), r(2)],
            },
            Op::SystemCall {
                memory: v(12),
                registers: vec![v(3), v(1)],
                changes: vec![r(0)],
            },
            Op::Landing {
                memory: v(12),
                receives: vec![r(0), r(1)],
            },
        ];
        let mut next = 0;
        let insts: Vec<Inst> = ops
            .into_iter()
            .enumerate()
            .map(|(at, op)| {
                let results = (0..at % 3).map(|_| {
                    next += 1;
                    v(next - 1)
                });
                Inst {
                    results: results.collect(),
                    op,
                    address: 0x40_0000 + (at as u64 * 7) % 40,
                }
            })
            .collect();
        let state = State {
            registers: vec![v(1), v(9), v(4)],
            memory: v(12),
        };
        let target = |block, arguments: &[u32]| Target {
            block: BlockId(block),
            arguments: arguments.iter().copied().map(Value).collect(),
        };
        let terminators = [
            Terminator::Jump(target(1, &[1, 2])),
            Terminator::Branch {
                condition: v(8),
                then: target(0, &[]),
                otherwise: target(9, &[3]),
            },
            Terminator::IndirectJump {
                address: v(2),
                targets: vec![target(2, &[]), target(3, &[4])],
            },
            Terminator::IndirectJump {
                address: v(2),
                targets: vec![],
            },
            Terminator::Return {
                address: v(18),
                state: state.clone(),
            },
            Terminator::Leave {
                address: v(17),
                state,
                returns: true,
            },
            Terminator::Trap(Trap::Alignment),
            Terminator::Trap(Trap::Interrupt(0x29)),
            Terminator::Stop,
            Terminator::Invoke {
                normal: target(4, &[]),
                unwind: target(5, &[6]),
            },
            Terminator::Open,
        ];
        let blocks: Vec<Block> = terminators
            .into_iter()
            .enumerate()
            .map(|(at, terminator)| Block {
                address: 0x40_0000 + at as u64 * 3,
                end: 0x40_0001 + at as u64 * 3,
                parameters: (0..at % 2)
                    .map(|_| {
                        next += 1;
                        v(next - 1)
                    })
                    .collect(),
                insts: [at, at + 1, at + 3, 30, 2]
                    .into_iter()
                    .map(|id| InstId(u32::try_from(id).unwrap_or_default()))
                    .collect(),
                terminator,
            })
            .collect();
        let values = (0..next)
            .map(|at| ValueInfo {
                ty: if at % 5 == 0 {
                    Type::Memory
                } else {
                    Type::Bits(u16::try_from(at).unwrap_or(1))
                },
                definition: Definition::Parameter {
                    block: BlockId(0),
                    index: 0,
                },
            })
            .collect();
        let mut function = Function {
            entry: 0x40_0000,
            blocks,
            insts,
            values,
            held: [(v(0), r(4)), (v(3), r(0)), (v(70_000), r(9))].into(),
            recording: None,
            passive: vec![r(5), r(6)],
            reads: vec![r(0), r(1), r(2)],
        };
        let mut values = core::mem::take(&mut function.values);
        let mut place = |value: Value, definition| {
            if let Some(info) = values.get_mut(value.0 as usize) {
                info.definition = definition;
            }
        };
        for (at, inst) in (0..).zip(&function.insts) {
            for (index, &value) in (0..).zip(&inst.results) {
                place(
                    value,
                    Definition::Result {
                        inst: InstId(at),
                        index,
                    },
                );
            }
        }
        for (at, block) in (0..).zip(&function.blocks) {
            for (index, &value) in (0..).zip(&block.parameters) {
                place(
                    value,
                    Definition::Parameter {
                        block: BlockId(at),
                        index,
                    },
                );
            }
        }
        function.values = values;
        function
    }

    #[test]
    fn a_packed_function_unpacks_to_itself() {
        let function = every_kind();
        let packed = Packed::new(function.clone());
        assert_eq!(packed.unpack(), Some(function));
    }

    #[test]
    fn a_function_whose_values_are_defined_elsewhere_unpacks_to_itself() {
        let mut function = every_kind();
        let (first, last) = (function.values[0], function.values[9]);
        function.values[0] = last;
        function.values[9] = first;
        function.values.push(first);
        assert_eq!(Packed::new(function.clone()).unpack(), Some(function));
    }

    #[test]
    fn an_empty_function_unpacks_to_itself() {
        assert_eq!(
            Packed::new(Function::default()).unpack(),
            Some(Function::default())
        );
    }
}

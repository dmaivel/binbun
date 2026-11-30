//! Call frames of a stopped thread, on x86-64: frame 0 from its registers,
//! each caller from its module's call frame information (`.eh_frame`, then
//! `.debug_frame`, read with `gimli`), else from the stack pointer and the
//! save slots an analysis knows at a pc of the main image
//! ([`StackOffsets`]), else from the frame-pointer chain. Each frame says
//! how it was found ([`How`]).
//!
//! Each next frame's pc is the return address of the one before; its rules
//! (the call frame information's and the analysis's) are looked up at that
//! address less one, the call instruction (a call that does not return
//! has a return address that is no instruction of its function; one
//! whose callee pops arguments moves the stack pointer across it), unless
//! the frame before is a signal trampoline's (its caller was interrupted,
//! not calling). Unwinding stops at a frame no rule unwinds,
//! at a return address of 0 or none (the outermost frame, whose CFI makes
//! the return address undefined), at a CFA or stack pointer that does not
//! grow, or at the limit; nothing is guessed by scanning the stack.
//!
//! Each frame carries its registers as recovered ([`FrameRegisters`]):
//! frame 0's are the thread's; a caller's are those at its call, as the
//! rule that unwound its callee gives them (the call frame information's
//! rules, those registers it does not mention that callees keep being
//! unchanged; the analysis's save slots; the frame pointer's saved `rbp`)
//! with the stack pointer and the pc. The registers a call may change
//! (System V: `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`–`r11`, and the
//! vector registers, which the unwinder does not follow) are unavailable
//! in a caller, and so is a register callees keep that no rule or save
//! slot recovers: none is taken unchanged from the callee.
//!
//! Modules are the main image (the launch's program, its file read from
//! the path the launch gave) and the libraries by the paths the dynamic
//! linker's list names (gdbserver on this machine: the same files). Each
//! file is read once per target, its frame description entries indexed
//! then; a file that does not read (the vDSO, which has none) gives no
//! rules, and its frames go by the fallbacks.

use std::collections::HashMap;
use std::sync::Arc;

use binbun_semantics::core::Memory;
use gdb_remote::Request;
use gdb_remote::request::ThreadOp;
use gdb_remote::thread::{Id, ThreadId};
use gimli::{
    BaseAddresses, CfaRule, CieOrFde, DebugFrame, EhFrame, Encoding, EndianSlice, EvaluationResult,
    Expression, Location, Piece, Reader, Register, RegisterRule, RunTimeEndian, UnwindContext,
    UnwindSection, Value,
};
use object::{Object, ObjectSection, ObjectSegment};

use crate::Error;
use crate::registers::RegisterCache;
use crate::target::Target;

type Result<T, E = Error> = std::result::Result<T, E>;

/// What the stack pointer is known as at an instruction
/// ([`StackOffsets::stack_pointer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Base {
    /// The stack pointer at the function's entry plus this offset (the
    /// return address is at the entry stack pointer).
    Entry(i64),
    /// Not known itself: the register of DWARF number `register` (the
    /// frame pointer, of a frame sized at run time) holds the entry stack
    /// pointer plus `offset`.
    Register {
        /// The register's DWARF number.
        register: u16,
        /// Its value's offset from the entry stack pointer.
        offset: i64,
    },
}

/// What an analysis knows of the stack pointer and the save slots in the
/// main image, at static addresses. A caller's frame asks at its call
/// instruction (an address inside it: its return address less one), frame
/// 0 at its pc.
pub trait StackOffsets {
    /// The stack pointer on arrival at the instruction containing `pc`
    /// (before it runs), if the analysis knows it.
    fn stack_pointer(&self, pc: u64) -> Option<Base>;
    /// The save slots holding the caller's value of a register callees
    /// keep on arrival at the instruction containing `pc`: each register's
    /// DWARF number, with the slot's offset from the entry stack pointer.
    fn save_slots(&self, pc: u64) -> Vec<(u16, i64)>;
}

/// A call frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Its live pc: the thread's for frame 0, a return address after.
    pub pc: u64,
    /// Its canonical frame address (the stack pointer in its caller before
    /// the call), by the rule that unwound it; where none did, its stack
    /// pointer.
    pub cfa: u64,
    /// Where it returns to: none at the outermost frame, or where no rule
    /// unwinds it.
    pub return_address: Option<u64>,
    /// The path of the module its pc is in (the main image's is the
    /// launch's program), if it is in one whose file was read.
    pub module: Option<String>,
    /// How it was found.
    pub how: How,
    /// Its registers, as recovered (see [the module](self)).
    pub registers: FrameRegisters,
}

/// A frame's registers as the unwinder recovered them, by their DWARF
/// numbers on x86-64 ([`NAMES`]); none where unavailable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameRegisters([Option<u64>; REGISTERS]);

impl From<[Option<u64>; REGISTERS]> for FrameRegisters {
    /// Registers by their DWARF numbers ([`NAMES`]' order).
    fn from(registers: [Option<u64>; REGISTERS]) -> Self {
        Self(registers)
    }
}

impl FrameRegisters {
    /// The register of DWARF number `number` (16: the pc).
    pub fn dwarf(&self, number: u16) -> Option<u64> {
        self.0.get(usize::from(number)).copied().flatten()
    }

    /// The register `name` ([`NAMES`]).
    pub fn get(&self, name: &str) -> Option<u64> {
        self.dwarf(dwarf_number(name)?)
    }

    /// Every register the unwinder follows, by name, in DWARF order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, Option<u64>)> + '_ {
        NAMES.into_iter().zip(self.0.iter().copied())
    }
}

/// The DWARF number of the register `name` among those the unwinder
/// follows ([`NAMES`]).
pub fn dwarf_number(name: &str) -> Option<u16> {
    let index = NAMES.iter().position(|&known| known == name)?;
    u16::try_from(index).ok()
}

/// How a frame was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum How {
    /// Frame 0: the thread's registers.
    Registers,
    /// The frame below it unwound by its module's call frame information.
    Cfi,
    /// The frame below it unwound by the stack pointer an analysis knows
    /// ([`StackOffsets`]): the return address at the entry stack pointer,
    /// the CFA just above it, the registers callees keep from the save
    /// slots.
    Analysis,
    /// The frame below it unwound by its frame pointer: the saved `rbp` at
    /// `rbp`, the return address at `rbp + 8`.
    FramePointer,
}

/// The registers an unwinder follows, by their DWARF numbers on x86-64
/// (the return address column, 16, is the pc).
pub const NAMES: [&str; REGISTERS] = [
    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "rip",
];
/// How many registers the unwinder follows ([`NAMES`]).
pub const REGISTERS: usize = 17;
const RBP: usize = 6;
const RSP: usize = 7;
const RIP: usize = 16;
/// What a callee keeps for its caller (System V): unchanged unless a rule
/// says where it saved them.
const CALLEE_SAVED: [usize; 6] = [3, RBP, 12, 13, 14, 15];
/// What a call may change (System V): `rax`, `rdx`, `rcx`, `rsi`, `rdi`,
/// `r8`–`r11`, unavailable in a caller at its call.
const CLOBBERED: [usize; 9] = [0, 1, 2, 4, 5, 8, 9, 10, 11];
/// The bytes of the return address a call pushes.
const RETURN_ADDRESS: u64 = 8;
/// The most steps one DWARF expression may take.
const EXPRESSION_STEPS: u32 = 1 << 12;

/// Register values in a frame, by DWARF number; none where unknown.
type Registers = [Option<u64>; REGISTERS];

/// The module files read for a target, by path (none: it did not read),
/// and the main image's slide if the target was launched without it.
#[derive(Debug, Default)]
pub(crate) struct UnwindFiles {
    files: HashMap<String, Option<Arc<ModuleFile>>>,
    main_slide: MainSlide,
}

/// The main image's slide, as the unwinder read it.
#[derive(Clone, Copy, Debug, Default)]
enum MainSlide {
    #[default]
    Unread,
    Read(Option<u64>),
}

impl UnwindFiles {
    fn file(&mut self, path: &str) -> Option<Arc<ModuleFile>> {
        if let Some(file) = self.files.get(path) {
            return file.clone();
        }
        let file = std::fs::read(path)
            .ok()
            .and_then(|data| ModuleFile::parse(&data))
            .map(Arc::new);
        self.files.insert(path.to_owned(), file.clone());
        file
    }
}

/// What the unwinder keeps of a module's file: its segments, and its call
/// frame information indexed by address (static addresses).
#[derive(Debug)]
struct ModuleFile {
    entry: u64,
    /// Its loaded segments, `[start, end)`.
    segments: Vec<(u64, u64)>,
    endian: RunTimeEndian,
    address_size: u8,
    bases: BaseAddresses,
    eh_frame: Option<Table>,
    debug_frame: Option<Table>,
}

/// A call frame information section and its entries by address.
#[derive(Debug)]
struct Table {
    data: Vec<u8>,
    /// Sorted by start.
    entries: Vec<Entry>,
}

/// A frame description entry's range and offset in its section.
#[derive(Clone, Copy, Debug)]
struct Entry {
    start: u64,
    end: u64,
    offset: usize,
}

impl Table {
    fn find(&self, address: u64) -> Option<Entry> {
        let after = self.entries.partition_point(|entry| entry.start <= address);
        let entry = *self.entries.get(after.checked_sub(1)?)?;
        (address < entry.end).then_some(entry)
    }
}

type Slice<'a> = EndianSlice<'a, RunTimeEndian>;

impl ModuleFile {
    fn parse(data: &[u8]) -> Option<Self> {
        let file = object::File::parse(data).ok()?;
        let endian = if file.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };
        let address_size = if file.is_64() { 8 } else { 4 };
        let segments = file
            .segments()
            .map(|segment| {
                let start = segment.address();
                (start, start.saturating_add(segment.size()))
            })
            .filter(|(start, end)| start < end)
            .collect();
        let mut bases = BaseAddresses::default();
        if let Some(text) = file.section_by_name(".text") {
            bases = bases.set_text(text.address());
        }
        if let Some(got) = file.section_by_name(".got") {
            bases = bases.set_got(got.address());
        }
        let eh_frame = file
            .section_by_name(".eh_frame")
            .and_then(|section| Some((section.address(), section.data().ok()?.to_vec())));
        let eh_frame = eh_frame.map(|(address, data)| {
            bases = bases.clone().set_eh_frame(address);
            let mut section = EhFrame::new(&data, endian);
            section.set_address_size(address_size);
            let entries = index(&section, &bases);
            Table { data, entries }
        });
        let debug_frame = file
            .section_by_name(".debug_frame")
            .and_then(|section| Some(section.uncompressed_data().ok()?.into_owned()))
            .map(|data| {
                let mut section = DebugFrame::new(&data, endian);
                section.set_address_size(address_size);
                let entries = index(&section, &bases);
                Table { data, entries }
            });
        Some(Self {
            entry: file.entry(),
            segments,
            endian,
            address_size,
            bases,
            eh_frame,
            debug_frame,
        })
    }

    /// The frame at static address `at` unwound by the call frame
    /// information, the module placed at `base`: none if no entry covers
    /// it, or its rules do not evaluate (a register unknown, memory that
    /// does not read, an operation not supported).
    fn cfi<M: Memory + ?Sized>(
        &self,
        at: u64,
        base: u64,
        registers: &Registers,
        memory: &M,
    ) -> Option<Unwound> {
        let context = Context {
            base,
            registers,
            memory,
        };
        let by_eh_frame = || {
            let table = self.eh_frame.as_ref()?;
            let entry = table.find(at)?;
            let mut section = EhFrame::new(&table.data, self.endian);
            section.set_address_size(self.address_size);
            cfi_unwind(&section, &self.bases, entry.offset, at, &context)
        };
        let by_debug_frame = || {
            let table = self.debug_frame.as_ref()?;
            let entry = table.find(at)?;
            let mut section = DebugFrame::new(&table.data, self.endian);
            section.set_address_size(self.address_size);
            cfi_unwind(&section, &self.bases, entry.offset, at, &context)
        };
        by_eh_frame().or_else(by_debug_frame)
    }
}

/// `section`'s frame description entries with a range, sorted by start;
/// up to the first that does not parse.
fn index<'a, S: UnwindSection<Slice<'a>>>(section: &S, bases: &BaseAddresses) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut iter = section.entries(bases);
    while let Ok(Some(entry)) = iter.next() {
        let CieOrFde::Fde(partial) = entry else {
            continue;
        };
        let Ok(fde) = partial.parse(S::cie_from_offset) else {
            continue;
        };
        if fde.len() == 0 {
            continue;
        }
        let start = fde.initial_address();
        entries.push(Entry {
            start,
            end: start.saturating_add(fde.len()),
            offset: fde.offset(),
        });
    }
    entries.sort_by_key(|entry| entry.start);
    entries
}

/// A rule broke: the step is not taken.
struct Broken;

/// What expressions and rules read: the module's base (for relocated
/// addresses), the frame's registers, memory.
struct Context<'r, M: ?Sized> {
    base: u64,
    registers: &'r Registers,
    memory: &'r M,
}

impl<M: Memory + ?Sized> Context<'_, M> {
    fn register(&self, register: Register) -> Option<u64> {
        self.registers
            .get(usize::from(register.0))
            .copied()
            .flatten()
    }

    /// The top of the stack `expression` leaves, `cfa` pushed first if
    /// given (as register rules have it).
    fn evaluate<R: Reader>(
        &self,
        expression: Expression<R>,
        encoding: Encoding,
        cfa: Option<u64>,
    ) -> Option<u64> {
        let mut evaluation = expression.evaluation(encoding);
        evaluation.set_max_iterations(EXPRESSION_STEPS);
        if let Some(cfa) = cfa {
            evaluation.set_initial_value(cfa);
        }
        let mut state = evaluation.evaluate().ok()?;
        loop {
            state = match state {
                EvaluationResult::Complete => break,
                EvaluationResult::RequiresMemory {
                    address,
                    size,
                    space: None,
                    ..
                } => {
                    let value = read(self.memory, address, usize::from(size))?;
                    evaluation.resume_with_memory(Value::Generic(value)).ok()?
                }
                EvaluationResult::RequiresRegister { register, .. } => {
                    let value = self.register(register)?;
                    evaluation
                        .resume_with_register(Value::Generic(value))
                        .ok()?
                }
                EvaluationResult::RequiresRelocatedAddress(address) => evaluation
                    .resume_with_relocated_address(address.wrapping_add(self.base))
                    .ok()?,
                EvaluationResult::RequiresCallFrameCfa => {
                    evaluation.resume_with_call_frame_cfa(cfa?).ok()?
                }
                EvaluationResult::RequiresMemory { .. }
                | EvaluationResult::RequiresWasmLocal { .. }
                | EvaluationResult::RequiresWasmGlobal { .. }
                | EvaluationResult::RequiresWasmStack { .. }
                | EvaluationResult::RequiresFrameBase
                | EvaluationResult::RequiresTls(_)
                | EvaluationResult::RequiresAtLocation(_)
                | EvaluationResult::RequiresEntryValue(_)
                | EvaluationResult::RequiresParameterRef(_)
                | EvaluationResult::RequiresIndexedAddress { .. }
                | EvaluationResult::RequiresBaseType(_) => return None,
            };
        }
        match evaluation.result().as_slice() {
            [
                Piece {
                    location: Location::Address { address },
                    ..
                },
            ] => Some(*address),
            [
                Piece {
                    location: Location::Value { value },
                    ..
                },
            ] => value.to_u64(u64::MAX).ok(),
            _ => None,
        }
    }
}

/// The frame at static address `at` unwound by `section`'s entry at
/// `offset` (none if its rules do not evaluate).
fn cfi_unwind<'a, S, M>(
    section: &S,
    bases: &BaseAddresses,
    offset: usize,
    at: u64,
    context: &Context<'_, M>,
) -> Option<Unwound>
where
    S: UnwindSection<Slice<'a>>,
    M: Memory + ?Sized,
{
    let fde = section
        .fde_from_offset(bases, S::Offset::from(offset), S::cie_from_offset)
        .ok()?;
    let mut unwind = UnwindContext::new();
    let row = fde
        .unwind_info_for_address(section, bases, &mut unwind, at)
        .ok()?;
    let cie = fde.cie();
    let encoding = cie.encoding();
    let cfa = match row.cfa() {
        CfaRule::RegisterAndOffset { register, offset } => context
            .register(*register)
            .and_then(|value| value.checked_add_signed(*offset)),
        CfaRule::Expression(expression) => expression
            .get(section)
            .ok()
            .and_then(|expression| context.evaluate(expression, encoding, None)),
    }?;
    let mut caller = [None; REGISTERS];
    for (number, slot) in caller.iter_mut().enumerate() {
        let column = if number == RIP {
            cie.return_address_register()
        } else {
            Register(u16::try_from(number).unwrap_or(u16::MAX))
        };
        let Some(rule) = row.register(column) else {
            // Unsaid: the stack pointer is the CFA, what the callee keeps
            // is unchanged, the rest (and a return address) unknown.
            *slot = if number == RSP {
                Some(cfa)
            } else if CALLEE_SAVED.contains(&number) {
                context.registers.get(number).copied().flatten()
            } else {
                None
            };
            continue;
        };
        if number == RIP && matches!(rule, RegisterRule::Undefined) {
            // The outermost frame.
            return Some(Unwound {
                cfa,
                caller: None,
                how: How::Cfi,
                signal: false,
            });
        }
        *slot = apply(number, &rule, cfa, encoding, section, context).ok()?;
    }
    caller[RIP]?;
    Some(Unwound {
        cfa,
        caller: Some(caller),
        how: How::Cfi,
        signal: fde.is_signal_trampoline(),
    })
}

/// Register `number`'s value in the caller by `rule`: none if unknown.
fn apply<'a, S, M>(
    number: usize,
    rule: &RegisterRule<usize>,
    cfa: u64,
    encoding: Encoding,
    section: &S,
    context: &Context<'_, M>,
) -> std::result::Result<Option<u64>, Broken>
where
    S: UnwindSection<Slice<'a>>,
    M: Memory + ?Sized,
{
    let at = |offset: i64| cfa.checked_add_signed(offset).ok_or(Broken);
    let word = |address: u64| read(context.memory, address, 8).ok_or(Broken);
    let expression = |expression: &gimli::UnwindExpression<usize>, cfa: u64| {
        expression
            .get(section)
            .ok()
            .and_then(|expression| context.evaluate(expression, encoding, Some(cfa)))
            .ok_or(Broken)
    };
    Ok(match rule {
        RegisterRule::Undefined | RegisterRule::Architectural => None,
        RegisterRule::SameValue => context.registers.get(number).copied().flatten(),
        RegisterRule::Offset(offset) => Some(word(at(*offset)?)?),
        RegisterRule::ValOffset(offset) => Some(at(*offset)?),
        RegisterRule::Register(register) => context.register(*register),
        RegisterRule::Expression(rule) => Some(word(expression(rule, cfa)?)?),
        RegisterRule::ValExpression(rule) => Some(expression(rule, cfa)?),
        RegisterRule::Constant(value) => Some(*value),
    })
}

/// `size` bytes (up to 8) at `address`, little-endian, if they all read.
fn read<M: Memory + ?Sized>(memory: &M, address: u64, size: usize) -> Option<u64> {
    let mut bytes = [0u8; 8];
    let into = bytes.get_mut(..size)?;
    if memory.read(address, into).ok()? < size {
        return None;
    }
    Some(u64::from_le_bytes(bytes))
}

/// A module where the program has it.
#[derive(Debug)]
struct Placed {
    name: String,
    base: u64,
    file: Arc<ModuleFile>,
}

impl Placed {
    /// The static address of `live`, if it is in one of the module's
    /// segments.
    fn to_static(&self, live: u64) -> Option<u64> {
        let at = live.checked_sub(self.base)?;
        self.file
            .segments
            .iter()
            .any(|&(start, end)| start <= at && at < end)
            .then_some(at)
    }
}

/// A frame unwound: its CFA, its caller's registers (none: it is the
/// outermost), how.
struct Unwound {
    cfa: u64,
    caller: Option<Registers>,
    how: How,
    signal: bool,
}

/// Walks a thread's frames.
struct Unwinder<'a, M: ?Sized> {
    modules: &'a [Placed],
    /// The main image, if placed: the one [`StackOffsets`] knows.
    main: Option<&'a Placed>,
    offsets: Option<&'a dyn StackOffsets>,
    memory: &'a M,
}

impl<M: Memory + ?Sized> Unwinder<'_, M> {
    fn walk(&self, mut registers: Registers, limit: usize) -> Vec<Frame> {
        let mut frames = Vec::new();
        let mut how = How::Registers;
        let mut exact = true;
        while frames.len() < limit {
            let (Some(pc), Some(sp)) = (registers[RIP], registers[RSP]) else {
                break;
            };
            let at = if exact { pc } else { pc.wrapping_sub(1) };
            let module = self
                .modules
                .iter()
                .find_map(|module| Some((module, module.to_static(at)?)));
            let mut frame = Frame {
                pc,
                cfa: sp,
                return_address: None,
                module: module.map(|(module, _)| module.name.clone()),
                how,
                registers: FrameRegisters(registers),
            };
            let Some(unwound) = self.unwind(module, &registers, sp) else {
                frames.push(frame);
                break;
            };
            frame.cfa = unwound.cfa;
            let Some(caller) = unwound.caller else {
                frames.push(frame);
                break;
            };
            frame.return_address = caller[RIP].filter(|&address| address != 0);
            let end = frame.return_address.is_none();
            frames.push(frame);
            if end {
                break;
            }
            registers = caller;
            how = unwound.how;
            exact = unwound.signal;
        }
        frames
    }

    /// The frame with `registers` (in `module` at a static address: its pc,
    /// or its call instruction) unwound by the first rule that works; none
    /// if none does, or its CFA or its caller's stack pointer does not
    /// grow. A caller at a call has none of what the call may change.
    fn unwind(
        &self,
        module: Option<(&Placed, u64)>,
        registers: &Registers,
        sp: u64,
    ) -> Option<Unwound> {
        let mut unwound = self
            .by_cfi(module, registers)
            .or_else(|| self.by_analysis(module, registers, sp))
            .or_else(|| by_frame_pointer(self.memory, registers, sp))?;
        let grows = unwound.cfa > sp
            && unwound
                .caller
                .is_none_or(|caller| caller[RSP].is_some_and(|caller_sp| caller_sp > sp));
        if !unwound.signal
            && let Some(caller) = &mut unwound.caller
        {
            for number in CLOBBERED {
                if let Some(slot) = caller.get_mut(number) {
                    *slot = None;
                }
            }
        }
        grows.then_some(unwound)
    }

    fn by_cfi(&self, module: Option<(&Placed, u64)>, registers: &Registers) -> Option<Unwound> {
        let (module, at) = module?;
        module.file.cfi(at, module.base, registers, self.memory)
    }

    /// The frame (of the main image, at the static address `at`) unwound
    /// by the analysis: the entry stack pointer from what it knows of the
    /// stack pointer there, the return address at it, the CFA just above;
    /// the registers callees keep that its save slots hold there read
    /// from them, the others unavailable.
    fn by_analysis(
        &self,
        module: Option<(&Placed, u64)>,
        registers: &Registers,
        sp: u64,
    ) -> Option<Unwound> {
        let (module, at) = module?;
        let main = self.main?;
        if !std::ptr::eq(module, main) {
            return None;
        }
        let offsets = self.offsets?;
        let (base, offset) = match offsets.stack_pointer(at)? {
            Base::Entry(offset) => (sp, offset),
            Base::Register { register, offset } => (
                registers.get(usize::from(register)).copied().flatten()?,
                offset,
            ),
        };
        let entry = base.checked_add_signed(offset.checked_neg()?)?;
        let return_address = read(self.memory, entry, 8)?;
        let cfa = entry.checked_add(RETURN_ADDRESS)?;
        let mut caller = [None; REGISTERS];
        for (register, offset) in offsets.save_slots(at) {
            let number = usize::from(register);
            if !CALLEE_SAVED.contains(&number) {
                continue;
            }
            if let Some(slot) = caller.get_mut(number) {
                *slot = entry
                    .checked_add_signed(offset)
                    .and_then(|address| read(self.memory, address, 8));
            }
        }
        caller[RSP] = Some(cfa);
        caller[RIP] = Some(return_address);
        Some(Unwound {
            cfa,
            caller: Some(caller),
            how: How::Analysis,
            signal: false,
        })
    }
}

/// The frame unwound by its frame pointer: `rbp` at or above the stack
/// pointer and aligned, the caller's `rbp` saved at it, the return address
/// above; the caller's other registers unavailable.
fn by_frame_pointer<M: Memory + ?Sized>(
    memory: &M,
    registers: &Registers,
    sp: u64,
) -> Option<Unwound> {
    let rbp = registers[RBP]?;
    if rbp < sp || rbp % 8 != 0 {
        return None;
    }
    let saved = read(memory, rbp, 8)?;
    let return_address = read(memory, rbp.checked_add(8)?, 8)?;
    let cfa = rbp.checked_add(16)?;
    let mut caller = [None; REGISTERS];
    caller[RBP] = Some(saved);
    caller[RSP] = Some(cfa);
    caller[RIP] = Some(return_address);
    Some(Unwound {
        cfa,
        caller: Some(caller),
        how: How::FramePointer,
        signal: false,
    })
}

impl Target {
    /// The call frames of `thread` (none: the thread that stopped) at the
    /// current stop, innermost first, at most `limit`; `offsets` the
    /// analysis's stack pointer and save slots in the main image, if any.
    /// Empty if
    /// the thread's pc or stack pointer is unavailable.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] off x86-64; [`Error::Refused`] if the stub
    /// refuses to select `thread`; [`Error::Protocol`] if the library list
    /// does not read; [`Error::Running`], [`Error::Exited`]; else the
    /// connection's.
    pub fn frames(
        &mut self,
        thread: Option<ThreadId>,
        limit: usize,
        offsets: Option<&dyn StackOffsets>,
    ) -> Result<Vec<Frame>> {
        let stopped = self.stopped()?.thread;
        if !self.register_infos().iter().any(|info| info.name == "rip") {
            return Err(Error::Unsupported("frames off x86-64"));
        }
        let registers = match thread {
            Some(thread) if Some(thread) != stopped => {
                self.with_thread(thread, Self::frame_registers)?
            }
            Some(_) | None => self.frame_registers()?,
        };
        let (modules, has_main) = self.placed()?;
        let memory = self.memory()?;
        let unwinder = Unwinder {
            main: modules.first().filter(|_| has_main),
            modules: &modules,
            offsets,
            memory: &memory,
        };
        Ok(unwinder.walk(registers, limit))
    }

    /// The registers the unwinder follows, of the thread the stub's
    /// register requests go to.
    fn frame_registers(&mut self) -> Result<Registers> {
        let mut registers = [None; REGISTERS];
        for (slot, name) in registers.iter_mut().zip(NAMES) {
            *slot = self.register(name)?.and_then(|value| value.to_u64());
        }
        Ok(registers)
    }

    /// Runs `read` with the stub's register requests going to `thread`
    /// (`Hg`), then back to the thread that stopped (any, if the stub did
    /// not say): the registers `read` reads ([`Self::register`], the
    /// frames of no thread named) are `thread`'s. The registers read are
    /// dropped on each switch; memory is the process's, shared.
    ///
    /// # Errors
    ///
    /// `read`'s; [`Error::Refused`] if the stub refuses to select
    /// `thread`; [`Error::Running`], [`Error::Exited`]; else the
    /// connection's.
    pub fn with_thread<T, E: From<Error>>(
        &mut self,
        thread: ThreadId,
        read: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let stopped = self.stopped()?.thread;
        if Some(thread) == stopped {
            return read(self);
        }
        let select = |thread| Request::SetThread {
            op: ThreadOp::General,
            thread,
        };
        self.ask(&select(thread))?;
        self.registers = RegisterCache::default();
        let result = read(self);
        let back = stopped.unwrap_or(ThreadId {
            process: None,
            thread: Id::Any,
        });
        let back = self.ask(&select(back));
        self.registers = RegisterCache::default();
        let result = result?;
        back?;
        Ok(result)
    }

    /// The modules whose files read, placed: the main image first if its
    /// slide is known (said at launch, else from the auxiliary vector and
    /// its file's entry), then the libraries.
    fn placed(&mut self) -> Result<(Vec<Placed>, bool)> {
        let mut placed = Vec::new();
        let program = self.program.clone();
        if let Some(file) = self.unwind.file(&program) {
            let slide = match (self.slide, self.unwind.main_slide) {
                (Some(slide), _) => Some(slide),
                (None, MainSlide::Read(slide)) => slide,
                (None, MainSlide::Unread) => {
                    let slide = self.read_slide(Some(file.entry))?;
                    self.unwind.main_slide = MainSlide::Read(slide);
                    slide
                }
            };
            if let Some(base) = slide {
                placed.push(Placed {
                    name: program,
                    base,
                    file,
                });
            }
        }
        let has_main = !placed.is_empty();
        for library in self.modules()?.libraries {
            if let Some(file) = self.unwind.file(&library.name) {
                placed.push(Placed {
                    name: library.name,
                    base: library.base,
                    file,
                });
            }
        }
        Ok((placed, has_main))
    }
}

#[cfg(test)]
mod tests {
    use binbun_semantics::core::memory::Flat;

    use super::*;

    const STACK: u64 = 0x7000;

    /// Little-endian words at [`STACK`], `(offset, value)`.
    fn stack(words: &[(u64, u64)]) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        for &(offset, value) in words {
            let at = usize::try_from(offset).unwrap_or(usize::MAX);
            if let Some(slot) = bytes.get_mut(at..at + 8) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes
    }

    fn registers(pc: u64, sp: u64, rbp: u64) -> Registers {
        let mut registers = [None; REGISTERS];
        registers[RIP] = Some(pc);
        registers[RSP] = Some(sp);
        registers[RBP] = Some(rbp);
        registers[3] = Some(0xb0b);
        registers
    }

    fn walk(
        memory: &Flat<'_>,
        modules: &[Placed],
        offsets: Option<&dyn StackOffsets>,
        from: &Registers,
        limit: usize,
    ) -> Vec<Frame> {
        Unwinder {
            modules,
            main: modules.first(),
            offsets,
            memory,
        }
        .walk(*from, limit)
    }

    fn summary(frames: &[Frame]) -> Vec<(u64, u64, Option<u64>, How)> {
        frames
            .iter()
            .map(|frame| (frame.pc, frame.cfa, frame.return_address, frame.how))
            .collect()
    }

    #[test]
    fn the_frame_pointer_chain_is_followed_to_a_return_address_of_0() {
        // rbp at 0x7010 → 0x7040 → 0x7080, whose return address is 0.
        let bytes = stack(&[
            (0x10, STACK + 0x40),
            (0x18, 0x2000),
            (0x40, STACK + 0x80),
            (0x48, 0x3000),
            (0x80, 0),
            (0x88, 0),
        ]);
        let memory = Flat::new(STACK, &bytes);
        let from = registers(0x1000, STACK, STACK + 0x10);
        let frames = walk(&memory, &[], None, &from, 16);
        assert_eq!(
            summary(&frames),
            [
                (0x1000, STACK + 0x20, Some(0x2000), How::Registers),
                (0x2000, STACK + 0x50, Some(0x3000), How::FramePointer),
                (0x3000, STACK + 0x90, None, How::FramePointer),
            ]
        );
        assert!(frames.iter().all(|frame| frame.module.is_none()));
        // The limit cuts it short.
        let frames = walk(&memory, &[], None, &from, 2);
        assert_eq!(frames.len(), 2);
    }

    #[test]
    fn a_frame_pointer_that_goes_down_or_is_unaligned_or_unreadable_ends_the_walk() {
        // The saved rbp points back below the caller's stack pointer: the
        // chain goes down, and ends there.
        let bytes = stack(&[
            (0x40, STACK + 0x10),
            (0x48, 0x2000),
            (0x10, STACK + 0x08),
            (0x18, 0x3000),
        ]);
        let memory = Flat::new(STACK, &bytes);
        let from = registers(0x1000, STACK, STACK + 0x40);
        let frames = walk(&memory, &[], None, &from, 16);
        assert_eq!(
            summary(&frames),
            [
                (0x1000, STACK + 0x50, Some(0x2000), How::Registers),
                (0x2000, STACK + 0x50, None, How::FramePointer),
            ]
        );
        // Unaligned, below the stack pointer, outside memory: no rule.
        for rbp in [STACK + 0x13, STACK - 0x10, STACK + 0x1f8] {
            let frames = walk(&memory, &[], None, &registers(0x1000, STACK, rbp), 16);
            assert_eq!(summary(&frames), [(0x1000, STACK, None, How::Registers)]);
        }
    }

    /// Knows the stack pointer at the instructions `[start, end)` of the
    /// main image, and the save slots there.
    struct Known {
        start: u64,
        end: u64,
        base: Base,
        saves: Vec<(u16, i64)>,
    }

    impl Known {
        fn at(pc: u64, base: Base) -> Self {
            Self {
                start: pc,
                end: pc + 1,
                base,
                saves: Vec::new(),
            }
        }
    }

    impl StackOffsets for Known {
        fn stack_pointer(&self, pc: u64) -> Option<Base> {
            (self.start..self.end).contains(&pc).then_some(self.base)
        }

        fn save_slots(&self, pc: u64) -> Vec<(u16, i64)> {
            if (self.start..self.end).contains(&pc) {
                self.saves.clone()
            } else {
                Vec::new()
            }
        }
    }

    /// Each one's instructions known as it knows them.
    impl StackOffsets for Vec<Known> {
        fn stack_pointer(&self, pc: u64) -> Option<Base> {
            self.iter().find_map(|known| known.stack_pointer(pc))
        }

        fn save_slots(&self, pc: u64) -> Vec<(u16, i64)> {
            self.iter().flat_map(|known| known.save_slots(pc)).collect()
        }
    }

    const RBP_NUMBER: u16 = 6;
    const RBX_NUMBER: u16 = 3;

    fn main_image(base: u64) -> Placed {
        Placed {
            name: "/main".to_owned(),
            base,
            file: Arc::new(ModuleFile {
                entry: 0x1000,
                segments: vec![(0x1000, 0x2000)],
                endian: RunTimeEndian::Little,
                address_size: 8,
                bases: BaseAddresses::default(),
                eh_frame: None,
                debug_frame: None,
            }),
        }
    }

    #[test]
    fn stack_offsets_unwind_the_main_image_before_the_frame_pointer() {
        const BASE: u64 = 0x5000_0000;
        // At 0x1100 the stack pointer is 0x18 below its entry value: the
        // return address at sp + 0x18, the caller's rbp saved below it.
        // The caller, at 0x1800, is known to the frame pointer only.
        let bytes = stack(&[
            (0x10, STACK + 0x40),
            (0x18, BASE + 0x1800),
            (0x40, 0),
            (0x48, 0x4000),
        ]);
        let memory = Flat::new(STACK, &bytes);
        let modules = [main_image(BASE)];
        let offsets = Known {
            saves: vec![(RBP_NUMBER, -0x08)],
            ..Known::at(0x1100, Base::Entry(-0x18))
        };
        let from = registers(BASE + 0x1100, STACK, STACK + 0x40);
        let frames = walk(&memory, &modules, Some(&offsets), &from, 16);
        assert_eq!(
            summary(&frames),
            [
                (
                    BASE + 0x1100,
                    STACK + 0x20,
                    Some(BASE + 0x1800),
                    How::Registers
                ),
                (BASE + 0x1800, STACK + 0x50, Some(0x4000), How::Analysis),
                (0x4000, STACK + 0x50, None, How::FramePointer),
            ]
        );
        assert_eq!(frames[0].module.as_deref(), Some("/main"));
        assert_eq!(frames[1].module.as_deref(), Some("/main"));
        assert_eq!(frames[2].module, None);
        // Frame 1's registers: the stack pointer, the pc and rbp, from its
        // save slot; rbx, which none holds, unavailable, as everything
        // else.
        assert_eq!(frames[0].registers.get("rbx"), Some(0xb0b));
        assert_eq!(frames[1].registers.get("rsp"), Some(STACK + 0x20));
        assert_eq!(frames[1].registers.get("rip"), Some(BASE + 0x1800));
        assert_eq!(frames[1].registers.get("rbp"), Some(STACK + 0x40));
        assert_eq!(frames[1].registers.get("rbx"), None);
        // Its caller, by the frame pointer: rbp, rsp and the pc alone.
        assert_eq!(frames[2].registers.get("rbp"), Some(0));
        assert_eq!(frames[2].registers.get("rbx"), None);
        // Without the offsets, the frame pointer: rbp is the caller's.
        let frames = walk(&memory, &modules, None, &from, 16);
        assert_eq!(
            summary(&frames)[..1],
            [(BASE + 0x1100, STACK + 0x50, Some(0x4000), How::Registers)]
        );
    }

    #[test]
    fn a_caller_is_read_at_its_call_by_the_frame_pointer_base_and_its_save_slots() {
        const BASE: u64 = 0x5000_0000;
        // The callee at 0x1100 (stack pointer 0x18 below its entry's, rbp
        // its entry's less 0x40) returns to 0x1805, after a call at
        // 0x1800..0x1805; the caller's stack pointer is unknown there, rbp
        // 0x10 below its entry's, rbx saved at its entry's less 0x18.
        // The callee saved the caller's rbp at its entry's less 8, and the
        // caller's rbx (0xb0b) at less 0x10.
        let inner = STACK + 0x18;
        let outer = STACK + 0x60;
        let bytes = stack(&[
            (0x18 - 0x08, outer - 0x10),
            (0x18 - 0x10, 0xb0b),
            (0x18, BASE + 0x1805),
            (0x60 - 0x18, 0x1234),
            (0x60, 0x4000),
        ]);
        let memory = Flat::new(STACK, &bytes);
        let modules = [main_image(BASE)];
        let offsets = vec![
            Known {
                saves: vec![(RBP_NUMBER, -0x08), (RBX_NUMBER, -0x10)],
                ..Known::at(0x1100, Base::Entry(-0x18))
            },
            Known {
                start: 0x1800,
                end: 0x1805,
                base: Base::Register {
                    register: RBP_NUMBER,
                    offset: -0x10,
                },
                saves: vec![(RBX_NUMBER, -0x18)],
            },
        ];
        // The callee's own rax and rbx: neither the caller's.
        let mut from = registers(BASE + 0x1100, STACK, inner - 0x40);
        from[0] = Some(0xaaaa);
        from[3] = Some(0xcccc);
        let frames = walk(&memory, &modules, Some(&offsets), &from, 3);
        assert_eq!(
            summary(&frames),
            [
                (
                    BASE + 0x1100,
                    inner + 8,
                    Some(BASE + 0x1805),
                    How::Registers
                ),
                (BASE + 0x1805, outer + 8, Some(0x4000), How::Analysis),
                (0x4000, outer + 8, None, How::Analysis),
            ]
        );
        // At the call: rbx and rbp from the callee's save slots, rax (the
        // call's to change) unavailable.
        assert_eq!(frames[1].registers.get("rbx"), Some(0xb0b));
        assert_eq!(frames[1].registers.get("rbp"), Some(outer - 0x10));
        assert_eq!(frames[1].registers.get("rax"), None);
        assert_eq!(frames[1].registers.get("rsp"), Some(inner + 8));
        // Its caller's rbx from its own save slot.
        assert_eq!(frames[2].registers.get("rbx"), Some(0x1234));
        assert_eq!(frames[2].registers.get("rip"), Some(0x4000));
    }

    #[test]
    fn entries_are_found_by_range() {
        let table = Table {
            data: Vec::new(),
            entries: vec![
                Entry {
                    start: 0x10,
                    end: 0x20,
                    offset: 1,
                },
                Entry {
                    start: 0x30,
                    end: 0x40,
                    offset: 2,
                },
            ],
        };
        let found = |address| table.find(address).map(|entry| entry.offset);
        assert_eq!(found(0x0f), None);
        assert_eq!(found(0x10), Some(1));
        assert_eq!(found(0x1f), Some(1));
        assert_eq!(found(0x20), None);
        assert_eq!(found(0x3f), Some(2));
        assert_eq!(found(0x40), None);
    }
}

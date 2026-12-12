//! What a signal's stop says ([`triage`]), for the fault card and
//! `binbun.debugger`'s `t.triage()`, facts only: the signal and its code;
//! the fault address (gdbserver's `siginfo`, else computed from the
//! faulting instruction's memory operand and the registers); the
//! instruction, its function and C line; the access and operand decoded;
//! what the address is ([`describe`](super::describe)); the frames and
//! the registers the instruction uses; and a sentence of them. No verdict
//! is drawn.

use std::fmt::Write as _;

use binbun::decompile::Assumptions;
use binbun_debugger::frames::Frame;
use binbun_debugger::stop::StopKind;
use binbun_debugger::target::Target;
use binbun_x86::{Action, Instruction, MAX_LENGTH, Mode, Operand, Value, Visibility};

use super::describe::{AddressInfo, Describer};
use super::{Error, Function, Line, function_holding, line_of, static_of};
use crate::Session;

/// The page size on x86-64 Linux.
const PAGE: u64 = 4096;

/// The `si_code` of a fault the kernel raises without an address (a
/// general protection fault: a non-canonical address).
const SI_KERNEL: i32 = 0x80;

/// How the faulting instruction accesses memory ([`Triage::access`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// It reads.
    Read,
    /// It writes.
    Write,
    /// It reads and writes.
    ReadWrite,
    /// It runs: the pc itself faulted.
    Execute,
}

impl Access {
    /// Its name: `read`, `write`, `read-write`, `execute`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read-write",
            Self::Execute => "execute",
        }
    }

    const fn of(action: Action) -> Self {
        match action {
            Action::Read | Action::ConditionalRead => Self::Read,
            Action::Write | Action::ConditionalWrite => Self::Write,
            Action::ReadWrite | Action::ConditionalReadWrite | Action::ReadConditionalWrite => {
                Self::ReadWrite
            }
        }
    }
}

/// Where a fault's address was read ([`Triage::fault_from`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FaultFrom {
    /// gdbserver's `qXfer:siginfo:read`.
    Siginfo,
    /// Computed from the faulting instruction's operand and the registers.
    Instruction,
}

impl FaultFrom {
    /// Its name: `siginfo`, `instruction`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Siginfo => "siginfo",
            Self::Instruction => "instruction",
        }
    }
}

/// The facts of a signal's stop ([`triage`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Triage {
    /// The signal, by name (`SIGSEGV`).
    pub signal: String,
    /// Its `si_code`, when the stub gives it.
    pub code: Option<i32>,
    /// The code's name (`SEGV_MAPERR`).
    pub code_name: Option<&'static str>,
    /// The address that faulted.
    pub fault_address: Option<u64>,
    /// Where it was read.
    pub fault_from: Option<FaultFrom>,
    /// The faulting instruction's live address (the stop's pc).
    pub live_address: u64,
    /// Its static address, in the main image.
    pub address: Option<u64>,
    /// Its text, as decoded.
    pub instruction: Option<String>,
    /// The database's function holding it.
    pub function: Option<Function>,
    /// Its C line.
    pub line: Option<Line>,
    /// How it accesses the fault address.
    pub access: Option<Access>,
    /// The memory operand, as Intel syntax writes it, with its address
    /// (`dword ptr [0x10] (0x10)`).
    pub operand: Option<String>,
    /// The bytes the operand accesses.
    pub size: Option<u32>,
    /// What the fault address is.
    pub target: Option<AddressInfo>,
    /// Where the stop is, in one phrase: the function and offset
    /// (`main+0x1d`), else what the pc is ([`AddressInfo::short`]).
    pub place: String,
    /// The frames of the thread that stopped.
    pub frames: Vec<Frame>,
    /// The registers the instruction uses, by gdbserver's names, in order.
    pub registers: Vec<(String, u64)>,
    /// One sentence of the facts, the fault address said by
    /// [`AddressInfo::phrase`].
    pub summary: String,
}

impl Triage {
    /// The sentence of the facts, the fault address said as `about` says it
    /// (`unmapped, in the null page`; none: not said).
    pub fn sentence(&self, about: Option<&str>) -> String {
        let mut sentence = self.signal.clone();
        if let Some(name) = self.code_name {
            let _ = write!(sentence, " ({name})");
        }
        let _ = write!(sentence, " at {} ({:#x})", self.place, self.live_address);
        if let (Some(access), Some(fault)) = (self.access, self.fault_address) {
            let what = match self.size {
                Some(size) if size > 0 => format!("a {size}-byte {}", access.as_str()),
                _ if access == Access::Execute => "an execute".to_owned(),
                _ => format!("a {}", access.as_str()),
            };
            let _ = write!(sentence, ": {what} of {fault:#x}");
            if let Some(text) = &self.instruction
                && access != Access::Execute
            {
                let _ = write!(sentence, " by `{text}`");
            }
        } else if let Some(text) = &self.instruction {
            let _ = write!(sentence, ": `{text}`");
        }
        if let Some(line) = &self.line {
            let _ = write!(sentence, ", C line {} `{}`", line.number, line.text.trim());
        }
        if let (Some(about), Some(fault)) = (about, self.fault_address) {
            let _ = write!(sentence, "; {fault:#x} is {about}");
        }
        if self.fault_from == Some(FaultFrom::Instruction) {
            sentence.push_str(" (the address computed from the instruction's operand)");
        }
        sentence.push('.');
        sentence
    }
}

/// `si_code`'s name for a fault of `signal` (Linux's,
/// `<asm-generic/siginfo.h>`), else one that is no fault's (who sent it).
fn code_name(signal: &str, code: i32) -> Option<&'static str> {
    let faults: &[&str] = match signal {
        "SIGSEGV" => &[
            "SEGV_MAPERR",
            "SEGV_ACCERR",
            "SEGV_BNDERR",
            "SEGV_PKUERR",
            "SEGV_ACCADI",
            "SEGV_ADIDERR",
            "SEGV_ADIPERR",
            "SEGV_MTEAERR",
            "SEGV_MTESERR",
            "SEGV_CPERR",
        ],
        "SIGBUS" => &[
            "BUS_ADRALN",
            "BUS_ADRERR",
            "BUS_OBJERR",
            "BUS_MCEERR_AR",
            "BUS_MCEERR_AO",
        ],
        "SIGILL" => &[
            "ILL_ILLOPC",
            "ILL_ILLOPN",
            "ILL_ILLADR",
            "ILL_ILLTRP",
            "ILL_PRVOPC",
            "ILL_PRVREG",
            "ILL_COPROC",
            "ILL_BADSTK",
        ],
        "SIGFPE" => &[
            "FPE_INTDIV",
            "FPE_INTOVF",
            "FPE_FLTDIV",
            "FPE_FLTOVF",
            "FPE_FLTUND",
            "FPE_FLTRES",
            "FPE_FLTINV",
            "FPE_FLTSUB",
        ],
        "SIGTRAP" => &["TRAP_BRKPT", "TRAP_TRACE", "TRAP_BRANCH", "TRAP_HWBKPT"],
        _ => &[],
    };
    let fault = usize::try_from(code)
        .ok()
        .and_then(|code| code.checked_sub(1))
        .and_then(|index| faults.get(index).copied());
    fault.or(match code {
        0 => Some("SI_USER"),
        0x80 => Some("SI_KERNEL"),
        -1 => Some("SI_QUEUE"),
        -2 => Some("SI_TIMER"),
        -3 => Some("SI_MESGQ"),
        -4 => Some("SI_ASYNCIO"),
        -5 => Some("SI_SIGIO"),
        -6 => Some("SI_TKILL"),
        _ => None,
    })
}

/// The register gdbserver names that holds the decoder's `name` (`rax`
/// for `eax`; `xmm0` for `ymm0`), and how many bits of it `name` is, at
/// which bit.
fn register_of(name: &str) -> (String, u32, u32) {
    let full = match name {
        "eax" | "ax" | "al" | "ah" => "rax",
        "ebx" | "bx" | "bl" | "bh" => "rbx",
        "ecx" | "cx" | "cl" | "ch" => "rcx",
        "edx" | "dx" | "dl" | "dh" => "rdx",
        "esi" | "si" | "sil" => "rsi",
        "edi" | "di" | "dil" => "rdi",
        "ebp" | "bp" | "bpl" => "rbp",
        "esp" | "sp" | "spl" => "rsp",
        "eip" | "ip" => "rip",
        "fs" => "fs_base",
        "gs" => "gs_base",
        "flags" | "rflags" => "eflags",
        _ => {
            let numbered = name
                .strip_prefix('r')
                .and_then(|rest| rest.strip_suffix(['d', 'w', 'b']))
                .filter(|number| number.parse::<u8>().is_ok_and(|n| (8..16).contains(&n)));
            if let Some(number) = numbered {
                let full = format!("r{number}");
                let width = match name.chars().last() {
                    Some('d') => 32,
                    Some('w') => 16,
                    _ => 8,
                };
                return (full, width, 0);
            }
            let vector = name
                .strip_prefix("ymm")
                .or_else(|| name.strip_prefix("zmm"))
                .map(|number| format!("xmm{number}"));
            return (vector.unwrap_or_else(|| name.to_owned()), 64, 0);
        }
    };
    let (width, bit) = if name == full || !full.starts_with('r') {
        (64, 0)
    } else if name.starts_with('e') {
        (32, 0)
    } else if matches!(name, "ah" | "bh" | "ch" | "dh") {
        (8, 8)
    } else if name.ends_with('l') {
        (8, 0)
    } else {
        (16, 0)
    };
    (full.to_owned(), width, bit)
}

/// A memory operand's width as Intel syntax names it.
fn width_name(size: u32) -> String {
    match size {
        1 => "byte".to_owned(),
        2 => "word".to_owned(),
        4 => "dword".to_owned(),
        8 => "qword".to_owned(),
        10 => "tbyte".to_owned(),
        16 => "xmmword".to_owned(),
        32 => "ymmword".to_owned(),
        64 => "zmmword".to_owned(),
        _ => format!("{size}-byte"),
    }
}

/// A register's name as the decoder writes it, if it has one.
fn named(register: Option<binbun_x86::Register>) -> Option<&'static str> {
    register.map(binbun_x86::Register::name)
}

/// A memory operand ([`Value::Memory`]) of `operand`, with what the text
/// needs.
struct MemoryOperand {
    operand: Operand,
    address: u64,
}

/// What reading the registers at the stop gives: each of the decoder's
/// names, as gdbserver has it, its bits.
struct Registers<'t> {
    target: &'t mut Target,
    names: Vec<String>,
}

impl Registers<'_> {
    /// The value of the decoder's register `name` (`eax`: the low 32 bits
    /// of `rax`), none where unavailable.
    fn value(&mut self, name: &str) -> Option<u64> {
        let (full, width, bit) = register_of(name);
        if !self.names.contains(&full) {
            return None;
        }
        let raw = self.target.register(full.as_str()).ok()??;
        let raw = raw
            .bytes
            .iter()
            .take(8)
            .rev()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
        let shifted = raw >> bit;
        Some(if width >= 64 {
            shifted
        } else {
            shifted & ((1u64 << width) - 1)
        })
    }
}

/// `instruction`'s memory accesses (at `pc`) and their addresses, read
/// from the registers.
fn memory_operands(
    instruction: &Instruction,
    pc: u64,
    registers: &mut Registers<'_>,
) -> Vec<MemoryOperand> {
    let pushing = instruction.operands().any(
        |operand| matches!(operand.value, Value::Register(r) if named(r) == Some("stackpush")),
    );
    let mut found = Vec::new();
    for operand in instruction.operands() {
        let Value::Memory(memory) = operand.value else {
            continue;
        };
        if memory.size == 0 {
            continue;
        }
        let mut address = memory.displacement.cast_unsigned();
        match named(memory.base) {
            Some("rip") => {
                address = address
                    .wrapping_add(pc)
                    .wrapping_add(instruction.len() as u64);
            }
            Some(base) => {
                let Some(value) = registers.value(base) else {
                    continue;
                };
                let pushed = if pushing && matches!(base, "rsp" | "esp") {
                    u64::from(memory.size)
                } else {
                    0
                };
                address = address.wrapping_add(value).wrapping_sub(pushed);
            }
            None => {}
        }
        if let Some(index) = named(memory.index) {
            let Some(value) = registers.value(index) else {
                continue;
            };
            address = address.wrapping_add(value.wrapping_mul(u64::from(memory.scale.max(1))));
        }
        if let Some(segment @ ("fs" | "gs")) = named(memory.segment) {
            let Some(value) = registers.value(segment) else {
                continue;
            };
            address = address.wrapping_add(value);
        }
        let width = instruction.address_width().min(64);
        if width < 64 {
            address &= (1u64 << width) - 1;
        }
        found.push(MemoryOperand { operand, address });
    }
    found
}

/// A memory operand as Intel syntax writes it, and its address
/// (`dword ptr [rax+0x10] (0x7ffd…)`).
fn operand_text(operand: &Operand, address: u64) -> String {
    let Value::Memory(memory) = operand.value else {
        return String::new();
    };
    let mut terms = Vec::new();
    if let Some(base) = named(memory.base).filter(|base| !matches!(*base, "stackpush" | "stackpop"))
    {
        terms.push(base.to_owned());
    }
    if let Some(index) = named(memory.index) {
        terms.push(if memory.scale <= 1 {
            index.to_owned()
        } else {
            format!("{index}*{}", memory.scale)
        });
    }
    let mut inner = terms.join("+");
    let displacement = memory.displacement;
    if terms.is_empty() {
        inner = format!("{:#x}", displacement.cast_unsigned());
    } else if displacement > 0 {
        let _ = write!(inner, "+{displacement:#x}");
    } else if displacement < 0 {
        let _ = write!(inner, "-{:#x}", displacement.unsigned_abs());
    }
    let segment = named(memory.segment)
        .filter(|segment| !matches!(*segment, "ds" | "ss" | "es" | "cs"))
        .map_or_else(String::new, |segment| format!("{segment}:"));
    format!(
        "{} ptr {segment}[{inner}] ({address:#x})",
        width_name(memory.size)
    )
}

/// The facts of the signal the program stopped on ([the module](self)),
/// the C line of the documents under `assume`, the database's facts with
/// `session`; none if the stop is no signal's.
///
/// # Errors
///
/// [`Error::Target`]: the program runs or ended, or what is read does
/// not read.
#[expect(clippy::too_many_lines, reason = "each fact in turn, as triage's")]
pub fn triage(
    session: Option<&Session>,
    target: &mut Target,
    assume: Assumptions,
) -> Result<Option<Triage>, Error> {
    let Some(stop) = target.stop().cloned() else {
        return Err(Error::Target(binbun_debugger::Error::Running));
    };
    let StopKind::Signal { signal, fault } = stop.kind else {
        return Ok(None);
    };
    let Some(pc) = stop.pc else {
        return Ok(None);
    };
    let signal = signal
        .name()
        .map_or_else(|| format!("signal {}", signal.0), str::to_owned);
    let segv = signal == "SIGSEGV";
    let bus = signal == "SIGBUS";
    let code = fault.map(|fault| fault.code);
    let code_name = code.and_then(|code| code_name(&signal, code));
    let mut fault_address = fault.map(|fault| fault.address);
    let mut fault_from = fault_address.map(|_| FaultFrom::Siginfo);
    if code == Some(SI_KERNEL) && (segv || bus) {
        // A general protection fault: siginfo's address is 0, not the
        // access's.
        fault_address = None;
        fault_from = None;
    }

    let mut bytes = [0u8; MAX_LENGTH];
    let read = target.read_memory(pc, &mut bytes)?;
    let instruction = binbun_x86::decode(bytes.get(..read).unwrap_or_default(), Mode::Bits64).ok();
    let names = target
        .register_infos()
        .iter()
        .map(|info| info.name.clone())
        .collect();
    let mut registers = Registers { target, names };
    let mut access = None;
    let mut operand = None;
    let mut size = None;
    let mut used: Vec<(String, u64)> = Vec::new();
    match &instruction {
        None => {
            if segv && fault_address.is_none_or(|fault| fault == pc) {
                access = Some(Access::Execute);
                fault_address = Some(pc);
                fault_from = fault_from.or(Some(FaultFrom::Instruction));
            }
        }
        Some(instruction) => {
            let operands = memory_operands(instruction, pc, &mut registers);
            let mut chosen = fault_address.and_then(|fault| {
                operands.iter().find(|found| {
                    let Value::Memory(memory) = found.operand.value else {
                        return false;
                    };
                    let held =
                        found.address <= fault && fault - found.address < u64::from(memory.size);
                    held || found.address / PAGE == fault / PAGE
                })
            });
            if chosen.is_none() && !operands.is_empty() && (segv || bus) {
                chosen = operands
                    .iter()
                    .find(|found| found.operand.visibility == Visibility::Explicit)
                    .or_else(|| operands.first());
            }
            if let Some(found) = chosen {
                access = Some(Access::of(found.operand.action));
                operand = Some(operand_text(&found.operand, found.address));
                if let Value::Memory(memory) = found.operand.value {
                    size = Some(memory.size);
                }
                if fault_address.is_none() {
                    fault_address = Some(found.address);
                    fault_from = Some(FaultFrom::Instruction);
                }
            } else if fault_address == Some(pc) {
                access = Some(Access::Execute);
            }
            for each in instruction.operands() {
                let mut names = Vec::new();
                match each.value {
                    Value::Register(register) => names.extend(named(register)),
                    Value::Memory(memory) => {
                        names.extend(named(memory.base));
                        names.extend(named(memory.index));
                        names.extend(named(memory.segment));
                    }
                    Value::Immediate { .. }
                    | Value::SecondImmediate(_)
                    | Value::Relative(_)
                    | Value::Field(_) => {}
                }
                for name in names {
                    if matches!(name, "stackpush" | "stackpop") {
                        continue;
                    }
                    let (full, _, _) = register_of(name);
                    if !registers.names.contains(&full) || used.iter().any(|(n, _)| *n == full) {
                        continue;
                    }
                    if let Some(value) = registers.value(&full) {
                        used.push((full, value));
                    }
                }
            }
        }
    }
    let target = registers.target;

    let address = session.and_then(|session| static_of(session, target, pc));
    let function = session
        .zip(address)
        .and_then(|(session, at)| function_holding(session, at));
    let line = session
        .zip(address)
        .zip(function.as_ref())
        .and_then(|((session, at), function)| line_of(session, function.id, assume, at));
    let mut describer = Describer::new(assume);
    let about = match fault_address {
        Some(fault) => Some(describer.describe(session, target, fault)?),
        None => None,
    };
    let place = match (&function, address) {
        (Some(function), Some(at)) => {
            let offset = at - function.entry;
            if offset == 0 {
                function.name.clone()
            } else {
                format!("{}+{offset:#x}", function.name)
            }
        }
        _ => describer.describe(session, target, pc)?.short(),
    };
    let frames = super::frames(session, target);
    let mut triage = Triage {
        signal,
        code,
        code_name,
        fault_address,
        fault_from,
        live_address: pc,
        address,
        instruction: instruction
            .as_ref()
            .map(|instruction| instruction.intel(pc).to_string()),
        function,
        line,
        access,
        operand,
        size,
        target: about,
        place,
        frames,
        registers: used,
        summary: String::new(),
    };
    triage.summary = triage.sentence(triage.target.as_ref().map(AddressInfo::phrase).as_deref());
    Ok(Some(triage))
}

#[cfg(test)]
mod tests {
    use super::{code_name, register_of};

    #[test]
    fn registers_are_named_as_gdbserver_names_them() {
        assert_eq!(register_of("eax"), ("rax".to_owned(), 32, 0));
        assert_eq!(register_of("ah"), ("rax".to_owned(), 8, 8));
        assert_eq!(register_of("sil"), ("rsi".to_owned(), 8, 0));
        assert_eq!(register_of("r9d"), ("r9".to_owned(), 32, 0));
        assert_eq!(register_of("r12w"), ("r12".to_owned(), 16, 0));
        assert_eq!(register_of("r15"), ("r15".to_owned(), 64, 0));
        assert_eq!(register_of("ymm3"), ("xmm3".to_owned(), 64, 0));
        assert_eq!(register_of("fs"), ("fs_base".to_owned(), 64, 0));
    }

    #[test]
    fn codes_are_named_per_signal_then_by_sender() {
        assert_eq!(code_name("SIGSEGV", 1), Some("SEGV_MAPERR"));
        assert_eq!(code_name("SIGBUS", 2), Some("BUS_ADRERR"));
        assert_eq!(code_name("SIGSEGV", 0x80), Some("SI_KERNEL"));
        assert_eq!(code_name("SIGUSR1", -6), Some("SI_TKILL"));
        assert_eq!(code_name("SIGUSR1", 1), None);
    }
}

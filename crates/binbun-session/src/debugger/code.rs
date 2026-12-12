//! What the binary's code tells the debugger: where a statement step from
//! an instruction stops (the entry instructions of the function's other C
//! lines, its calls), where one entering a function stops (its first line
//! past the signature), and the registers a function reads or writes.

use std::collections::{BTreeSet, HashSet};

use binbun::calls::{Kind as CallKind, Node};
use binbun::cfg::{Exit, FunctionId};
use binbun::corrections::instruction_length;
use binbun::decompile::Assumptions;
use binbun_loader::Image;
use binbun_x86::{Mode, RegisterClass, Value};

use crate::{Session, debug};

/// Where a statement step from an instruction stops, in static addresses.
#[derive(Debug)]
pub(super) struct Statement {
    /// The entry instructions of the function's lines but those the
    /// instruction is on, its returns left out: the frame's end is where
    /// it returns to (a `ret` is a `return` line's, so a step would
    /// otherwise go from the line to the closing brace's epilogue and back
    /// to the line).
    pub(super) entries: BTreeSet<u64>,
    /// The function's call instructions.
    pub(super) calls: Vec<u64>,
}

/// A statement step from the static `address`, its lines `assume`'s.
///
/// # Errors
///
/// No function of the analysis holds it, or the function does not print.
pub(super) fn statement(
    session: &Session,
    assume: Assumptions,
    address: u64,
) -> Result<Statement, String> {
    let function = debug::function_holding(session, address)
        .ok_or_else(|| format!("no function of the analysis holds {address:#x}"))?;
    let document = session.document_here(function.id, assume)?;
    let here: HashSet<usize> = document.lines_of(address).collect();
    let returns = exits(session, function.id, |exit| matches!(exit, Exit::Return));
    let entries = (0..document.lines().len())
        .filter(|line| !here.contains(line))
        .flat_map(|line| debug::line_entries(session, function.id, assume, line))
        .filter(|entry| !returns.contains(entry))
        .collect();
    Ok(Statement {
        entries,
        calls: exits(session, function.id, |exit| {
            matches!(exit, Exit::Call { .. })
        }),
    })
}

/// Where a step into the function holding the static `address` (its entry,
/// a call's target) stops: the entry instructions of its lines past the
/// signature (where its prologue's are), under `assume`. None if no function
/// holds it, it is an import's thunk (a PLT stub, its C only the jump to
/// the import), or it has no C there (it does not print, no line is
/// entered).
pub(super) fn callee(
    session: &Session,
    assume: Assumptions,
    address: u64,
) -> Option<BTreeSet<u64>> {
    let function = debug::function_holding(session, address)?;
    let thunk = session
        .database()?
        .calls()
        .callees(function.id)
        .iter()
        .any(|call| matches!(call.callee, Node::Import(_)) && call.kind == CallKind::Tail);
    if thunk {
        return None;
    }
    let document = session.document_here(function.id, assume).ok()?;
    let entries: BTreeSet<u64> = (0..document.lines().len())
        .filter(|&line| line != document.definition)
        .flat_map(|line| debug::line_entries(session, function.id, assume, line))
        .collect();
    (!entries.is_empty()).then_some(entries)
}

/// The last instruction of each of `function`'s blocks whose exit is
/// `wanted` (its calls, its returns).
fn exits(session: &Session, function: FunctionId, wanted: impl Fn(Exit) -> bool) -> Vec<u64> {
    let Some(database) = session.database() else {
        return Vec::new();
    };
    let Some(recovered) = database.function(function) else {
        return Vec::new();
    };
    let program = database.program();
    recovered
        .blocks
        .iter()
        .filter_map(|&block| program.blocks.get(block))
        .filter(|block| wanted(block.exit))
        .filter_map(|block| instructions(database.image(), block.start, block.end).pop())
        .collect()
}

/// The instructions from `start` to `end`.
fn instructions(image: &Image<'_>, start: u64, end: u64) -> Vec<u64> {
    let mut at = start;
    let mut found = Vec::new();
    while at < end {
        found.push(at);
        let Some(length) = instruction_length(image, at) else {
            break;
        };
        at += length;
    }
    found
}

/// The names (as a target description has them) of the registers
/// `function`'s instructions read or write: each register, its full
/// register (`rax` for `eax`), a vector register's parts (`xmm0`, `ymm0h`,
/// `zmm0h`), the flags as `eflags`, a segment's base (`fs_base`).
pub(super) fn used_registers(session: &Session, function: FunctionId) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(database) = session.database() else {
        return names;
    };
    let Some(recovered) = database.function(function) else {
        return names;
    };
    let image = database.image();
    let program = database.program();
    for block in recovered
        .blocks
        .iter()
        .filter_map(|&block| program.blocks.get(block))
    {
        for address in instructions(image, block.start, block.end) {
            let Some(bytes) = image.segment(address).and_then(|segment| {
                let at = usize::try_from(address - segment.start).ok()?;
                segment.bytes.get(at..)
            }) else {
                continue;
            };
            let bytes = bytes.get(..binbun_x86::MAX_LENGTH).unwrap_or(bytes);
            let Ok(instruction) = binbun_x86::decode(bytes, Mode::Bits64) else {
                continue;
            };
            for operand in instruction.operands() {
                match operand.value {
                    Value::Register(Some(register)) => name(&mut names, register),
                    Value::Memory(memory) => {
                        for register in [memory.segment, memory.base, memory.index]
                            .into_iter()
                            .flatten()
                        {
                            name(&mut names, register);
                        }
                    }
                    Value::Register(None)
                    | Value::Immediate { .. }
                    | Value::SecondImmediate(_)
                    | Value::Relative(_)
                    | Value::Field(_) => {}
                }
            }
        }
    }
    names
}

/// Adds the names `register` is known by in a target description.
fn name(names: &mut HashSet<String>, register: binbun_x86::Register) {
    let full = register.full();
    names.insert(register.name().to_owned());
    names.insert(full.name().to_owned());
    let class = register.class();
    if class == RegisterClass::Flags {
        names.insert("eflags".to_owned());
    } else if class == RegisterClass::Sr {
        names.insert(format!("{}_base", register.name()));
    } else if matches!(
        class,
        RegisterClass::Xmm | RegisterClass::Ymm | RegisterClass::Zmm
    ) {
        let number = register.name().get(3..).unwrap_or_default();
        names.insert(format!("xmm{number}"));
        if class != RegisterClass::Xmm {
            names.insert(format!("ymm{number}h"));
        }
        if class == RegisterClass::Zmm {
            names.insert(format!("zmm{number}h"));
        }
    }
}

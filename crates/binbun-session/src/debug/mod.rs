//! A debugged program read against the database (`binbun-debugger`'s
//! [`Target`] beside a [`Session`]): what the GUI's panels and Python's
//! `binbun.debugger` show of a stop, in binbun's names and types. Linux
//! only, as the debugger is.
//!
//! - **Variables** ([`variables`]): a frame's variables where the location
//!   table puts them at its pc (the callee's at its pc, a caller's at its
//!   call), each a typed [`Value`] read lazily, one level at a time, "not
//!   live here" where no row covers the pc.
//! - **Breakpoints on a C line** ([`line_entries`]): the line's
//!   instructions control reaches from outside the line, or the
//!   function's entry.
//! - **Addresses** ([`describe`], pwndbg's `xinfo`): the mapping and its
//!   kind, the database's section, function, C line and name, a library's
//!   symbol, the frame and its variable.
//! - **Faults** ([`triage`]): the signal, the address and the access, the
//!   faulting instruction, its function and C line.
//!
//! Everything returned is owned (`Clone + Send + Sync`): a value's reads
//! take the target again, and a value read at a stop the program has
//! resumed from is [`Error::Stale`].

mod describe;
mod lines;
mod triage;
mod values;

use std::fmt;
use std::sync::Arc;

use binbun::cfg::{BlockId, FunctionId};
use binbun::decompile::Assumptions;
use binbun::locations::Locations;
use binbun_debugger::frames::{Base, StackOffsets, dwarf_number};
use binbun_debugger::target::Target;
use std::collections::HashMap;

use crate::{Document, Session, worker};

pub use describe::{AddressInfo, AddressKind, Describer, FrameAt, describe};
pub use lines::line_entries;
pub use triage::{Access, FaultFrom, Triage, triage};
pub use values::{Kind, Plain, Value, Variable, VariableKind, variables};

/// What a read at a stop cannot give.
#[derive(Debug)]
pub enum Error {
    /// The value is in no place known at the frame's pc: why.
    NotLive(String),
    /// The program resumed since the value was read (or runs now).
    Stale,
    /// Memory that does not read: `size` bytes at `address`, of which only
    /// the first `read` did.
    Memory {
        /// The first address.
        address: u64,
        /// How many bytes were asked for.
        size: u64,
        /// How many read.
        read: u64,
    },
    /// The value's type does not allow it: why.
    Type(String),
    /// The value has no member so named: why.
    NoMember(String),
    /// An index past an array's end: which.
    Index(String),
    /// The frame is not one the database can read the variables of (in
    /// none of its functions, or one that does not decompile): why.
    Scope(String),
    /// The target's.
    Target(binbun_debugger::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLive(why)
            | Self::Type(why)
            | Self::NoMember(why)
            | Self::Index(why)
            | Self::Scope(why) => f.write_str(why),
            Self::Stale => f.write_str(
                "read at an earlier stop: the program resumed since (frames and values are of the stop they were read at)",
            ),
            Self::Memory {
                address,
                size,
                read,
            } => write!(
                f,
                "{size} bytes at {address:#x} do not read: only the first {read} do"
            ),
            Self::Target(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Target(error) => Some(error),
            Self::NotLive(_)
            | Self::Stale
            | Self::Memory { .. }
            | Self::Type(_)
            | Self::NoMember(_)
            | Self::Index(_)
            | Self::Scope(_) => None,
        }
    }
}

impl From<binbun_debugger::Error> for Error {
    fn from(error: binbun_debugger::Error) -> Self {
        Self::Target(error)
    }
}

/// A function of the database: its id, entry and name (the user's, else
/// the database's, else `sub_` and its entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// The function.
    pub id: FunctionId,
    /// Its entry, static.
    pub entry: u64,
    /// Its name.
    pub name: String,
}

/// A line of a function's C: its number (from 0) in the function's
/// document under `assume`, and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// The function.
    pub function: FunctionId,
    /// The assumptions of the document it is a line of.
    pub assume: Assumptions,
    /// Its number, from 0 ([`Document::lines`]).
    pub number: usize,
    /// Its text.
    pub text: String,
}

/// The main image's static address of the live `address`: none without the
/// slide, or outside the image as the database spans it (its segments).
pub(crate) fn static_of(session: &Session, target: &Target, address: u64) -> Option<u64> {
    let image = session.image()?;
    let low = image.segments.iter().map(|s| s.start).min()?;
    let high = image
        .segments
        .iter()
        .map(binbun_loader::Segment::end)
        .max()?;
    target
        .to_static(address)
        .filter(|&found| (low..high).contains(&found))
}

/// The functions whose blocks hold the static `address`, by entry (blocks
/// can be shared), the index of every block's functions made once per
/// session.
fn holding(session: &Session, address: u64) -> Vec<Function> {
    let Some(database) = session.database() else {
        return Vec::new();
    };
    let holders = session.shared.holders.get_or_init(|| {
        let mut holders: HashMap<BlockId, Vec<FunctionId>> = HashMap::new();
        for (id, function) in database.functions() {
            for &block in &function.blocks {
                holders.entry(block).or_default().push(id);
            }
        }
        holders
    });
    let mut found: Vec<Function> = database
        .program()
        .block_containing(address)
        .and_then(|block| holders.get(&block))
        .into_iter()
        .flatten()
        .filter_map(|&id| {
            let entry = database.function(id)?.entry;
            Some(Function {
                id,
                entry,
                name: session
                    .name(entry)
                    .unwrap_or_else(|| format!("sub_{entry:X}")),
            })
        })
        .collect();
    found.sort_by_key(|function| function.entry);
    found
}

/// The function holding the static `address` (of several sharing its
/// block, the one with the lowest entry).
pub(crate) fn function_holding(session: &Session, address: u64) -> Option<Function> {
    holding(session, address).into_iter().next()
}

/// The first line of `function`'s C under `assume` made from the instruction at
/// the static `address`, if the function prints.
fn line_of(
    session: &Session,
    function: FunctionId,
    assume: Assumptions,
    address: u64,
) -> Option<Line> {
    let document = session.document_here(function, assume).ok()?;
    let number = document.lines_of(address).next()?;
    Some(Line {
        function,
        assume,
        number,
        text: document.line_text(number).to_owned(),
    })
}

/// Function `function`'s locations under `assume`, of `document` (its
/// decompilation there), made once per decompilation.
fn locations(session: &Session, document: &Document) -> Option<Arc<Locations>> {
    let database = session.database()?;
    worker::locations(
        &session.shared,
        database,
        document.function,
        document.assume,
        &document.decompiled,
    )
}

/// The database's stack pointer tables and save slots, as the unwinder
/// asks for them at static addresses of the main image: those of the
/// function holding the address (of those whose blocks hold it, the one
/// with the greatest entry at or below it) under no assumption, from its
/// location table ([`Locations::stack_pointer`]), made once per
/// decompilation.
#[derive(Debug)]
pub struct Offsets<'s> {
    session: &'s Session,
}

impl<'s> Offsets<'s> {
    /// `session`'s tables.
    pub fn new(session: &'s Session) -> Self {
        Self { session }
    }

    /// The location table of the function holding `pc`.
    fn table(&self, pc: u64) -> Option<Arc<Locations>> {
        let candidates = holding(self.session, pc);
        let chosen = candidates
            .iter()
            .filter(|function| function.entry <= pc)
            .max_by_key(|function| function.entry)
            .or_else(|| candidates.first())?;
        let document = self
            .session
            .document_here(chosen.id, Assumptions::NONE)
            .ok()?;
        locations(self.session, &document)
    }

    /// The DWARF number of the engine's register `register`.
    fn dwarf(&self, register: binbun_semantics::ir::RegisterId) -> Option<u16> {
        let declarations = self.session.database()?.declarations()?;
        dwarf_number(declarations.info(register)?.name)
    }
}

impl StackOffsets for Offsets<'_> {
    fn stack_pointer(&self, pc: u64) -> Option<Base> {
        match self.table(pc)?.stack_pointer().at(pc)? {
            binbun::locations::Base::Entry(offset) => Some(Base::Entry(offset)),
            binbun::locations::Base::Register { register, offset } => Some(Base::Register {
                register: self.dwarf(register)?,
                offset,
            }),
        }
    }

    fn save_slots(&self, pc: u64) -> Vec<(u16, i64)> {
        let Some(table) = self.table(pc) else {
            return Vec::new();
        };
        table
            .stack_pointer()
            .saves_at(pc)
            .iter()
            .filter_map(|save| Some((self.dwarf(save.register)?, save.offset)))
            .collect()
    }
}

/// The frames of the thread that stopped (at most `LIMIT`), the main
/// image's unwound by the database's tables where its call frame
/// information does not; none where they do not read.
fn frames(session: Option<&Session>, target: &mut Target) -> Vec<binbun_debugger::frames::Frame> {
    let offsets = session.map(Offsets::new);
    target
        .frames(
            None,
            FRAMES,
            offsets.as_ref().map(|offsets| offsets as &dyn StackOffsets),
        )
        .unwrap_or_default()
}

/// The most frames a description or a triage reads.
const FRAMES: usize = 64;

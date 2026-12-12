//! What a live address is ([`describe`], pwndbg's `xinfo`), as the
//! program, its files and the database say: its mapping and the
//! mapping's kind; in the main image, the database's section, the function
//! holding it and its C line, or the name at or below it; in another file,
//! the file's nearest symbol; in a thread's stack, the frame holding it
//! and the frame's variable there; facts about it (the null page, the gap
//! below a stack, no access, read-only).

use std::fmt::Write as _;

use binbun::decompile::Assumptions;
use binbun_debugger::frames::Frame;
use binbun_debugger::memory::{Kind, Mapping};
use binbun_debugger::target::Target;

use super::{Error, Function, Line, frames, function_holding, line_of, static_of, variables};
use crate::Session;

/// The page size on x86-64 Linux.
const PAGE: u64 = 4096;

/// How far below a stack Linux keeps unmapped by default
/// (`stack_guard_gap`, 256 pages): a fault there is the stack's overflow.
const GUARD_GAP: u64 = 256 * PAGE;

/// What an address is in ([`AddressInfo::kind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// A mapping of this kind.
    Mapped(Kind),
    /// No mapping.
    Unmapped,
    /// The mappings are unknown (a stub without host I/O or a process id).
    Unknown,
}

impl AddressKind {
    /// Its name: the mapping kind's, else `unmapped` or `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mapped(kind) => kind.as_str(),
            Self::Unmapped => "unmapped",
            Self::Unknown => "unknown",
        }
    }
}

/// A frame holding an address ([`AddressInfo::frame`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameAt {
    /// Its index, the innermost 0.
    pub index: usize,
    /// The database's function holding it.
    pub function: Option<Function>,
}

/// What a live address is ([`describe`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressInfo {
    /// The address, live.
    pub address: u64,
    /// The mapping holding it, with its kind (none: unmapped, or the
    /// mappings unknown).
    pub mapping: Option<(Mapping, Kind)>,
    /// What it is in.
    pub kind: AddressKind,
    /// Its offset in the file mapped, if a file is.
    pub offset: Option<u64>,
    /// Its static address, in the main image as the database spans it.
    pub static_address: Option<u64>,
    /// The database's function holding it.
    pub function: Option<Function>,
    /// Its offset from the function's entry.
    pub function_offset: Option<u64>,
    /// The function's C line made from the instruction there, when it is
    /// code.
    pub line: Option<Line>,
    /// The image's section holding it.
    pub section: Option<String>,
    /// The database's name at or below it in its section (outside a
    /// function).
    pub name: Option<String>,
    /// Its offset from the name.
    pub name_offset: Option<u64>,
    /// The nearest symbol at or below it in its file (another file than
    /// the database's, or no function or name there).
    pub symbol: Option<String>,
    /// Its offset from the symbol.
    pub symbol_offset: Option<u64>,
    /// Whether the symbol's size holds it.
    pub in_symbol: Option<bool>,
    /// The frame whose range (its stack pointer up to its canonical frame
    /// address) holds it.
    pub frame: Option<FrameAt>,
    /// The frame's variable there.
    pub variable: Option<String>,
    /// Its offset from the variable.
    pub variable_offset: Option<u64>,
    /// Facts about it.
    pub notes: Vec<String>,
}

impl AddressInfo {
    /// One phrase: the function or symbol and offset (`main+0x2a`), the
    /// frame and variable, the name, or the mapping's kind.
    pub fn short(&self) -> String {
        if let (Some(function), Some(offset)) = (&self.function, self.function_offset) {
            return with_offset(&function.name, offset);
        }
        if let Some(frame) = &self.frame {
            let mut text = format!("[stack] frame {}", frame.index);
            if let Some(function) = &frame.function {
                let _ = write!(text, " ({})", function.name);
            }
            if let (Some(variable), Some(offset)) = (&self.variable, self.variable_offset) {
                let _ = write!(text, " {}", with_offset(variable, offset));
            }
            return text;
        }
        if let (Some(name), Some(offset)) = (&self.name, self.name_offset) {
            return with_offset(name, offset);
        }
        if let (Some(symbol), Some(offset), Some(true)) =
            (&self.symbol, self.symbol_offset, self.in_symbol)
        {
            return with_offset(symbol, offset);
        }
        let Some((mapping, kind)) = &self.mapping else {
            return if self.address < PAGE {
                "null page"
            } else {
                "unmapped"
            }
            .to_owned();
        };
        match &mapping.path {
            Some(path) if !path.starts_with('[') => {
                let file = path.rsplit('/').next().unwrap_or(path);
                format!("{file}+{:#x}", self.offset.unwrap_or(0))
            }
            Some(path) => path.clone(),
            None => format!("[{}]", kind.as_str()),
        }
    }

    /// A phrase of facts for a sentence: what it is and where (`unmapped,
    /// in the null page`; `in /usr/lib/libc.so.6 (r-x), at malloc+0x3`).
    pub fn phrase(&self) -> String {
        let Some((mapping, _)) = &self.mapping else {
            if self.address < PAGE {
                return "unmapped, in the null page".to_owned();
            }
            let gap = self
                .notes
                .iter()
                .find(|note| note.contains("below [stack]"));
            return gap.map_or_else(|| "unmapped".to_owned(), |gap| format!("unmapped, {gap}"));
        };
        let mut parts = vec![format!(
            "in {} ({})",
            mapping.path.as_deref().unwrap_or("anonymous memory"),
            permissions(mapping)
        )];
        if self.function.is_some()
            || self.symbol.is_some()
            || self.name.is_some()
            || self.frame.is_some()
        {
            parts.push(format!("at {}", self.short()));
        }
        parts.extend(self.notes.iter().cloned());
        parts.join(", ")
    }
}

/// `name`, and `+offset` unless it is 0.
fn with_offset(name: &str, offset: u64) -> String {
    if offset == 0 {
        name.to_owned()
    } else {
        format!("{name}+{offset:#x}")
    }
}

/// A mapping's permissions as `/proc/<pid>/maps` writes them (`r-x`).
pub(crate) fn permissions(mapping: &Mapping) -> String {
    let flag = |set: bool, letter: char| if set { letter } else { '-' };
    let permissions = mapping.permissions;
    [
        flag(permissions.read, 'r'),
        flag(permissions.write, 'w'),
        flag(permissions.execute, 'x'),
    ]
    .into_iter()
    .collect()
}

/// What describing addresses at one stop reads once: the frames of the
/// thread that stopped ([`describe`] for one address; a telescope's words
/// share one). The mappings are the target's own, kept per stop.
#[derive(Debug)]
pub struct Describer {
    assume: Assumptions,
    /// The frames, once read, with the generation they are of.
    frames: Option<(u64, Vec<Frame>)>,
}

impl Describer {
    /// A describer whose C lines are of the documents under `assume`.
    pub const fn new(assume: Assumptions) -> Self {
        Self {
            assume,
            frames: None,
        }
    }

    /// The frames of the thread that stopped, read once per stop.
    fn frames(&mut self, session: Option<&Session>, target: &mut Target) -> &[Frame] {
        let generation = target.generation();
        if self.frames.as_ref().is_none_or(|(at, _)| *at != generation) {
            self.frames = Some((generation, frames(session, target)));
        }
        self.frames
            .as_ref()
            .map_or(&[], |(_, frames)| frames.as_slice())
    }

    /// What the live `address` is ([the module](self)); the database's
    /// facts with `session`.
    ///
    /// # Errors
    ///
    /// [`Error::Target`]: the program runs or ended, or the mappings,
    /// the modules or the memory do not read.
    #[expect(clippy::too_many_lines, reason = "each fact in turn, as xinfo's")]
    pub fn describe(
        &mut self,
        session: Option<&Session>,
        target: &mut Target,
        address: u64,
    ) -> Result<AddressInfo, Error> {
        let regions = target.regions()?;
        let mapping = regions.as_ref().and_then(|regions| {
            regions
                .iter()
                .find(|(mapping, _)| mapping.holds(address))
                .cloned()
        });
        let kind = match (&mapping, &regions) {
            (Some((_, kind)), _) => AddressKind::Mapped(*kind),
            (None, None) => AddressKind::Unknown,
            (None, Some(_)) => AddressKind::Unmapped,
        };
        let mut notes = Vec::new();
        match &mapping {
            None => {
                if address < PAGE {
                    notes.push(
                        "the null page: Linux never maps the first page (vm.mmap_min_addr)"
                            .to_owned(),
                    );
                }
                let stacks = regions
                    .iter()
                    .flatten()
                    .filter(|(_, kind)| *kind == Kind::Stack);
                for (stack, _) in stacks {
                    if stack.start.saturating_sub(GUARD_GAP) <= address && address < stack.start {
                        notes.push(format!(
                            "{:#x} bytes below [stack] ({:#x}), in the gap Linux keeps unmapped below a stack (stack_guard_gap, 256 pages by default)",
                            stack.start - address,
                            stack.start
                        ));
                    }
                }
            }
            Some((mapping, _)) => {
                let permissions = mapping.permissions;
                if !permissions.read && !permissions.write && !permissions.execute {
                    notes.push(
                        "no access (---): reading, writing and running it all fault".to_owned(),
                    );
                } else if !permissions.write {
                    notes.push(
                        if permissions.execute {
                            "read-only code"
                        } else {
                            "read-only"
                        }
                        .to_owned(),
                    );
                }
            }
        }
        let file = mapping
            .as_ref()
            .filter(|(mapping, _)| mapping.file().is_some());
        let offset = file.map(|(mapping, _)| address - mapping.start + mapping.offset);

        let in_image = mapping
            .as_ref()
            .is_none_or(|(_, kind)| *kind == Kind::Image);
        let static_address = session
            .filter(|_| in_image)
            .and_then(|session| static_of(session, target, address));
        let mut function = None;
        let mut function_offset = None;
        let mut line = None;
        let mut section = None;
        let mut name = None;
        let mut name_offset = None;
        if let (Some(at), Some(session)) = (static_address, session) {
            let holder = session.image().and_then(|image| {
                image
                    .sections
                    .iter()
                    .find(|s| s.start <= at && at < s.start.saturating_add(s.size))
                    .map(|s| (s.name.clone(), s.start))
            });
            section = holder.as_ref().map(|(name, _)| name.clone());
            function = function_holding(session, at);
            if let Some(found) = &function {
                function_offset = Some(at - found.entry);
                let code = mapping
                    .as_ref()
                    .is_none_or(|(mapping, _)| mapping.permissions.execute);
                if code {
                    line = line_of(session, found.id, self.assume, at);
                }
            } else if let Some((there, label)) = name_at(session, at)
                && holder.as_ref().is_none_or(|(_, start)| *start <= there)
            {
                name = Some(label);
                name_offset = Some(at - there);
            }
        }

        let mut symbol = None;
        let mut symbol_offset = None;
        let mut in_symbol = None;
        if file.is_some()
            && function.is_none()
            && name.is_none()
            && let Some(found) = target.file_symbol(address)?
        {
            symbol = Some(found.name);
            symbol_offset = Some(found.offset);
            in_symbol = Some(found.holds);
        }

        let mut frame = None;
        let mut variable = None;
        let mut variable_offset = None;
        let stacked = mapping
            .as_ref()
            .is_none_or(|(_, kind)| matches!(kind, Kind::Stack | Kind::Anonymous));
        if stacked {
            let frames = self.frames(session, target).to_vec();
            let mut low = frames.first().and_then(|first| first.registers.get("rsp"));
            let holder = frames.iter().enumerate().find(|(_, each)| {
                let held = low.is_some_and(|low| low <= address && address < each.cfa);
                low = Some(each.cfa);
                held
            });
            if let Some((index, each)) = holder {
                let function = session.and_then(|session| {
                    let pc = static_of(session, target, each.pc)?;
                    function_holding(session, if index == 0 { pc } else { pc - 1 })
                });
                if let (Some(session), Some(_)) = (session, &function) {
                    let values = variables(session, target, each).unwrap_or_default();
                    for found in values {
                        let value = &found.value;
                        if let (Some(start), Some(size)) = (value.address(), value.size())
                            && size > 0
                            && start <= address
                            && address - start < size
                        {
                            variable = Some(value.name().to_owned());
                            variable_offset = Some(address - start);
                            break;
                        }
                    }
                }
                frame = Some(FrameAt { index, function });
            }
        }

        Ok(AddressInfo {
            address,
            mapping,
            kind,
            offset,
            static_address,
            function,
            function_offset,
            line,
            section,
            name,
            name_offset,
            symbol,
            symbol_offset,
            in_symbol,
            frame,
            variable,
            variable_offset,
            notes,
        })
    }
}

/// The database's name at or below the static `address` (the user's over
/// the image's), with its address.
fn name_at(session: &Session, address: u64) -> Option<(u64, String)> {
    let own = session
        .database()?
        .names()
        .range(..=address)
        .next_back()
        .map(|(&at, name)| (at, name.clone()));
    let overlay = session.overlay();
    let user = overlay
        .names
        .range(..=address)
        .next_back()
        .map(|(&at, name)| (at, name.clone()));
    match (own, user) {
        (Some(own), Some(user)) => Some(if user.0 >= own.0 { user } else { own }),
        (own, user) => user.or(own),
    }
}

/// What the live `address` is ([the module](self)), the C line of the
/// documents under `assume`; the database's facts with `session`.
///
/// # Errors
///
/// As [`Describer::describe`].
pub fn describe(
    session: Option<&Session>,
    target: &mut Target,
    assume: Assumptions,
    address: u64,
) -> Result<AddressInfo, Error> {
    Describer::new(assume).describe(session, target, address)
}

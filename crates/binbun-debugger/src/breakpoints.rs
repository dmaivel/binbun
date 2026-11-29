//! Breakpoints and watchpoints: ids of ours over the stub's `Z`/`z`, in
//! live addresses. Two of ours at one place share the stub's one; x86-64's
//! four debug registers are counted here, so what they cannot hold is
//! refused before the stub is asked.

use std::fmt;

use gdb_remote::Request;
use gdb_remote::request::{self, BreakpointType};

use crate::Error;
use crate::target::{Target, ok};

/// x86-64's debug registers: hardware breakpoints and watchpoints in all.
pub const HARDWARE_SLOTS: usize = 4;
/// The most bytes one debug register watches (aligned to their length).
pub const MAX_WATCH: u64 = 8;

/// A breakpoint or watchpoint of ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BreakpointId(pub u32);

impl fmt::Display for BreakpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// What a breakpoint is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BreakpointKind {
    /// `Z0`: an instruction replaced by a trap.
    Software,
    /// `Z1`: a debug register on an instruction.
    Hardware,
    /// `Z2`-`Z4`: a debug register on data.
    Watch {
        /// The accesses that fire it.
        access: Access,
        /// The bytes watched: 1, 2, 4 or 8, aligned to their length.
        length: u64,
    },
}

impl BreakpointKind {
    /// Whether it takes a debug register.
    pub fn is_hardware(self) -> bool {
        match self {
            Self::Software => false,
            Self::Hardware | Self::Watch { .. } => true,
        }
    }

    /// The `Z` type and kind (x86's breakpoint instruction is one byte).
    fn wire(self) -> (BreakpointType, u64) {
        match self {
            Self::Software => (BreakpointType::Software, 1),
            Self::Hardware => (BreakpointType::Hardware, 1),
            Self::Watch { access, length } => (
                match access {
                    Access::Write => BreakpointType::WriteWatch,
                    Access::Read => BreakpointType::ReadWatch,
                    Access::Any => BreakpointType::AccessWatch,
                },
                length,
            ),
        }
    }
}

/// The accesses that fire a watchpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// Writes (`Z2`).
    Write,
    /// Reads (`Z3`; x86's debug registers have no read-only watch, and
    /// gdbserver refuses it there).
    Read,
    /// Reads and writes (`Z4`).
    Any,
}

/// A breakpoint or watchpoint of ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breakpoint {
    /// Its id.
    pub id: BreakpointId,
    /// Its live address.
    pub address: u64,
    /// What it is.
    pub kind: BreakpointKind,
}

impl Breakpoint {
    /// Its `Z` or `z` request's breakpoint.
    pub(crate) fn wire(&self) -> request::Breakpoint<'static> {
        let (ty, kind) = self.kind.wire();
        request::Breakpoint {
            ty,
            address: self.address,
            kind,
            rest: &[],
        }
    }

    /// Whether it is a `kind` at `address`: one `Z` for both.
    fn shares(&self, address: u64, kind: BreakpointKind) -> bool {
        self.address == address && self.kind == kind
    }
}

/// Why a breakpoint cannot be held by x86-64's debug registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// All [`HARDWARE_SLOTS`] are taken.
    Slots,
    /// A watchpoint's length is not 1, 2, 4 or 8.
    Length(u64),
    /// A watchpoint's address is not aligned to its length.
    Alignment {
        /// The address.
        address: u64,
        /// The length.
        length: u64,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Slots => write!(
                f,
                "the {HARDWARE_SLOTS} hardware breakpoint and watchpoint slots are taken"
            ),
            Self::Length(length) => write!(
                f,
                "a watchpoint watches 1, 2, 4 or {MAX_WATCH} bytes, not {length}"
            ),
            Self::Alignment { address, length } => write!(
                f,
                "a watchpoint of {length} bytes must be aligned to them, not at {address:#x}"
            ),
        }
    }
}

/// Our breakpoints.
#[derive(Clone, Debug, Default)]
pub(crate) struct Breakpoints {
    next: u32,
    list: Vec<Breakpoint>,
}

impl Breakpoints {
    /// Every one, in the order added.
    pub fn list(&self) -> &[Breakpoint] {
        &self.list
    }

    /// The one with `id`.
    pub fn get(&self, id: BreakpointId) -> Option<&Breakpoint> {
        self.list.iter().find(|breakpoint| breakpoint.id == id)
    }

    /// Whether the hardware holds a breakpoint of `kind` at `address`,
    /// with ours: a free slot (or one at that place already), and a
    /// watchpoint of a length and alignment one register watches.
    pub fn check(&self, address: u64, kind: BreakpointKind) -> Result<(), Refusal> {
        if let BreakpointKind::Watch { length, .. } = kind {
            if !matches!(length, 1 | 2 | 4 | MAX_WATCH) {
                return Err(Refusal::Length(length));
            }
            if !address.is_multiple_of(length) {
                return Err(Refusal::Alignment { address, length });
            }
        }
        if !kind.is_hardware() || self.placed(address, kind) {
            return Ok(());
        }
        let mut places: Vec<(u64, BreakpointKind)> = Vec::new();
        for breakpoint in self
            .list
            .iter()
            .filter(|breakpoint| breakpoint.kind.is_hardware())
        {
            let place = (breakpoint.address, breakpoint.kind);
            if !places.contains(&place) {
                places.push(place);
            }
        }
        if places.len() >= HARDWARE_SLOTS {
            return Err(Refusal::Slots);
        }
        Ok(())
    }

    /// Adds one, unchecked: its id, and whether it is the first at its
    /// place (the stub's `Z` to send).
    pub fn add(&mut self, address: u64, kind: BreakpointKind) -> (BreakpointId, bool) {
        let first = !self.placed(address, kind);
        let id = BreakpointId(self.next);
        self.next = self.next.wrapping_add(1);
        self.list.push(Breakpoint { id, address, kind });
        (id, first)
    }

    /// Removes one: it, and whether it was the last at its place (the
    /// stub's `z` to send).
    pub fn remove(&mut self, id: BreakpointId) -> Option<(Breakpoint, bool)> {
        let at = self
            .list
            .iter()
            .position(|breakpoint| breakpoint.id == id)?;
        let removed = self.list.remove(at);
        let last = !self.placed(removed.address, removed.kind);
        Some((removed, last))
    }

    /// Puts back one removed (the stub refused to remove it).
    pub fn restore(&mut self, breakpoint: Breakpoint) {
        self.list.push(breakpoint);
    }

    /// Forgets them all (the program ended).
    pub fn clear(&mut self) {
        self.list.clear();
    }

    /// The first instruction breakpoint at `pc`: hardware or software as
    /// `hardware` says, either for `None`.
    pub fn at(&self, pc: u64, hardware: Option<bool>) -> Option<BreakpointId> {
        self.list
            .iter()
            .find(|breakpoint| {
                breakpoint.address == pc
                    && match breakpoint.kind {
                        BreakpointKind::Software => hardware != Some(true),
                        BreakpointKind::Hardware => hardware != Some(false),
                        BreakpointKind::Watch { .. } => false,
                    }
            })
            .map(|breakpoint| breakpoint.id)
    }

    /// The first watchpoint whose bytes include `address`.
    pub fn watching(&self, address: u64) -> Option<BreakpointId> {
        self.list
            .iter()
            .find(|breakpoint| match breakpoint.kind {
                BreakpointKind::Watch { length, .. } => {
                    address >= breakpoint.address && address - breakpoint.address < length
                }
                BreakpointKind::Software | BreakpointKind::Hardware => false,
            })
            .map(|breakpoint| breakpoint.id)
    }

    /// Whether one of ours is a `kind` at `address` already.
    pub fn placed(&self, address: u64, kind: BreakpointKind) -> bool {
        self.list
            .iter()
            .any(|breakpoint| breakpoint.shares(address, kind))
    }

    /// Our instruction breakpoints at `pc`, one per place.
    pub fn places_at(&self, pc: u64) -> Vec<Breakpoint> {
        let mut places: Vec<Breakpoint> = Vec::new();
        for breakpoint in &self.list {
            let code = match breakpoint.kind {
                BreakpointKind::Software | BreakpointKind::Hardware => true,
                BreakpointKind::Watch { .. } => false,
            };
            if code
                && breakpoint.address == pc
                && !places.iter().any(|place| place.kind == breakpoint.kind)
            {
                places.push(*breakpoint);
            }
        }
        places
    }
}

impl Target {
    /// Our breakpoints and watchpoints, in the order added.
    pub fn breakpoints(&self) -> &[Breakpoint] {
        self.breakpoints.list()
    }

    /// The breakpoint or watchpoint `id`.
    pub fn breakpoint(&self, id: BreakpointId) -> Option<&Breakpoint> {
        self.breakpoints.get(id)
    }

    /// Sets a breakpoint or watchpoint of `kind` at the live `address`.
    ///
    /// # Errors
    ///
    /// [`Error::Breakpoint`] for what x86-64's debug registers cannot hold
    /// (said before the stub is asked); [`Error::Unsupported`] if the stub
    /// lacks the kind; [`Error::Refused`] if it refuses the address;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn add_breakpoint(
        &mut self,
        address: u64,
        kind: BreakpointKind,
    ) -> Result<BreakpointId, Error> {
        self.stopped()?;
        self.breakpoints
            .check(address, kind)
            .map_err(Error::Breakpoint)?;
        if !self.breakpoints.placed(address, kind) {
            let wire = Breakpoint {
                id: BreakpointId(0),
                address,
                kind,
            }
            .wire();
            let reply = self.exchange(&Request::InsertBreakpoint(wire))?;
            ok(insert_name(kind), &reply)?;
        }
        Ok(self.breakpoints.add(address, kind).0)
    }

    /// Removes the breakpoint or watchpoint `id`.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] if there is none; [`Error::Refused`] if the stub
    /// refuses (it stays); [`Error::Running`], [`Error::Exited`]; else the
    /// connection's.
    pub fn remove_breakpoint(&mut self, id: BreakpointId) -> Result<(), Error> {
        self.stopped()?;
        let (breakpoint, last) = self
            .breakpoints
            .remove(id)
            .ok_or(Error::Misuse("no such breakpoint"))?;
        if last {
            let removed = self
                .exchange(&Request::RemoveBreakpoint(breakpoint.wire()))
                .and_then(|reply| ok("z", &reply));
            if let Err(error) = removed {
                self.breakpoints.restore(breakpoint);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Removes every breakpoint and watchpoint: the first error, the
    /// others removed still.
    pub(crate) fn remove_all_breakpoints(&mut self) -> Result<(), Error> {
        let ids: Vec<BreakpointId> = self.breakpoints.list().iter().map(|b| b.id).collect();
        let mut first = Ok(());
        for id in ids {
            let removed = self.remove_breakpoint(id);
            if first.is_ok() {
                first = removed;
            }
        }
        first
    }

    /// Takes our breakpoints at the current pc out of the program (a
    /// resume from there would stop on them again at once): the ones
    /// taken.
    pub(crate) fn lift_breakpoints_at_pc(&mut self) -> Result<Vec<Breakpoint>, Error> {
        let Some(pc) = self.read_pc()? else {
            return Ok(Vec::new());
        };
        let places = self.breakpoints.places_at(pc);
        for (at, place) in places.iter().enumerate() {
            let lifted = self
                .exchange(&Request::RemoveBreakpoint(place.wire()))
                .and_then(|reply| ok("z", &reply));
            if let Err(error) = lifted {
                self.put_back_breakpoints(places.get(..at).unwrap_or_default())?;
                return Err(error);
            }
        }
        Ok(places)
    }

    /// Puts breakpoints taken out of the program back.
    pub(crate) fn put_back_breakpoints(&mut self, lifted: &[Breakpoint]) -> Result<(), Error> {
        for place in lifted {
            let reply = self.exchange(&Request::InsertBreakpoint(place.wire()))?;
            ok(insert_name(place.kind), &reply)?;
        }
        Ok(())
    }
}

/// The `Z` request inserting `kind`, as an error names it.
fn insert_name(kind: BreakpointKind) -> &'static str {
    match kind {
        BreakpointKind::Software => "Z0 (software breakpoints)",
        BreakpointKind::Hardware => "Z1 (hardware breakpoints)",
        BreakpointKind::Watch {
            access: Access::Write,
            ..
        } => "Z2 (write watchpoints)",
        BreakpointKind::Watch {
            access: Access::Read,
            ..
        } => "Z3 (read watchpoints)",
        BreakpointKind::Watch {
            access: Access::Any,
            ..
        } => "Z4 (access watchpoints)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch(length: u64) -> BreakpointKind {
        BreakpointKind::Watch {
            access: Access::Any,
            length,
        }
    }

    #[test]
    fn watchpoints_are_one_register_of_aligned_bytes() {
        let breakpoints = Breakpoints::default();
        for length in [1, 2, 4, 8] {
            assert_eq!(breakpoints.check(0x1000, watch(length)), Ok(()), "{length}");
        }
        for length in [0, 3, 16] {
            assert_eq!(
                breakpoints.check(0x1000, watch(length)),
                Err(Refusal::Length(length))
            );
        }
        assert_eq!(
            breakpoints.check(0x1004, watch(8)),
            Err(Refusal::Alignment {
                address: 0x1004,
                length: 8
            })
        );
        assert_eq!(breakpoints.check(0x1004, watch(4)), Ok(()));
    }

    #[test]
    fn four_hardware_places_fill_the_slots_and_shared_places_count_once() {
        let mut breakpoints = Breakpoints::default();
        for address in [0x10, 0x20, 0x30] {
            assert_eq!(breakpoints.check(address, BreakpointKind::Hardware), Ok(()));
            breakpoints.add(address, BreakpointKind::Hardware);
        }
        let (fourth, first) = breakpoints.add(0x40, watch(8));
        assert!(first);
        assert_eq!(
            breakpoints.check(0x50, BreakpointKind::Hardware),
            Err(Refusal::Slots)
        );
        // Software breakpoints take no slot; a place already held shares it.
        assert_eq!(breakpoints.check(0x50, BreakpointKind::Software), Ok(()));
        assert_eq!(breakpoints.check(0x10, BreakpointKind::Hardware), Ok(()));
        let (again, first) = breakpoints.add(0x10, BreakpointKind::Hardware);
        assert!(!first);
        assert_eq!(
            breakpoints.check(0x50, BreakpointKind::Hardware),
            Err(Refusal::Slots)
        );
        // The shared place is removed from the stub with its last one.
        assert_eq!(breakpoints.remove(again).map(|(_, last)| last), Some(false));
        assert_eq!(breakpoints.remove(fourth).map(|(_, last)| last), Some(true));
        assert_eq!(breakpoints.check(0x50, BreakpointKind::Hardware), Ok(()));
        assert_eq!(breakpoints.remove(fourth), None);
    }

    #[test]
    fn stops_find_the_breakpoint_at_the_pc_and_the_watch_over_the_address() {
        let mut breakpoints = Breakpoints::default();
        let (software, _) = breakpoints.add(0x10, BreakpointKind::Software);
        let (hardware, _) = breakpoints.add(0x20, BreakpointKind::Hardware);
        let (watched, _) = breakpoints.add(0x100, watch(4));
        assert_eq!(breakpoints.at(0x10, Some(false)), Some(software));
        assert_eq!(breakpoints.at(0x10, Some(true)), None);
        assert_eq!(breakpoints.at(0x20, None), Some(hardware));
        assert_eq!(breakpoints.at(0x100, None), None);
        assert_eq!(breakpoints.watching(0x103), Some(watched));
        assert_eq!(breakpoints.watching(0x104), None);
        assert_eq!(breakpoints.watching(0xff), None);
    }
}

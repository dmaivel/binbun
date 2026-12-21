//! The frame: the accesses at known offsets from the entry stack pointer,
//! grouped into slots, and where each slot lives (a local, a stack
//! parameter, or memory in a `Frame` variable), as the module docs of
//! [`lower`](super) say.
//!
//! A `Frame` variable below the entry stack pointer whose address is a
//! call's argument at a declared parameter that states its extent
//! ([`Lowering::declared_target`]) is promoted to an object of that type
//! ([`Region::promoted`]) where nothing else could reach its bytes
//! ([`Lowering::promotions`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use binbun_ast::types::{Type, TypeId};
use binbun_semantics::ir::{Binary, RegisterId};
use binbun_ssa::groups::Groups;
use binbun_ssa::ir::{BlockId, Definition, InstId, Op, Terminator, Unknown, Value, ValueInfo};
use binbun_ssa::locations::Save;

use super::facts::{Kind, Lowering, Site};
use crate::mapping::{Source, StackAccess};
use crate::validate::Link;

/// The most values [`Lowering::saved`] looks at.
const SAVE_STEPS: usize = 4096;

/// The most block visits [`Lowering::reuses`] makes for one slot.
const REUSE_STEPS: usize = 1 << 16;

/// The most terms [`Lowering::scaled`] reads of one address.
const SCALED_TERMS: usize = 16;

/// Where a slot lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Home {
    /// A local variable.
    Local,
    /// A stack parameter.
    Parameter,
    /// Memory: bytes of a `Frame` variable ([`Region`]).
    Frame,
}

/// Accesses that overlap, transitively, or one reuse of such bytes
/// ([`Lowering::reuses`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts about one slot"
)]
pub(super) struct Slot {
    /// Its first byte, from the entry stack pointer.
    pub(super) offset: i64,
    /// Past its last byte.
    pub(super) end: i64,
    /// Whether every access is the whole slot.
    pub(super) shape: bool,
    /// Whether some access is the whole slot (every access, where
    /// `shape`); the others are inside it.
    pub(super) whole: bool,
    /// Whether an access writes it.
    pub(super) written: bool,
    /// Whether an access reads it (a load, a call's stack argument).
    pub(super) read: bool,
    /// Whether an address used as a value may reach its bytes (or the
    /// stack escapes): it lives in memory but where it only saves a
    /// register ([`Lowering::reach`]).
    pub(super) reached: bool,
    /// Where it lives.
    pub(super) home: Home,
}

impl Slot {
    /// Its size in bytes (of one shape: every access's; else the span of
    /// its accesses).
    pub(super) fn bytes(&self) -> u64 {
        self.end.abs_diff(self.offset)
    }
}

/// The bytes of one `Frame` variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Region {
    /// Its first byte, from the entry stack pointer.
    pub(super) offset: i64,
    /// Its size in bytes.
    pub(super) bytes: u64,
    /// Whether it is one slot of one shape that fits a value (accessed as
    /// the variable itself, not through its address).
    pub(super) whole: bool,
    /// The declared type of the object it is, if promoted: its bytes are
    /// exactly that type's.
    pub(super) promoted: Option<TypeId>,
    /// Whether it is memory an address used as a value may reach (else
    /// one slot's own variable, as in a frame no address escapes).
    pub(super) memory: bool,
    /// Whether it is one object as the assumptions take them
    /// ([`Frame::objects`]): a slot accessed at its first byte only, and
    /// bytes past it, are a buffer, no frame struct.
    pub(super) object: bool,
    /// The size of its elements where it is such an object that is an
    /// array of scalars the function indexes ([`Frame::objects`]).
    pub(super) element: Option<u64>,
}

impl Region {
    /// Whether it holds byte `offset`.
    pub(super) fn contains(&self, offset: i64) -> bool {
        offset >= self.offset && offset.abs_diff(self.offset) < self.bytes
    }

    /// Past its last byte.
    pub(super) fn end(&self) -> i64 {
        self.offset.saturating_add_unsigned(self.bytes)
    }
}

/// The frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts about one frame"
)]
pub(super) struct Frame {
    /// Whether a stack address is used as a value or the stack escapes:
    /// the slots such an address may reach are memory ([`Slot::reached`]).
    pub(super) memory: bool,
    /// How far each address used as a value may reach, by its offset:
    /// past the last byte (`i64::MAX`: any byte above it).
    pub(super) reach: BTreeMap<i64, i64>,
    /// Whether the stack escapes: every slot is reached.
    pub(super) escaped: bool,
    /// Whether an address below the entry stack pointer that nothing
    /// bounds may step back from where it points (`container_of`) in code
    /// it is passed or stored to, the function's own code steps back from
    /// none ([`Lowering::steps_back_itself`]) and nothing else makes the
    /// stack escape: every slot is reached unless the assumptions take
    /// no such code steps back
    /// ([`Context::assume_forward_reach`](crate::lower::Context::assume_forward_reach)).
    pub(super) steps_back: bool,
    /// The slots, by offset.
    pub(super) slots: Vec<Slot>,
    /// The slot each load and store at a known offset accesses.
    pub(super) accesses: BTreeMap<InstId, usize>,
    /// The slot each stack argument of a call reads, by site and
    /// argument.
    pub(super) arguments: BTreeMap<(Site, usize), usize>,
    /// The loads that may read what the caller left in a slot of its
    /// argument area: no store of the whole slot comes before the read on
    /// some path from the entry ([`Lowering::unwritten_reads`]).
    pub(super) entry_reads: BTreeSet<InstId>,
    /// The stack arguments of calls that may read it, by site and
    /// argument (a tail call passing on an argument in place).
    pub(super) entry_arguments: BTreeSet<(Site, usize)>,
    /// The stores of a call's return address (pushed by the call): not
    /// lowered.
    pub(super) pushes: BTreeSet<InstId>,
    /// The calls made on a stack other than the function's own frame
    /// (`stack_tricks`): a `StackTrick` escape before each.
    pub(super) tricks: BTreeSet<Site>,
    /// The `Frame` variables.
    pub(super) regions: Vec<Region>,
    /// The region of each slot that lives in memory.
    pub(super) region_of: BTreeMap<usize, usize>,
    /// Whether a store writes the return address's bytes.
    pub(super) return_written: bool,
    /// The objects promoted out of the frame's memory: their bytes (first,
    /// past the last) and declared type.
    pub(super) promoted: Vec<(i64, i64, TypeId)>,
    /// The bytes of the return address (where a call leaves it on the
    /// stack): the canonical frame address, 16-byte aligned by the ABI,
    /// is this far above the entry stack pointer.
    pub(super) link: i64,
    /// The highest stack pointer at a call, from the entry stack pointer
    /// (`i64::MIN` without calls; `None` if one is not at a known offset).
    pub(super) call_top: Option<i64>,
    /// The offsets of the stack addresses used as values
    /// ([`Lowering::taken`]).
    pub(super) taken: Vec<i64>,
}

/// One access at a known offset.
struct Access {
    offset: i64,
    bytes: u16,
    write: bool,
    /// For a store: the value stored.
    value: Option<Value>,
    at: At,
}

/// What makes an access.
#[derive(Clone, Copy)]
enum At {
    Inst(InstId),
    Argument(Site, usize),
}

/// How a value may be computed from the entry stack pointer.
#[derive(Clone, Copy)]
enum Candidate {
    /// A pure operation.
    Pure(InstId),
    /// Parameter `index` of a block.
    Phi(BlockId, usize),
    /// A load of these bytes of the own frame (first, past the last).
    Load(i64, i64),
}

/// A store at a known stack offset: its first byte, past its last, and the
/// value stored.
type StackStore = (i64, i64, Value);

/// The offsets of the stack addresses used as values ([`Lowering::uses`]):
/// those used otherwise than as a call's register argument; those passed
/// as one, with the type a declared parameter points to; and of those,
/// the ones passed where one points to bytes.
type Uses = (Vec<i64>, Vec<(i64, Option<TypeId>)>, BTreeSet<i64>);

/// Where the objects at the stack addresses used as values end, as the
/// C under assumptions assumes them
/// ([`Context::assume_forward_reach`](crate::lower::Context::assume_forward_reach)):
/// an address the function passes or stores reaches only its own object
/// ([`Frame::objects`]).
#[derive(Clone, Debug, Default)]
struct Objects {
    /// The offsets of the addresses used as values below the entry stack
    /// pointer: each the first byte of an object.
    anchors: BTreeSet<i64>,
    /// Bytes known to be one object (first, past the last): what a
    /// declared parameter points to, an array as far as its index is
    /// bounded, a debug information's variable, what a bounded address
    /// reaches (a variadic definition's save area and `va_list`).
    known: Vec<(i64, i64)>,
    /// The anchors whose object is a buffer of a length nothing states:
    /// passed where a declared parameter points to bytes (`char *`,
    /// `void *`: `read`, `fgets`, `memset`), or indexed with no bound.
    buffers: BTreeSet<i64>,
    /// The size of the elements of the arrays of scalars the function
    /// indexes, by the offset an index of 0 reaches
    /// ([`Lowering::indexed`]).
    elements: BTreeMap<i64, u64>,
}

impl Frame {
    /// Records the reads `unwritten` as reading what the caller left.
    fn read_at_entry(&mut self, unwritten: Vec<At>) {
        for at in unwritten {
            match at {
                At::Inst(inst) => {
                    self.entry_reads.insert(inst);
                }
                At::Argument(site, argument) => {
                    self.entry_arguments.insert((site, argument));
                }
            }
        }
    }

    /// The region holding byte `offset`, if one does.
    pub(super) fn region_at(&self, offset: i64) -> Option<usize> {
        self.regions
            .iter()
            .position(|region| region.contains(offset))
    }

    /// Whether region `index` is a frame struct: memory below the entry
    /// stack pointer, not one value, not a promoted object, not the
    /// `va_list` at `list`, holding a slot in memory and more than its
    /// bytes: more than one slot, one above its first byte, or (but in
    /// an [`object`](Region::object), a buffer) one at its first byte
    /// and bytes past it. One that is exactly a slot is that slot's
    /// variable; one holding none, bytes.
    pub(super) fn is_struct(&self, index: usize, list: Option<i64>) -> bool {
        self.regions.get(index).is_some_and(|region| {
            region.memory
                && region.end() <= 0
                && !region.whole
                && region.promoted.is_none()
                && list != Some(region.offset)
                && region.element.is_none()
                && {
                    let mut inside = self.slots.iter().filter(|slot| {
                        slot.home == Home::Frame
                            && slot.offset >= region.offset
                            && slot.end <= region.end()
                    });
                    match (inside.next(), inside.next()) {
                        (Some(slot), None) => {
                            slot.offset != region.offset
                                || (!region.object && slot.end != region.end())
                        }
                        (Some(_), Some(_)) => true,
                        (None, _) => false,
                    }
                }
        })
    }

    /// The `Frame` variables without the bytes `hole`, and with the bytes
    /// `own` (if any) one of their own (a variadic definition's save area
    /// and `va_list`, [`Plan`](super::variadic::Plan)). A promoted object
    /// cut is no longer one.
    pub(super) fn cut(&mut self, hole: (i64, i64), own: Option<(i64, i64)>) {
        let mut regions = Vec::new();
        for region in &self.regions {
            let end = region.offset.saturating_add_unsigned(region.bytes);
            let mut bounds: Vec<i64> = [Some(hole), own]
                .into_iter()
                .flatten()
                .flat_map(|(start, end)| [start, end])
                .filter(|&bound| bound > region.offset && bound < end)
                .chain([end])
                .collect();
            bounds.sort_unstable();
            bounds.dedup();
            let inside = region.offset < hole.1 && hole.0 < end;
            if region.promoted.is_some() && bounds.len() == 1 && !inside {
                regions.push(*region);
                continue;
            }
            let mut at = region.offset;
            for bound in bounds {
                if at < hole.0 || bound > hole.1 {
                    regions.push(Region {
                        object: region.object,
                        element: region
                            .element
                            .filter(|_| at == region.offset && bound == end),
                        ..self.span(at, bound, region.memory)
                    });
                }
                at = bound;
            }
        }
        self.regions = regions;
        let kept: Vec<(i64, i64)> = self
            .regions
            .iter()
            .filter(|region| region.promoted.is_some())
            .map(|region| (region.offset, region.end()))
            .collect();
        self.promoted
            .retain(|&(start, end, _)| kept.contains(&(start, end)));
        self.finish(own.map(|(start, _)| start));
    }

    /// Past the last byte the object at the highest address below the
    /// entry stack pointer that may reach any byte above it
    /// ([`Frame::reach`]) may have. Nothing says where
    /// an object known only by its address ends, and what is given the
    /// address may write all of it (`char buf[40]; gets(buf);` accesses no
    /// byte of `buf` itself): a `Frame` variable that ended at the last
    /// byte the function accesses would be an object too small in C. It
    /// ends before the next thing above that is not its bytes: a local
    /// (in a frame that is memory, a saved register) or a promoted
    /// object, else at the entry stack pointer. The objects at the
    /// addresses below are inside the span up to that one. `None` where
    /// the frame is not memory, no address is taken there, or the highest
    /// is a promoted object's (its type states its extent).
    fn taken_end(&self) -> Option<i64> {
        if !self.memory {
            return None;
        }
        let top = self
            .reach
            .iter()
            .filter(|&(&offset, &far)| offset < 0 && far == i64::MAX)
            .map(|(&offset, _)| offset)
            .max()?;
        if self
            .promoted
            .iter()
            .any(|&(start, end, _)| start <= top && top < end)
        {
            return None;
        }
        let above = self
            .slots
            .iter()
            .filter(|slot| slot.home == Home::Local)
            .map(|slot| slot.offset)
            .chain(self.promoted.iter().map(|&(start, ..)| start))
            .filter(|&start| start > top)
            .min();
        Some(above.unwrap_or(0).min(0))
    }

    /// The `Frame` variable of the bytes `start..end`, memory or not: one
    /// value where it is exactly one slot of one shape of at most 64
    /// bytes.
    fn span(&self, start: i64, end: i64, memory: bool) -> Region {
        let bytes = end.abs_diff(start);
        let whole = self.slots.iter().any(|slot| {
            slot.home == Home::Frame
                && slot.shape
                && slot.offset == start
                && slot.end == end
                && bytes <= 64
        });
        Region {
            offset: start,
            bytes,
            whole,
            promoted: None,
            memory,
            object: false,
            element: None,
        }
    }

    /// The regions made final: each that will be a frame struct (but the
    /// one at `list`) starts on the ABI's 16-byte grid (the canonical frame
    /// address's alignment), so its fields sit at their natural alignment
    /// from the struct's start as they do in the stack: it takes the bytes
    /// below it down to the grid where those are no slot's, no other
    /// region's, and every call's stack pointer is at or below them (the
    /// function's own padding: no call's push and no callee writes them);
    /// then the region of each slot in memory.
    fn finish(&mut self, list: Option<i64>) {
        for index in 0..self.regions.len() {
            let Some(&region) = self.regions.get(index) else {
                continue;
            };
            let grid = (region.offset + self.link).rem_euclid(16);
            let start = region.offset - grid;
            let free = !self
                .slots
                .iter()
                .any(|slot| slot.offset < region.offset && start < slot.end)
                && !self
                    .regions
                    .iter()
                    .any(|other| other.offset < region.offset && start < other.end());
            let below = self.call_top.is_some_and(|top| top <= start);
            if grid > 0
                && free
                && below
                && self.is_struct(index, list)
                && let Some(widened) = self.regions.get_mut(index)
            {
                widened.offset = start;
                widened.bytes = widened.bytes.saturating_add(grid.unsigned_abs());
            }
        }
        self.region_of.clear();
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.home == Home::Frame
                && let Some(region) = self.region_at(slot.offset)
            {
                self.region_of.insert(index, region);
            }
        }
    }
}

/// The accesses that overlap, transitively, grouped (as indices into
/// `accesses`), by offset.
fn overlapping(accesses: &[Access]) -> Vec<Vec<usize>> {
    let mut order: Vec<usize> = (0..accesses.len()).collect();
    order.sort_by_key(|&index| accesses.get(index).map(|a| (a.offset, a.bytes)));
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut end = i64::MIN;
    for index in order {
        let Some(access) = accesses.get(index) else {
            continue;
        };
        let last = groups.last_mut();
        match last {
            Some(group) if access.offset < end => group.push(index),
            Some(_) | None => groups.push(alloc::vec![index]),
        }
        end = end.max(access.offset + i64::from(access.bytes));
    }
    groups
}

/// A use of an L1 value ([`Lowering::steps_back_itself`]).
#[derive(Clone, Copy)]
enum Use {
    /// An instruction's operand.
    Inst(InstId),
    /// An argument of a block parameter.
    Param(Value),
    /// The address of an indirect jump.
    Jump,
}

/// What a use makes of a value computed from a stack address
/// ([`Lowering::steps_back_itself`]).
enum Through {
    /// Nothing that reaches memory.
    Nothing,
    /// Another such value, maybe below the address if `true`.
    Value(Value, bool),
    /// A reach of memory that may be below the address.
    Reaches,
}

/// How far each stack address used as a value, at `offsets`, may reach,
/// by its offset (see [`Frame::reach`]): one inside a range of `bounded`,
/// to its end; any other, any byte above it. Each range of `bounded` is
/// reached too: an object of its own (the save area, the `va_list`),
/// whatever reads its bytes.
fn reach(offsets: &[i64], bounded: &[(i64, i64)]) -> BTreeMap<i64, i64> {
    let mut reach: BTreeMap<i64, i64> = BTreeMap::new();
    let mut widen = |offset: i64, far: i64| {
        let entry = reach.entry(offset).or_insert(far);
        *entry = (*entry).max(far);
    };
    for &offset in offsets {
        let far = bounded
            .iter()
            .find(|&&(start, end)| start <= offset && offset < end)
            .map_or(i64::MAX, |&(_, end)| end);
        widen(offset, far);
    }
    for &(start, end) in bounded {
        widen(start, end);
    }
    reach
}

/// Whether one of the addresses of `reach` below the entry stack pointer
/// is bounded by nothing: what is given it may step back from it (an
/// enclosing object's `container_of`) to any byte below, so every slot is
/// memory ([`Frame::steps_back`]).
fn steps_back(reach: &BTreeMap<i64, i64>) -> bool {
    reach
        .iter()
        .any(|(&offset, &far)| offset < 0 && far == i64::MAX)
}

/// Whether every access of `members`, the slot `offset..end`, is of the
/// whole slot but reads of its parts as calls' stack arguments (pushed as
/// 8 bytes, passed as 4): a variable's value, the arguments its bits. A
/// spill slot a function also loads in part is often one several values
/// share, and stays memory.
fn passed_in_parts(members: &[&Access], offset: i64, end: i64) -> bool {
    members.iter().all(|access| {
        let whole = access.offset == offset && access.offset + i64::from(access.bytes) == end;
        whole || (!access.write && matches!(access.at, At::Argument(..)))
    })
}

/// The bytes `members` access: the first, past the last.
fn extent(members: &[&Access]) -> (i64, i64) {
    let offset = members.iter().map(|a| a.offset).min().unwrap_or(0);
    let end = members
        .iter()
        .map(|a| a.offset + i64::from(a.bytes))
        .max()
        .unwrap_or(offset);
    (offset, end)
}

/// Whether the accesses `members` of the bytes `offset..end` are those of
/// one value: written, and every access of all of them (or read in parts
/// only as calls' stack arguments, [`passed_in_parts`]).
fn one_value(members: &[&Access], offset: i64, end: i64) -> bool {
    let whole = |a: &&Access| a.offset == offset && a.offset + i64::from(a.bytes) == end;
    members.iter().any(|a| a.write)
        && (members.iter().all(whole) || passed_in_parts(members, offset, end))
}

/// The root of `index` in the forest `parent` (halving the path).
fn root(parent: &mut [usize], mut index: usize) -> usize {
    loop {
        let up = parent.get(index).copied().unwrap_or(index);
        if up == index {
            return index;
        }
        let grand = parent.get(up).copied().unwrap_or(up);
        if let Some(link) = parent.get_mut(index) {
            *link = grand;
        }
        index = grand;
    }
}

/// Whether those of `slots` (by offset) in the object `bytes` read as a
/// struct's fields, not as pieces of an array or a string the function
/// writes: each at a multiple of its size (of 8 bytes, a wider one), none
/// with an address of `taken` past its first byte, one at least no wider
/// than 8 bytes (a `sigset_t` is cleared 16 at a time), and the last no
/// single byte after bytes no slot holds (a string's NUL).
fn fields(slots: &[&Slot], bytes: Range<i64>, mut taken: impl Iterator<Item = i64>) -> bool {
    let inside: Vec<&&Slot> = slots
        .iter()
        .filter(|slot| slot.offset >= bytes.start && slot.end <= bytes.end)
        .collect();
    let aligned = |slot: &Slot| {
        let size = slot.bytes().min(8);
        size.is_power_of_two() && slot.offset.unsigned_abs().is_multiple_of(size)
    };
    let ends_string = match inside.as_slice() {
        [.., before, last] => last.bytes() == 1 && before.end < last.offset,
        [_] | [] => false,
    };
    inside.iter().all(|slot| aligned(slot))
        && inside.iter().any(|slot| slot.bytes() <= 8)
        && !ends_string
        && !taken.any(|at| inside.iter().any(|slot| slot.offset < at && at < slot.end))
}

/// The first byte of the lowest of `slots` (by offset) below `anchor`
/// that the function writes and never reads itself, if one is, and
/// whether every slot from it up to `anchor` is such a slot
/// ([`Frame::objects`]).
fn written_below(slots: &[&Slot], anchor: i64) -> Option<(i64, bool)> {
    let below: Vec<&&Slot> = slots.iter().filter(|slot| slot.end <= anchor).collect();
    let lowest = below.iter().position(|slot| slot.written && !slot.read)?;
    let first = below.get(lowest)?.offset;
    let only = below
        .iter()
        .skip(lowest)
        .all(|slot| slot.written && !slot.read);
    Some((first, only))
}

impl Lowering<'_, '_> {
    /// The frame: its accesses, slots and regions. `bounded`: addresses
    /// known to reach only as far as a given byte (a recognised
    /// `va_start`'s save area and `va_list`, [`Lowering::find_variadic`]),
    /// by their offset: first, past the last.
    pub(super) fn build_frame(&mut self, bounded: &[(i64, i64)]) {
        let pushes = self.pushes();
        let tricks = self.stack_tricks();
        let accesses = self.accesses(&pushes);
        let (others, passed, buffers) = self.uses(&tricks);
        let offsets: Vec<i64> = others
            .iter()
            .copied()
            .chain(passed.iter().map(|&(offset, _)| offset))
            .collect();
        let reach = reach(&offsets, bounded);
        let unseen = self.unseen(&reach);
        // The function's own code stepping back is no assumption's.
        let itself = steps_back(&reach) && self.steps_back_itself(&tricks);
        let steps_back = !unseen && !itself && steps_back(&reach);
        let escaped = unseen || itself || (steps_back && !self.cx.assume_forward_reach);
        let memory = !offsets.is_empty() || escaped;
        let link = i64::from(self.cx.link_bytes());
        let shadow = link + i64::from(self.cx.convention.shadow);
        let mut frame = Frame {
            memory,
            escaped,
            steps_back,
            pushes,
            tricks,
            link,
            call_top: self.call_top(),
            return_written: accesses
                .iter()
                .any(|a| a.write && a.offset < link && a.offset + i64::from(a.bytes) > 0),
            ..Frame::default()
        };
        // Where each instruction is, made on first use ([`Self::places`]).
        let mut places = None;
        for group in &overlapping(&accesses) {
            let members: Vec<&Access> = group.iter().filter_map(|&i| accesses.get(i)).collect();
            if members.is_empty() {
                continue;
            }
            let (offset, end) = extent(&members);
            // An address used as a value reaches its bytes: they are
            // memory (a slot no such address reaches lives as it would in
            // a frame where none escapes).
            let reached = escaped || reach.iter().any(|(&at, &far)| at < end && far > offset);
            // The callee's own bytes: below the entry stack pointer, or in
            // the space the caller reserves for it above the return
            // address (Microsoft x64's home space).
            let own = end <= 0 || (offset >= link && end <= shadow);
            let parts = if !reached && own && end - offset <= 64 {
                let places = places.get_or_insert_with(|| self.places());
                self.reuses(members, places.as_deref())
            } else {
                alloc::vec![members]
            };
            for members in parts {
                self.add_slot(&mut frame, &members, own, reached, shadow);
            }
        }
        if memory {
            frame.promoted = self.promotions(&frame.slots, &others, &passed, bounded);
        }
        frame.reach = reach;
        let objects = (self.cx.assume_forward_reach && !escaped)
            .then(|| self.objects(&frame.reach, &passed, buffers));
        frame.regions(objects.as_ref());
        frame.taken = offsets;
        self.frame = frame;
    }

    /// The objects at the stack addresses used as values below the entry
    /// stack pointer (`reach`'s; `passed`: those passed at a call's
    /// register argument, with the type a declared parameter points to;
    /// `buffers`: those passed where one points to bytes), as the reading
    /// view assumes them ([`Objects`]).
    fn objects(
        &self,
        reach: &BTreeMap<i64, i64>,
        passed: &[(i64, Option<TypeId>)],
        buffers: BTreeSet<i64>,
    ) -> Objects {
        let mut objects = Objects {
            buffers,
            ..Objects::default()
        };
        objects
            .anchors
            .extend(reach.keys().copied().filter(|&offset| offset < 0));
        // An object of its own (the save area, the `va_list`).
        objects.known.extend(
            reach
                .iter()
                .filter(|&(&offset, &far)| offset < 0 && far != i64::MAX)
                .map(|(&offset, &far)| (offset, far)),
        );
        for &(offset, target) in passed {
            if let Some(bytes) = target
                .and_then(|target| self.types.width(target))
                .and_then(|width| i64::try_from(width / 8).ok())
            {
                objects.known.push((offset, offset.saturating_add(bytes)));
            }
        }
        for &(start, size) in self.indexed().keys() {
            if start < 0 {
                objects.elements.insert(start, size);
            }
        }
        // An index reaches every byte up to its bound's, or with none, as
        // far as a buffer does.
        for (start, far) in self.index_reaches() {
            if start >= 0 {
                continue;
            }
            objects.anchors.insert(start);
            match far {
                Some(far) => objects.known.push((start, far)),
                None => {
                    objects.buffers.insert(start);
                }
            }
        }
        if let Some(debug) = &self.debug {
            objects.known.extend(debug.locals.iter().map(|local| {
                (
                    local.offset,
                    local.offset.saturating_add_unsigned(local.bytes),
                )
            }));
        }
        objects
    }

    /// The slot of the accesses `members` (`own`: in the function's own
    /// bytes; `reached`: by an address used as a value) added to `frame`,
    /// with where it lives.
    fn add_slot(
        &self,
        frame: &mut Frame,
        members: &[&Access],
        own: bool,
        reached: bool,
        shadow: i64,
    ) {
        let link = frame.link;
        let (offset, end) = extent(members);
        let is_whole = |a: &&Access| a.offset == offset && a.offset + i64::from(a.bytes) == end;
        let (shape, whole) = (members.iter().all(is_whole), members.iter().any(is_whole));
        let written = members.iter().any(|a| a.write);
        let read = members.iter().any(|a| !a.write);
        let parts = written && passed_in_parts(members, offset, end);
        let mut register = None;
        let saves = members.iter().filter(|a| a.write).all(|a| {
            a.value
                .and_then(|v| self.saved(v, offset, end))
                .is_some_and(|saved| *register.get_or_insert(saved) == saved)
        });
        let in_link = offset < link && end > 0;
        let unwritten = self.unwritten_reads(members, offset, end, shadow);
        let home = if in_link || end - offset > 64 {
            Home::Frame
        } else if !reached && (shape || parts) && own && written {
            Home::Local
        } else if !reached
            && shape
            && offset >= shadow
            && !written
            && !self.declared_parts(offset, end)
        {
            Home::Parameter
        } else if reached && shape && own && written && saves {
            Home::Local
        } else {
            Home::Frame
        };
        let index = frame.slots.len();
        frame.slots.push(Slot {
            offset,
            end,
            shape,
            whole,
            written,
            read,
            reached,
            home,
        });
        frame.read_at_entry(unwritten);
        for access in members {
            match access.at {
                At::Inst(inst) => {
                    frame.accesses.insert(inst, index);
                }
                At::Argument(site, argument) => {
                    frame.arguments.insert((site, argument), index);
                }
            }
        }
    }

    /// The slots the overlapping accesses `members` are, in the function's
    /// own bytes no address used as a value reaches (so that only they
    /// read and write those bytes): one per reuse of the bytes
    /// ([`Self::webs`]) that is one value's ([`one_value`]: a compiler
    /// sharing a spill slot among values, of one type or of several: a
    /// `sqlite3_context *` saved across one call, a `JsonParse *` across
    /// another) where every reuse is; else all of them one slot (in
    /// memory, whose bytes are then that slot's alone).
    fn reuses<'m>(
        &self,
        members: Vec<&'m Access>,
        places: Option<&[Option<(u32, u32)>]>,
    ) -> Vec<Vec<&'m Access>> {
        let Some(webs) = places.and_then(|places| self.webs(&members, places)) else {
            return alloc::vec![members];
        };
        let mut slots: Vec<Vec<&Access>> = Vec::new();
        for web in webs {
            let web: Vec<&Access> = web
                .iter()
                .filter_map(|&i| members.get(i).copied())
                .collect();
            let (offset, end) = extent(&web);
            if !one_value(&web, offset, end) {
                return alloc::vec![members];
            }
            slots.push(web);
        }
        slots.sort_by_key(|slot| extent(slot));
        slots
    }

    /// The reuses of the bytes the accesses `members` (one slot's, which
    /// alone read and write them) make, as indices into `members`: each
    /// read (a load, a call's stack argument) with every store that may
    /// have written one of its bytes last on some path from the entry,
    /// joined transitively. `None` where that is one reuse, an access is
    /// in no block lowered, a jump goes where nothing is known, or the walk
    /// passes [`REUSE_STEPS`].
    fn webs(&self, members: &[&Access], places: &[Option<(u32, u32)>]) -> Option<Vec<Vec<usize>>> {
        let order = self.order(members, places)?;
        // The slot's bytes in runs no access starts or ends within: a
        // run's bytes are written and read together, so one set of stores
        // stands for each of them. Each member's runs.
        let mut cuts: Vec<i64> = members
            .iter()
            .flat_map(|access| [access.offset, access.offset + i64::from(access.bytes)])
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        let runs = cuts.len().saturating_sub(1);
        let spans = members
            .iter()
            .map(|access| {
                let first = cuts.binary_search(&access.offset).ok()?;
                let last = cuts
                    .binary_search(&(access.offset + i64::from(access.bytes)))
                    .ok()?;
                Some((first, last))
            })
            .collect::<Option<Vec<(usize, usize)>>>()?;
        // The stores that may have written each run last, where each
        // block starts: per run, a set of members as bits (`words` words).
        let words = members.len().div_ceil(64);
        let mut start: Vec<Option<Vec<u64>>> = vec![None; self.l1.blocks.len()];
        *start.first_mut()? = Some(vec![0; runs * words]);
        let mut reaching: Vec<u64> = vec![0; members.len() * words];
        let mut state: Vec<u64> = Vec::with_capacity(runs * words);
        let mut work = vec![BlockId(0)];
        let mut steps = 0;
        while let Some(id) = work.pop() {
            steps += 1;
            if steps > REUSE_STEPS {
                return None;
            }
            let Some(Some(known)) = start.get(id.0 as usize) else {
                continue;
            };
            state.clear();
            state.extend_from_slice(known);
            for &index in order.get(id.0 as usize) {
                let access = members.get(index)?;
                let &(first, last) = spans.get(index)?;
                let touched = state.get_mut(first * words..last * words)?;
                if access.write {
                    touched.fill(0);
                    for byte in touched.chunks_exact_mut(words) {
                        *byte.get_mut(index / 64)? |= 1 << (index % 64);
                    }
                } else {
                    let into = reaching.get_mut(index * words..(index + 1) * words)?;
                    for byte in touched.chunks_exact(words) {
                        for (into, &from) in into.iter_mut().zip(byte) {
                            *into |= from;
                        }
                    }
                }
            }
            let Some(block) = self.l1.block(id) else {
                continue;
            };
            for target in block.terminator.targets() {
                let Some(slot) = start.get_mut(target.block.0 as usize) else {
                    continue;
                };
                let changed = if let Some(known) = slot {
                    let mut changed = false;
                    for (into, &from) in known.iter_mut().zip(&state) {
                        changed |= from & !*into != 0;
                        *into |= from;
                    }
                    changed
                } else {
                    *slot = Some(state.clone());
                    true
                };
                if changed {
                    work.push(target.block);
                }
            }
        }
        let mut parent: Vec<usize> = (0..members.len()).collect();
        for (read, stores) in reaching.chunks_exact(words).enumerate() {
            for store in (0..members.len())
                .filter(|&i| stores.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1))
            {
                let (a, b) = (root(&mut parent, read), root(&mut parent, store));
                if let Some(link) = parent.get_mut(a.max(b)) {
                    *link = a.min(b);
                }
            }
        }
        let mut webs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for index in 0..members.len() {
            webs.entry(root(&mut parent, index))
                .or_default()
                .push(index);
        }
        (webs.len() > 1).then(|| webs.into_values().collect())
    }

    /// Whether a stack address escapes where the frame does not see it
    /// used as a value (no reach of its own in `reach`): every slot is
    /// memory.
    fn unseen(&self, reach: &BTreeMap<i64, i64>) -> bool {
        self.stack
            .escaping()
            .iter()
            .any(|offset| !reach.contains_key(offset))
    }

    /// Whether the function's own code may reach a byte below a stack
    /// address below the entry stack pointer: a value it computes from
    /// one, other than another such address, by anything but adding
    /// constants that are not negative (through block parameters, and
    /// the arm a constant condition chooses: `rep stos`'s step by the
    /// clear direction flag), is accessed, stored, passed or joined in a
    /// block parameter (compared, as an alignment check does, it reaches
    /// nothing); or one is jumped to or given to an instruction without
    /// semantics, or a call is made on another stack (`tricks`). Passing
    /// one to a call, storing or returning it are not its own code: what
    /// is done with it there is the assumption
    /// ([`Context::assume_forward_reach`](crate::lower::Context::assume_forward_reach)).
    fn steps_back_itself(&self, tricks: &BTreeSet<Site>) -> bool {
        if !tricks.is_empty() {
            return true;
        }
        // Each value computed from a stack address below the entry, and
        // whether it may be below it.
        let mut seen: BTreeMap<Value, bool> = BTreeMap::new();
        let mut work: Vec<(Value, bool)> = (0..self.l1.values.len())
            .filter_map(|index| u32::try_from(index).ok().map(Value))
            .filter(|&v| self.canonical(v) == v && self.address(v).is_some_and(|o| o < 0))
            .map(|v| (v, false))
            .collect();
        if work.is_empty() {
            return false;
        }
        let users = self.value_uses();
        while let Some((v, back)) = work.pop() {
            // Again where it may be below now and was not.
            if seen.get(&v).is_some_and(|&was| was || !back) {
                continue;
            }
            seen.insert(v, back);
            for &user in users.get(v.0 as usize) {
                match user {
                    Use::Jump => return true,
                    Use::Param(parameter) => {
                        if back {
                            return true;
                        }
                        let parameter = self.canonical(parameter);
                        if self.address(parameter).is_none() {
                            work.push((parameter, false));
                        }
                    }
                    Use::Inst(inst) => match self.through(inst, v, back) {
                        Through::Nothing => {}
                        Through::Value(r, below) => work.push((r, below)),
                        Through::Reaches => return true,
                    },
                }
            }
        }
        false
    }

    /// Each block's accesses of `members`, in order (by block, then
    /// instruction, a tail call's arguments after the block's
    /// instructions, then member), as indices into `members`; `None` where
    /// one is in no block lowered. `places`: [`Self::places`].
    fn order(&self, members: &[&Access], places: &[Option<(u32, u32)>]) -> Option<Groups<usize>> {
        let mut sorted: Vec<(u32, u32, usize)> = Vec::with_capacity(members.len());
        for (index, access) in members.iter().enumerate() {
            let (block, position) = match access.at {
                At::Inst(inst) | At::Argument(Site::Call(inst), _) => {
                    *places.get(inst.0 as usize)?.as_ref()?
                }
                At::Argument(Site::Tail(block), _) => {
                    if !self.reached(block) {
                        return None;
                    }
                    (block.0, u32::MAX)
                }
            };
            sorted.push((block, position, index));
        }
        sorted.sort_unstable();
        Some(Groups::new(
            self.l1.blocks.len(),
            sorted
                .iter()
                .map(|&(block, _, index)| (block as usize, index)),
        ))
    }

    /// Each instruction's block and position in it, for those of the blocks
    /// lowered ([`Self::webs`]); `None` where a lowered block jumps where
    /// nothing is known (no reuse is then told apart).
    fn places(&self) -> Option<Vec<Option<(u32, u32)>>> {
        let mut places = vec![None; self.l1.insts.len()];
        for (id, block) in self.blocks() {
            if matches!(&block.terminator, Terminator::IndirectJump { targets, .. } if targets.is_empty())
            {
                return None;
            }
            for (position, inst) in (0..).zip(&block.insts) {
                if let Some(place) = places.get_mut(inst.0 as usize) {
                    *place = Some((id.0, position));
                }
            }
        }
        Some(places)
    }

    /// Each canonical value's uses: the instructions with it as an
    /// operand, the block parameters it is an argument of, an indirect
    /// jump to it.
    fn value_uses(&self) -> Groups<Use> {
        let mut uses: Vec<(usize, Use)> = Vec::new();
        for (_, block) in self.blocks() {
            for &inst in &block.insts {
                let Some(i) = self.l1.inst(inst) else {
                    continue;
                };
                for operand in i.op.operands() {
                    uses.push((self.canonical(operand).0 as usize, Use::Inst(inst)));
                }
            }
            if let Terminator::IndirectJump { address, .. } = block.terminator {
                uses.push((self.canonical(address).0 as usize, Use::Jump));
            }
            for target in block.terminator.targets() {
                let parameters = self
                    .l1
                    .block(target.block)
                    .map_or(&[][..], |b| b.parameters.as_slice());
                for (&argument, &parameter) in target.arguments.iter().zip(parameters) {
                    uses.push((self.canonical(argument).0 as usize, Use::Param(parameter)));
                }
            }
        }
        Groups::new(self.l1.values.len(), uses.iter().copied())
    }

    /// What instruction `inst` makes of `v`, a value computed from a stack
    /// address (`back`: maybe below it) that it uses
    /// ([`Self::steps_back_itself`]).
    fn through(&self, inst: InstId, v: Value, back: bool) -> Through {
        let Some(i) = self.l1.inst(inst) else {
            return Through::Nothing;
        };
        // A result that is a stack address is accessed at its own offset;
        // one narrower than an address is none.
        let derived = i
            .results
            .first()
            .map(|&result| self.canonical(result))
            .filter(|&result| self.address(result).is_none() && self.width(result) >= self.pointer);
        match &i.op {
            Op::Binary(op @ (Binary::Add | Binary::Sub), a, b) => {
                let Some(result) = derived else {
                    return Through::Nothing;
                };
                let (left, right) = (self.canonical(*a), self.canonical(*b));
                let other = if left == v { right } else { left };
                let added = if *op == Binary::Add {
                    self.signed_constant(other)
                } else if left == v {
                    self.signed_constant(right).and_then(i64::checked_neg)
                } else {
                    None
                };
                let forward = match added {
                    Some(added) => added >= 0,
                    None => *op == Binary::Add && self.moves_up(other),
                };
                Through::Value(result, back || !forward)
            }
            // A copy (AArch64's `mov` is `orr` with the zero register).
            Op::Binary(Binary::Or | Binary::Xor, a, b)
                if self.signed_constant(if self.canonical(*a) == v { *b } else { *a })
                    == Some(0) =>
            {
                derived.map_or(Through::Nothing, |result| Through::Value(result, back))
            }
            Op::Select {
                condition,
                then,
                otherwise,
            } => {
                let chosen = match self.signed_constant(*condition) {
                    Some(0) => self.canonical(*otherwise) == v,
                    Some(_) => self.canonical(*then) == v,
                    None => true,
                };
                match derived {
                    Some(result) if chosen => Through::Value(result, back),
                    Some(_) | None => Through::Nothing,
                }
            }
            Op::Load { .. } | Op::Store { .. } | Op::Call { .. } | Op::SystemCall { .. } => {
                if back {
                    Through::Reaches
                } else {
                    Through::Nothing
                }
            }
            // A keyed hash (pointer authentication's, of the stack
            // pointer) gives nothing back its inputs reach.
            Op::Intrinsic { .. } if self.keyed_hash(inst) => Through::Nothing,
            Op::Intrinsic { .. } => Through::Reaches,
            // Anywhere (an alignment, a scaled index), which only an
            // access, a call, a store or a jump through it makes a reach.
            Op::Const(_)
            | Op::Undefined(..)
            | Op::Landing { .. }
            | Op::Unary(..)
            | Op::Binary(..)
            | Op::Flag(..)
            | Op::Extract { .. }
            | Op::Concat { .. }
            | Op::Extend { .. }
            | Op::Lanes { .. }
            | Op::Float { .. } => match derived {
                Some(result) => Through::Value(result, true),
                None => Through::Nothing,
            },
        }
    }

    /// `v`'s value read signed, if it is a constant of at most 64 bits.
    fn signed_constant(&self, v: Value) -> Option<i64> {
        let Kind::Const(bits) = self.kind(v) else {
            return None;
        };
        let shift = 64u32.checked_sub(u32::from(bits.width()))?;
        Some(bits.low_u64().cast_signed() << shift >> shift)
    }

    /// Whether the bytes `offset..end` hold bytes of declared stack
    /// parameters without being one of them (an aggregate's, declared 8
    /// bytes at a time and read 16 at once): they are read from memory,
    /// which takes the parameters' values at entry.
    fn declared_parts(&self, offset: i64, end: i64) -> bool {
        self.returns.declared.as_ref().is_some_and(|declared| {
            declared.iter().any(|&(source, ..)| match source {
                Source::Stack { offset: at, bytes } => {
                    let past = at.saturating_add(i64::from(bytes));
                    at < end && offset < past && (at, past) != (offset, end)
                }
                Source::Register(_) => false,
            })
        })
    }

    /// The reads among `members` (the accesses of the slot `offset..end`)
    /// that may read what the caller left there: of a slot in its
    /// argument area (from `area` up), those some path from the entry
    /// reaches before a store of the whole slot (a store of part of it
    /// leaves the rest as it was); all of them where no store writes the
    /// whole slot.
    fn unwritten_reads(&self, members: &[&Access], offset: i64, end: i64, area: i64) -> Vec<At> {
        if offset < area {
            return Vec::new();
        }
        let reads = || members.iter().filter(|a| !a.write).map(|a| a.at);
        let stores: BTreeSet<InstId> = members
            .iter()
            .filter(|a| a.write && a.offset == offset && a.offset + i64::from(a.bytes) == end)
            .filter_map(|a| match a.at {
                At::Inst(inst) => Some(inst),
                At::Argument(..) => None,
            })
            .collect();
        if stores.is_empty() {
            return reads().collect();
        }
        let wanted: BTreeSet<InstId> = reads()
            .filter_map(|at| match at {
                At::Inst(inst) | At::Argument(Site::Call(inst), _) => Some(inst),
                At::Argument(Site::Tail(_), _) => None,
            })
            .collect();
        // Each block's first store of the whole slot, and where the reads
        // are.
        let mut first: BTreeMap<BlockId, usize> = BTreeMap::new();
        let mut position: BTreeMap<InstId, (BlockId, usize)> = BTreeMap::new();
        for (id, block) in self.blocks() {
            for (index, &inst) in block.insts.iter().enumerate() {
                if stores.contains(&inst) {
                    first.entry(id).or_insert(index);
                }
                if wanted.contains(&inst) {
                    position.insert(inst, (id, index));
                }
            }
        }
        // The blocks control may enter with the slot not written.
        let mut unwritten = BTreeSet::new();
        let mut work = alloc::vec![BlockId(0)];
        while let Some(id) = work.pop() {
            if !unwritten.insert(id) || first.contains_key(&id) {
                continue;
            }
            if let Some(block) = self.l1.block(id) {
                work.extend(block.terminator.targets().map(|target| target.block));
            }
        }
        reads()
            .filter(|&at| {
                let (block, index) = match at {
                    At::Inst(inst) | At::Argument(Site::Call(inst), _) => {
                        match position.get(&inst) {
                            Some(&at) => at,
                            None => return true,
                        }
                    }
                    At::Argument(Site::Tail(block), _) => (block, usize::MAX),
                };
                unwritten.contains(&block) && first.get(&block).is_none_or(|&store| index < store)
            })
            .collect()
    }

    /// The objects promoted out of the frame (see the [module](self)): an
    /// offset whose every use is as a call's argument at a declared
    /// parameter pointing to one type `T` (`stat(path, &st)`) is the
    /// address of a `T` there, its bytes `sizeof(T)` from it, where they
    /// are below the entry stack pointer, no other address is taken among
    /// them, every slot they overlap lies inside them and lives in
    /// memory, and no address below them may reach them (an address
    /// used otherwise, or passed where no declaration bounds it, may reach
    /// any byte above it; one passed at declared parameters only, as far
    /// as their largest type; one of `bounded`, as far as it says).
    /// `others`: the offsets of stack addresses
    /// used otherwise than as calls' register arguments; `passed`: those
    /// arguments' offsets, with their parameters' declared targets.
    fn promotions(
        &self,
        slots: &[Slot],
        others: &[i64],
        passed: &[(i64, Option<TypeId>)],
        bounded: &[(i64, i64)],
    ) -> Vec<(i64, i64, TypeId)> {
        // How far each address taken may reach, past its first byte; and
        // the one type it is declared to point to, if any.
        let mut reach: BTreeMap<i64, (i64, Option<TypeId>)> = BTreeMap::new();
        for &offset in others {
            let far = bounded
                .iter()
                .find(|&&(start, end)| start <= offset && offset < end)
                .map_or(i64::MAX, |&(_, end)| end);
            reach.insert(offset, (far, None));
        }
        for &(offset, target) in passed {
            let bytes = target
                .and_then(|target| self.types.width(target))
                .and_then(|width| i64::try_from(width / 8).ok());
            let (far, kept) = reach.entry(offset).or_insert((i64::MIN, target));
            match bytes {
                Some(bytes) if *kept == target => {
                    *far = (*far).max(offset.saturating_add(bytes));
                }
                Some(_) | None => *far = i64::MAX,
            }
        }
        let mut promoted = Vec::new();
        for (&offset, &(end, target)) in &reach {
            let Some(target) = target else {
                continue;
            };
            if end == i64::MAX || end > 0 {
                continue;
            }
            let reached = reach.range(..offset).any(|(_, &(far, _))| far > offset)
                || reach.range(offset + 1..end).next().is_some();
            let slots_inside = slots
                .iter()
                .filter(|slot| slot.offset < end && offset < slot.end)
                .all(|slot| slot.home == Home::Frame && slot.offset >= offset && slot.end <= end);
            if !reached && slots_inside {
                promoted.push((offset, end, target));
            }
        }
        promoted
    }

    /// The type the parameter of argument `index` of the call at `site`
    /// is declared to point to, where that states the extent of what it
    /// points to: a complete type of a known size, not a character type
    /// (a `char *` points to a string or a buffer whose length the type
    /// does not say), nor `void`. From the callee's declared prototype or
    /// the arguments its parsed format string gives (`scanf`'s `%d`: an
    /// `int *`).
    pub(super) fn declared_target(&self, site: Site, index: usize) -> Option<TypeId> {
        let ty = self.declared_parameter(site, index)?;
        let Some(&Type::Pointer(Some(target))) = self.types.get(ty) else {
            return None;
        };
        let width = self.types.width(target)?;
        (!self.bytes_type(target) && width > 0 && width.is_multiple_of(8)).then_some(target)
    }

    /// Whether the parameter of argument `index` of the call at `site` is
    /// declared a pointer to bytes whose extent its type does not say: a
    /// character type, `void` (`read`'s, `fgets`'s, `memset`'s buffer).
    fn declared_buffer(&self, site: Site, index: usize) -> bool {
        let Some(ty) = self.declared_parameter(site, index) else {
            return false;
        };
        match self.types.get(ty) {
            Some(&Type::Pointer(None)) => true,
            Some(&Type::Pointer(Some(target))) => self.bytes_type(target),
            Some(_) | None => false,
        }
    }

    /// The declared type of the parameter of argument `index` of the call
    /// at `site`: the callee's declared prototype's, or the argument its
    /// parsed format string gives.
    fn declared_parameter(&self, site: Site, index: usize) -> Option<TypeId> {
        let callee = self.callees.get(&site)?;
        if callee.interfaced {
            return None;
        }
        let signature = self.types.signature(callee.signature)?;
        match signature.parameters.get(index) {
            Some(&ty) => Some(ty),
            None => callee
                .variadic
                .get(index.checked_sub(signature.parameters.len())?)
                .copied(),
        }
    }

    /// Whether `target`, what a pointer points to, says nothing of the
    /// extent of what it points to: a character type or an array of one
    /// (a string or a buffer), or no type known.
    fn bytes_type(&self, target: TypeId) -> bool {
        match self.types.get(target) {
            Some(Type::Char { .. }) | None => true,
            Some(Type::Array { element, .. }) => {
                matches!(self.types.get(*element), Some(Type::Char { .. }))
            }
            Some(
                Type::Bits(_)
                | Type::Int(_)
                | Type::UInt(_)
                | Type::Bool(_)
                | Type::Float(_)
                | Type::Pointer(_)
                | Type::Code(_)
                | Type::Struct(_)
                | Type::Union(_)
                | Type::Vector { .. }
                | Type::Enum(_),
            ) => false,
        }
    }

    /// The highest stack pointer at a call (not a tail call), from the
    /// entry stack pointer: `i64::MIN` without calls, `None` if one is not
    /// at a known offset.
    fn call_top(&self) -> Option<i64> {
        let sp = usize::from(self.cx.stack_pointer.0);
        let mut top = i64::MIN;
        for &site in self.callees.keys() {
            if !matches!(site, Site::Call(_)) {
                continue;
            }
            let stack = self.site_registers(site).get(sp).copied()?;
            top = top.max(self.address(stack)?);
        }
        Some(top)
    }

    /// The callee-saved register, or the link register (AArch64's `x30`,
    /// which holds the return address: no input of the function but where
    /// to return, which a return through what is loaded back reads as
    /// the caller's: [`Self::caller_return`]), whose entry value `value`,
    /// stored to the stack bytes `offset..end`, saves there: on every path
    /// (through block parameters) that entry value, or what a load of
    /// those bytes read back (saved again after a restore, as separate
    /// shrink-wrapping does); `None` if it is anything else.
    fn saved(&self, value: Value, offset: i64, end: i64) -> Option<RegisterId> {
        let mut register = None;
        let mut seen = BTreeSet::new();
        let mut work = alloc::vec![self.canonical(value)];
        while let Some(value) = work.pop() {
            if !seen.insert(value) {
                continue;
            }
            if seen.len() > SAVE_STEPS {
                return None;
            }
            if let Some(entry) = self.saved_entry(value) {
                if *register.get_or_insert(entry) != entry {
                    return None;
                }
                continue;
            }
            match self.kind(value) {
                Kind::Load(inst) => match self.l1.inst(inst).map(|i| &i.op) {
                    Some(&Op::Load { address, bytes, .. })
                        if self.address(address) == Some(offset)
                            && offset + i64::from(bytes) == end => {}
                    _ => return None,
                },
                Kind::Phi => {
                    let Some(&ValueInfo {
                        definition: Definition::Parameter { block, index },
                        ..
                    }) = self.l1.value(value)
                    else {
                        return None;
                    };
                    for (_, argument) in self.incoming(block, index as usize) {
                        work.push(self.canonical(argument));
                    }
                }
                Kind::Entry(_)
                | Kind::None
                | Kind::Const(_)
                | Kind::Undefined(..)
                | Kind::Address(_)
                | Kind::Pure(_)
                | Kind::Result(_)
                | Kind::CallView { .. } => return None,
            }
        }
        register
    }

    /// The callee-saved or link register whose entry value `value` is, or
    /// the low part of (as a save of `xmm6` stores, the part of `zmm6` the
    /// Microsoft x64 convention keeps). An entry value the C under assumptions
    /// drops (undefined, [`Unknown::Entry`]) is still its register's: its
    /// save stays one.
    pub(super) fn saved_entry(&self, value: Value) -> Option<RegisterId> {
        let whole = if let Kind::Pure(inst) = self.kind(value)
            && let Some(&Op::Extract {
                value, offset: 0, ..
            }) = self.l1.inst(inst).map(|i| &i.op)
        {
            value
        } else {
            value
        };
        let entry = match self.kind(whole) {
            Kind::Entry(entry)
            | Kind::Undefined(
                _,
                Unknown::Entry {
                    register: Some(entry),
                },
            ) => entry,
            Kind::None
            | Kind::Const(_)
            | Kind::Undefined(..)
            | Kind::Address(_)
            | Kind::Phi
            | Kind::Pure(_)
            | Kind::Load(_)
            | Kind::Result(_)
            | Kind::CallView { .. } => return None,
        };
        (self.cx.convention.callee_saved.contains(&entry) || self.cx.link == Link::Register(entry))
            .then_some(entry)
    }

    /// The callee-saved registers the function keeps as its convention
    /// says ([`Found::kept`](super::Found::kept)): each saved in a slot
    /// that holds nothing but its saves, and holding its entry value (as
    /// found, or loaded back from that slot) at every return and every
    /// way out to code that may return to the caller.
    pub(super) fn kept_registers(&self) -> BTreeSet<RegisterId> {
        self.save_slot_sets()
            .into_iter()
            .filter(|(register, saved)| self.held_at_exits(*register, saved))
            .map(|(register, _)| register)
            .collect()
    }

    /// The function's save slots ([`Save`], for
    /// [`Mapping::saves`](crate::mapping::Mapping::saves)): each callee-saved
    /// register's slots that hold nothing but its saves, with their stores,
    /// by register then offset.
    pub(super) fn save_slots(&self) -> Vec<Save> {
        let mut saves = Vec::new();
        for (register, slots) in self.save_slot_sets() {
            for slot in slots {
                let Some(at) = self.frame.slots.get(slot) else {
                    continue;
                };
                let stores = self
                    .frame
                    .accesses
                    .iter()
                    .filter(|&(&inst, &s)| {
                        s == slot
                            && matches!(self.l1.inst(inst).map(|i| &i.op), Some(Op::Store { .. }))
                    })
                    .map(|(&inst, _)| inst)
                    .collect();
                saves.push(Save {
                    register,
                    offset: at.offset,
                    bytes: u16::try_from(at.bytes()).unwrap_or(u16::MAX),
                    stores,
                });
            }
        }
        saves
    }

    /// The frame's loads and stores at known offsets with their slots
    /// ([`StackAccess`], for
    /// [`Mapping::accesses`](crate::mapping::Mapping::accesses)), by L1
    /// instruction.
    pub(super) fn stack_accesses(&self) -> Vec<StackAccess> {
        self.frame
            .accesses
            .iter()
            .filter_map(|(&inst, &slot)| {
                let i = self.l1.inst(inst)?;
                let (address, bytes, store) = match i.op {
                    Op::Load { address, bytes, .. } => (address, bytes, false),
                    Op::Store { address, value, .. } => {
                        (address, self.width(value).div_ceil(8), true)
                    }
                    Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Unary(..)
                    | Op::Binary(..)
                    | Op::Flag(..)
                    | Op::Extract { .. }
                    | Op::Concat { .. }
                    | Op::Extend { .. }
                    | Op::Select { .. }
                    | Op::Lanes { .. }
                    | Op::Float { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. } => return None,
                };
                Some(StackAccess {
                    inst,
                    address: i.address,
                    slot: u32::try_from(slot).ok()?,
                    offset: self.address(address)?,
                    bytes,
                    store,
                })
            })
            .collect()
    }

    /// Each callee-saved register's save slots: those every store to which
    /// stores its entry value, which no other register's saves share.
    fn save_slot_sets(&self) -> BTreeMap<RegisterId, BTreeSet<usize>> {
        // Each register's save slots, and the slots anything else writes.
        let mut slots: BTreeMap<RegisterId, BTreeSet<usize>> = BTreeMap::new();
        let mut spoiled: BTreeSet<usize> = BTreeSet::new();
        for (&inst, &slot) in &self.frame.accesses {
            let Some(&Op::Store { value, .. }) = self.l1.inst(inst).map(|i| &i.op) else {
                continue;
            };
            match self.saved_entry(value) {
                Some(register) if self.cx.convention.callee_saved.contains(&register) => {
                    slots.entry(register).or_default().insert(slot);
                }
                Some(_) | None => {
                    spoiled.insert(slot);
                }
            }
        }
        let owners = |slot: usize| slots.values().filter(|s| s.contains(&slot)).count();
        slots
            .iter()
            .filter(|(_, saved)| {
                saved
                    .iter()
                    .all(|&slot| !spoiled.contains(&slot) && owners(slot) == 1)
            })
            .map(|(&register, saved)| (register, saved.clone()))
            .collect()
    }

    /// Whether `register` holds its entry value, as found or loaded back
    /// from one of its save `slots`, at every return and every way out to
    /// code that may return to the caller.
    fn held_at_exits(&self, register: RegisterId, slots: &BTreeSet<usize>) -> bool {
        self.blocks().all(|(_, block)| {
            let state = match &block.terminator {
                Terminator::Return { state, .. }
                | Terminator::Leave {
                    state,
                    returns: true,
                    ..
                } => state,
                Terminator::Leave { returns: false, .. }
                | Terminator::Jump(_)
                | Terminator::Branch { .. }
                | Terminator::IndirectJump { .. }
                | Terminator::Invoke { .. }
                | Terminator::Trap(_)
                | Terminator::Stop
                | Terminator::Open => return true,
            };
            state
                .registers
                .get(usize::from(register.0))
                .is_some_and(|&value| self.holds_entry(value, register, slots))
        })
    }

    /// Whether `value` is `register`'s entry value on every path (through
    /// block parameters): as found, or loaded back whole from one of its
    /// save `slots`, which hold nothing but its saves.
    fn holds_entry(&self, value: Value, register: RegisterId, slots: &BTreeSet<usize>) -> bool {
        let mut seen = BTreeSet::new();
        let mut work = alloc::vec![self.canonical(value)];
        while let Some(value) = work.pop() {
            if !seen.insert(value) {
                continue;
            }
            if seen.len() > SAVE_STEPS {
                return false;
            }
            if self.saved_entry(value) == Some(register) {
                continue;
            }
            match self.kind(value) {
                Kind::Load(inst) => {
                    let Some(&Op::Load { address, bytes, .. }) = self.l1.inst(inst).map(|i| &i.op)
                    else {
                        return false;
                    };
                    // The load's own slot (a slot reused for other values
                    // is several of one offset).
                    let restored = self.address(address).is_some_and(|offset| {
                        self.frame.accesses.get(&inst).is_some_and(|&slot| {
                            slots.contains(&slot)
                                && self.frame.slots.get(slot).is_some_and(|s| {
                                    s.offset == offset && s.end == offset + i64::from(bytes)
                                })
                        })
                    });
                    if !restored {
                        return false;
                    }
                }
                Kind::Phi => {
                    let Some(&ValueInfo {
                        definition: Definition::Parameter { block, index },
                        ..
                    }) = self.l1.value(value)
                    else {
                        return false;
                    };
                    for (_, argument) in self.incoming(block, index as usize) {
                        work.push(self.canonical(argument));
                    }
                }
                Kind::Entry(_)
                | Kind::None
                | Kind::Const(_)
                | Kind::Undefined(..)
                | Kind::Address(_)
                | Kind::Pure(_)
                | Kind::Result(_)
                | Kind::CallView { .. } => return false,
            }
        }
        true
    }

    /// The stores of a call's return address: the store whose memory the
    /// call takes, of the call's return address.
    fn pushes(&self) -> BTreeSet<InstId> {
        let mut pushes = BTreeSet::new();
        for site in self.callees.keys() {
            let Site::Call(inst) = *site else {
                continue;
            };
            let Some(Op::Call {
                return_address,
                memory,
                ..
            }) = self.l1.inst(inst).map(|i| &i.op)
            else {
                continue;
            };
            if let Some((store, Op::Store { value, .. })) = self.defining(*memory)
                && self.canonical(*value) == self.canonical(*return_address)
            {
                pushes.insert(store);
            }
        }
        pushes
    }

    /// The calls made on a stack other than the function's own frame: the
    /// stack pointer at the call (after a push of the return address) is
    /// a stack address whose link (the pushed return address) is not
    /// below the entry stack pointer (in the caller's frame, or over the
    /// return address), or is not computed from the entry stack pointer at
    /// all (loaded, another register's: a stack switched to). C cannot
    /// say either: the callee would run on, and the push would write,
    /// memory that is not the frame. A stack pointer computed from the
    /// entry one at an unknown offset (`alloca`, alignment) is the frame's.
    fn stack_tricks(&self) -> BTreeSet<Site> {
        let sp = usize::from(self.cx.stack_pointer.0);
        let link = i64::from(self.cx.link_bytes());
        let mut derived: Option<Vec<bool>> = None;
        let mut tricks = BTreeSet::new();
        for &site in self.callees.keys() {
            if !matches!(site, Site::Call(_)) {
                continue;
            }
            let Some(&stack) = self.site_registers(site).get(sp) else {
                continue;
            };
            let own = if let Some(offset) = self.address(stack) {
                offset.saturating_add(link) <= 0
            } else {
                let derived = derived.get_or_insert_with(|| self.stack_computed());
                derived.get(stack.0 as usize).copied().unwrap_or(false)
            };
            if !own {
                tricks.insert(site);
            }
        }
        tricks
    }

    /// Which values are computed from the entry stack pointer: a stack
    /// address; a pure operation on one; a block parameter whose every
    /// argument is one; a load of a slot of the function's own frame that
    /// every store to it, of its shape, saves one in (a stack pointer saved
    /// before an `alloca` and restored; callees are taken not to write
    /// it). The greatest such set, so a loop does not make a value one by
    /// itself.
    fn stack_computed(&self) -> Vec<bool> {
        let l1 = self.l1;
        let sp = self.cx.stack_pointer;
        let root =
            |v: Value| matches!(self.kind(v), Kind::Address(_)) || self.kind(v) == Kind::Entry(sp);
        let (candidates, stores) = self.stack_candidates();
        let mut derived = alloc::vec![false; l1.values.len()];
        for &(value, _) in &candidates {
            if let Some(slot) = derived.get_mut(value.0 as usize) {
                *slot = true;
            }
        }
        let is = |derived: &[bool], v: Value| {
            root(v) || derived.get(v.0 as usize).copied().unwrap_or(false)
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &(value, candidate) in &candidates {
                if root(value) || !is(&derived, value) {
                    continue;
                }
                let keep = match candidate {
                    Candidate::Pure(inst) => l1
                        .inst(inst)
                        .is_some_and(|i| i.op.operands().into_iter().any(|o| is(&derived, o))),
                    Candidate::Phi(block, index) => {
                        let mut incoming = self.incoming(block, index).peekable();
                        incoming.peek().is_some() && incoming.all(|(_, a)| is(&derived, a))
                    }
                    Candidate::Load(start, end) => {
                        let mut writers = stores
                            .iter()
                            .filter(|&&(a, b, _)| a < end && start < b)
                            .peekable();
                        writers.peek().is_some()
                            && writers.all(|&(a, b, stored)| {
                                (a, b) == (start, end) && is(&derived, stored)
                            })
                    }
                };
                if !keep && let Some(slot) = derived.get_mut(value.0 as usize) {
                    *slot = false;
                    changed = true;
                }
            }
        }
        for (index, slot) in derived.iter_mut().enumerate() {
            *slot |= root(Value(u32::try_from(index).unwrap_or(u32::MAX)));
        }
        derived
    }

    /// The values [`stack_computed`](Self::stack_computed) may find
    /// computed from the entry stack pointer, with how; and the stores at
    /// known stack offsets.
    fn stack_candidates(&self) -> (Vec<(Value, Candidate)>, Vec<StackStore>) {
        let l1 = self.l1;
        let mut candidates = Vec::new();
        let mut stores = Vec::new();
        for (id, block) in self.blocks() {
            for (index, &parameter) in block.parameters.iter().enumerate() {
                candidates.push((parameter, Candidate::Phi(id, index)));
            }
            for &inst in &block.insts {
                let Some(i) = l1.inst(inst) else {
                    continue;
                };
                match i.op {
                    Op::Unary(..)
                    | Op::Binary(..)
                    | Op::Extract { .. }
                    | Op::Concat { .. }
                    | Op::Extend { .. }
                    | Op::Select { .. } => {
                        candidates.extend(i.results.iter().map(|&r| (r, Candidate::Pure(inst))));
                    }
                    Op::Load { address, bytes, .. } => {
                        let slot = self
                            .address(address)
                            .map(|start| (start, start.saturating_add(i64::from(bytes))));
                        if let Some((start, end)) = slot
                            && end <= 0
                            && let Some(&result) = i.results.first()
                        {
                            candidates.push((result, Candidate::Load(start, end)));
                        }
                    }
                    Op::Store { address, value, .. } => {
                        if let Some(start) = self.address(address) {
                            let bytes = i64::from(self.width(value).div_ceil(8));
                            stores.push((start, start.saturating_add(bytes), value));
                        }
                    }
                    Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Flag(..)
                    | Op::Lanes { .. }
                    | Op::Float { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. } => {}
                }
            }
        }
        (candidates, stores)
    }

    /// The stack offset `value` is, if it is a stack address.
    pub(super) fn address(&self, value: Value) -> Option<i64> {
        match self.kind(value) {
            Kind::Address(offset) => Some(offset),
            Kind::None
            | Kind::Const(_)
            | Kind::Undefined(..)
            | Kind::Entry(_)
            | Kind::Phi
            | Kind::Pure(_)
            | Kind::Load(_)
            | Kind::Result(_)
            | Kind::CallView { .. } => None,
        }
    }

    /// The accesses at known stack offsets (but `pushes`).
    fn accesses(&self, pushes: &BTreeSet<InstId>) -> Vec<Access> {
        let mut accesses = Vec::new();
        for (_, block) in self.blocks() {
            for &inst in &block.insts {
                let Some(i) = self.l1.inst(inst) else {
                    continue;
                };
                let (address, bytes, value) = match i.op {
                    Op::Load {
                        address,
                        bytes,
                        atomic: None,
                        ..
                    } => (address, bytes, None),
                    Op::Store {
                        address,
                        value,
                        atomic: None,
                        ..
                    } if !pushes.contains(&inst) => {
                        (address, self.width(value).div_ceil(8), Some(value))
                    }
                    Op::Load { .. }
                    | Op::Store { .. }
                    | Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Unary(..)
                    | Op::Binary(..)
                    | Op::Flag(..)
                    | Op::Extract { .. }
                    | Op::Concat { .. }
                    | Op::Extend { .. }
                    | Op::Select { .. }
                    | Op::Lanes { .. }
                    | Op::Float { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. } => continue,
                };
                if let Some(offset) = self.address(address) {
                    accesses.push(Access {
                        offset,
                        bytes,
                        write: value.is_some(),
                        value,
                        at: At::Inst(inst),
                    });
                }
            }
        }
        let sp = usize::from(self.cx.stack_pointer.0);
        for (&site, callee) in &self.callees {
            let Some(&stack) = self.site_registers(site).get(sp) else {
                continue;
            };
            let Some(base) = self.address(stack) else {
                continue;
            };
            for (index, source) in callee.arguments.iter().enumerate() {
                if let Source::Stack { offset, bytes } = *source {
                    accesses.push(Access {
                        offset: base + offset,
                        bytes,
                        write: false,
                        value: None,
                        at: At::Argument(site, index),
                    });
                }
            }
        }
        accesses
    }

    /// Where the frame's arrays of scalars start: each load or store at a
    /// stack address plus an index scaled by its own width (2, 4 or 8
    /// bytes) and a constant (`[rsp + rdi * 8 + 0x10]`), by the offset its
    /// index 0 reaches and that width, with how many elements its index
    /// can reach where every access there bounds its index
    /// ([`Self::index_bound`]).
    pub(super) fn indexed(&self) -> BTreeMap<(i64, u64), Option<u64>> {
        let mut found: BTreeMap<(i64, u64), Option<u64>> = BTreeMap::new();
        for (start, scale, index, bytes) in self.indexed_accesses() {
            if scale == bytes && matches!(bytes, 2 | 4 | 8) {
                let count = self
                    .index_bound(index, 0)
                    .map(|bound| bound.saturating_add(1));
                found
                    .entry((start, bytes))
                    .and_modify(|known| *known = known.zip(count).map(|(a, b)| a.max(b)))
                    .or_insert(count);
            }
        }
        found
    }

    /// How far the loads and stores at a stack address plus an index
    /// ([`Self::scaled`], any scale and width: `buf[i & 63]` of bytes)
    /// reach, by the offset an index of 0 reaches: past the last byte the
    /// largest index reaches where each access's own index is bounded
    /// ([`Self::index_bound`]), else `None` (anywhere above).
    fn index_reaches(&self) -> BTreeMap<i64, Option<i64>> {
        let mut found: BTreeMap<i64, Option<i64>> = BTreeMap::new();
        for (start, scale, index, bytes) in self.indexed_accesses() {
            let far = self.index_bound(index, 0).and_then(|bound| {
                let last = bound.checked_mul(scale)?.checked_add(bytes)?;
                start.checked_add_unsigned(last)
            });
            found
                .entry(start)
                .and_modify(|known| *known = known.zip(far).map(|(a, b)| a.max(b)))
                .or_insert(far);
        }
        found
    }

    /// The loads and stores at a stack address plus an index
    /// ([`Self::scaled`]): the offset an index of 0 reaches, the index's
    /// scale, the index and the bytes accessed.
    fn indexed_accesses(&self) -> Vec<(i64, u64, Value, u64)> {
        let mut found = Vec::new();
        for (_, block) in self.blocks() {
            for &inst in &block.insts {
                let Some(i) = self.l1.inst(inst) else {
                    continue;
                };
                let (address, bytes) = match i.op {
                    Op::Load {
                        address,
                        bytes,
                        atomic: None,
                        ..
                    } => (address, u64::from(bytes)),
                    Op::Store {
                        address,
                        value,
                        atomic: None,
                        ..
                    } => (address, u64::from(self.width(value).div_ceil(8))),
                    Op::Load { .. }
                    | Op::Store { .. }
                    | Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Unary(..)
                    | Op::Binary(..)
                    | Op::Flag(..)
                    | Op::Extract { .. }
                    | Op::Concat { .. }
                    | Op::Extend { .. }
                    | Op::Select { .. }
                    | Op::Lanes { .. }
                    | Op::Float { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. } => continue,
                };
                if let Some((start, scale, index)) = self.scaled(address) {
                    found.push((start, scale, index, bytes));
                }
            }
        }
        found
    }

    /// The largest value index `value` can have, where its own definition
    /// says: a mask (`i & 31`), or a zero extension of a narrower value
    /// (of that value's largest, else every value of its width).
    fn index_bound(&self, value: Value, depth: u32) -> Option<u64> {
        if depth > 8 {
            return None;
        }
        let Kind::Pure(inst) = self.kind(value) else {
            return None;
        };
        let constant = |v: Value| match self.kind(v) {
            Kind::Const(bits) => Some(bits.low_u64()),
            Kind::None
            | Kind::Undefined(..)
            | Kind::Address(_)
            | Kind::Entry(_)
            | Kind::Phi
            | Kind::Pure(_)
            | Kind::Load(_)
            | Kind::Result(_)
            | Kind::CallView { .. } => None,
        };
        let op = &self.l1.inst(inst)?.op;
        if let &Op::Binary(Binary::And, a, b) = op {
            return constant(b).or_else(|| constant(a));
        }
        if let &Op::Extend {
            signed: false,
            value: inner,
            ..
        } = op
        {
            let width = u32::from(self.width(inner));
            return self
                .index_bound(inner, depth + 1)
                .or_else(|| 1u64.checked_shl(width).map(|n| n - 1));
        }
        None
    }

    /// Whether `value`, added to an address, can only move it up: an
    /// index whose own definition bounds it ([`Self::index_bound`]),
    /// maybe scaled by a constant (a product, a left shift), far below
    /// the sign bit (`buf[i & 31]`).
    fn moves_up(&self, value: Value) -> bool {
        const FAR: u64 = 1 << 48;
        let bounded = |v: Value| self.index_bound(v, 0).is_some_and(|bound| bound < FAR);
        if bounded(value) {
            return true;
        }
        let constant = |v: Value| self.signed_constant(v).and_then(|c| u64::try_from(c).ok());
        let Kind::Pure(inst) = self.kind(value) else {
            return false;
        };
        let Some(&Op::Binary(op, a, b)) = self.l1.inst(inst).map(|i| &i.op) else {
            return false;
        };
        let scaled = |index: Value, by: Value, most: u64| {
            bounded(index) && constant(by).is_some_and(|by| by <= most)
        };
        (op == Binary::Mul && (scaled(a, b, 1 << 12) || scaled(b, a, 1 << 12)))
            || (op == Binary::Shl && scaled(a, b, 12))
    }

    /// The stack offset `address` reaches with its index 0, the index's
    /// scale and the index, where it is a sum of one stack address,
    /// constants and one index scaled by a constant (a product, or a left
    /// shift), or not scaled (a scale of 1).
    fn scaled(&self, address: Value) -> Option<(i64, u64, Value)> {
        let mut base: Option<i64> = None;
        let mut constant: i64 = 0;
        let mut scale: Option<(u64, Value)> = None;
        let mut work = vec![address];
        for _ in 0..SCALED_TERMS {
            let Some(value) = work.pop() else {
                let (scale, index) = scale?;
                return Some((base?.wrapping_add(constant), scale, index));
            };
            if let Some(offset) = self.address(value) {
                if base.replace(offset).is_some() {
                    return None;
                }
                continue;
            }
            let constant_of = |v: Value| match self.kind(v) {
                Kind::Const(bits) => Some(bits.low_u64()),
                Kind::None
                | Kind::Undefined(..)
                | Kind::Address(_)
                | Kind::Entry(_)
                | Kind::Phi
                | Kind::Pure(_)
                | Kind::Load(_)
                | Kind::Result(_)
                | Kind::CallView { .. } => None,
            };
            if let Some(c) = constant_of(value) {
                constant = constant.wrapping_add(c.cast_signed());
                continue;
            }
            let op = match self.kind(value) {
                Kind::Pure(inst) => Some(&self.l1.inst(inst)?.op),
                Kind::None
                | Kind::Undefined(..)
                | Kind::Address(_)
                | Kind::Entry(_)
                | Kind::Phi
                | Kind::Load(_)
                | Kind::Result(_)
                | Kind::CallView { .. }
                | Kind::Const(_) => None,
            };
            if let Some(&Op::Binary(Binary::Add, a, b)) = op {
                work.extend([a, b]);
                continue;
            }
            let factor = match op {
                Some(&Op::Binary(Binary::Shl, i, c)) if constant_of(c).is_some() => {
                    (1u64.checked_shl(u32::try_from(constant_of(c)?).ok()?)?, i)
                }
                Some(&Op::Binary(Binary::Mul, a, b))
                    if constant_of(a).is_some() || constant_of(b).is_some() =>
                {
                    match (constant_of(b), constant_of(a)) {
                        (Some(c), _) => (c, a),
                        (None, Some(c)) => (c, b),
                        (None, None) => return None,
                    }
                }
                // Any other value is an index of its own, not scaled.
                Some(_) | None => (1, value),
            };
            if scale.replace(factor).is_some() {
                return None;
            }
        }
        None
    }

    /// Whether a stack address is used as a value (other than as the
    /// address of a load or store at a known offset, in offset arithmetic,
    /// or in an operation whose result is narrower than an address; the
    /// stack pointer of a call in `tricks` is, by its escape), and the
    /// offsets so used.
    pub(super) fn taken(&self, tricks: &BTreeSet<Site>) -> (bool, Vec<i64>) {
        let mut values = Vec::new();
        for (id, block) in self.blocks() {
            for &inst in &block.insts {
                self.taken_by(inst, &mut values);
            }
            self.taken_at_end(id, &block.terminator, &mut values);
        }
        let sp = usize::from(self.cx.stack_pointer.0);
        for &site in tricks {
            values.extend(self.site_registers(site).get(sp));
        }
        let offsets: Vec<i64> = values.into_iter().filter_map(|v| self.address(v)).collect();
        (!offsets.is_empty(), offsets)
    }

    /// The offsets [`taken`](Self::taken) finds, in two: those used
    /// otherwise than as a call's register argument, and those passed as
    /// one, each with the type its parameter is declared to point to
    /// ([`declared_target`](Self::declared_target)), if it states one;
    /// and of those, the ones passed where a parameter is declared to
    /// point to bytes ([`declared_buffer`](Self::declared_buffer)).
    fn uses(&self, tricks: &BTreeSet<Site>) -> Uses {
        let mut values = Vec::new();
        let mut passed = Vec::new();
        let mut buffers = BTreeSet::new();
        for (id, block) in self.blocks() {
            for &inst in &block.insts {
                if let Some(Op::Call { registers, .. }) = self.l1.inst(inst).map(|i| &i.op) {
                    let site = Site::Call(inst);
                    let Some(callee) = self.callees.get(&site) else {
                        continue;
                    };
                    for (index, source) in callee.arguments.iter().enumerate() {
                        if let Source::Register(piece) = source
                            && piece.register != self.cx.stack_pointer
                            && let Some(&value) = registers.get(usize::from(piece.register.0))
                            && let Some(offset) = self.address(value)
                        {
                            passed.push((offset, self.declared_target(site, index)));
                            if self.declared_buffer(site, index) {
                                buffers.insert(offset);
                            }
                        }
                    }
                } else {
                    self.taken_by(inst, &mut values);
                }
            }
            self.taken_at_end(id, &block.terminator, &mut values);
        }
        let sp = usize::from(self.cx.stack_pointer.0);
        for &site in tricks {
            values.extend(self.site_registers(site).get(sp));
        }
        let others = values.into_iter().filter_map(|v| self.address(v)).collect();
        (others, passed, buffers)
    }

    /// The values `inst` uses as values (some may be stack addresses).
    pub(super) fn taken_by(&self, inst: InstId, values: &mut Vec<Value>) {
        let Some(i) = self.l1.inst(inst) else {
            return;
        };
        match &i.op {
            Op::Load { atomic: None, .. }
            | Op::Const(_)
            | Op::Undefined(..)
            | Op::Landing { .. } => {}
            Op::Load {
                address,
                atomic: Some(_),
                ..
            } => values.push(*address),
            Op::Store {
                address,
                value,
                atomic,
                ..
            } => {
                values.push(*value);
                if atomic.is_some() {
                    values.push(*address);
                }
            }
            Op::Call { registers, .. } => {
                self.register_arguments(Site::Call(inst), registers, values);
            }
            Op::SystemCall { registers, .. } => {
                for register in self.system_call_registers(inst) {
                    values.extend(registers.get(usize::from(register.0)));
                }
            }
            Op::Intrinsic { inputs, .. } => values.extend(inputs),
            op @ (Op::Unary(..)
            | Op::Binary(..)
            | Op::Flag(..)
            | Op::Extract { .. }
            | Op::Concat { .. }
            | Op::Extend { .. }
            | Op::Select { .. }
            | Op::Lanes { .. }
            | Op::Float { .. }) => {
                // Offset arithmetic, a copy, or a narrow result carries
                // no address on.
                if let Some(&result) = i.results.first()
                    && self.address(result).is_none()
                    && self.canonical(result) == result
                    && self.width(result) >= self.pointer
                {
                    values.extend(op.operands());
                }
            }
        }
    }

    /// The values block `id`'s `terminator` uses as values, and those it
    /// passes to block parameters that are no stack addresses.
    pub(super) fn taken_at_end(
        &self,
        id: BlockId,
        terminator: &Terminator,
        values: &mut Vec<Value>,
    ) {
        match terminator {
            Terminator::IndirectJump { address, .. } => values.push(*address),
            Terminator::Return { address, state } => {
                values.push(*address);
                for piece in &self.returns.pieces {
                    values.extend(state.registers.get(usize::from(piece.register.0)));
                }
            }
            Terminator::Leave { address, state, .. } => {
                values.push(*address);
                self.register_arguments(Site::Tail(id), &state.registers, values);
            }
            Terminator::Jump(_)
            | Terminator::Branch { .. }
            | Terminator::Invoke { .. }
            | Terminator::Trap(_)
            | Terminator::Stop
            | Terminator::Open => {}
        }
        for target in terminator.targets() {
            let parameters = self
                .l1
                .block(target.block)
                .map_or(&[][..], |b| b.parameters.as_slice());
            for (&argument, &parameter) in target.arguments.iter().zip(parameters) {
                if self.address(parameter).is_none() {
                    values.push(argument);
                }
            }
        }
    }

    /// The values the call at `site` passes in registers (but the stack
    /// pointer).
    fn register_arguments(&self, site: Site, registers: &[Value], values: &mut Vec<Value>) {
        let Some(callee) = self.callees.get(&site) else {
            return;
        };
        for source in &callee.arguments {
            if let Source::Register(piece) = source
                && piece.register != self.cx.stack_pointer
            {
                values.extend(registers.get(usize::from(piece.register.0)));
            }
        }
    }
}

impl Frame {
    /// The `Frame` variables. Below the entry stack pointer, memory: one
    /// span from the lowest address that may reach any byte above it (or
    /// the lowest slot, where the stack escapes) over every byte above
    /// it of its slots in memory and the addresses taken, up to where the
    /// object at the highest of those may end ([`Self::taken_end`]); one
    /// for each other reach of an address used as a value with the slots
    /// it overlaps; each cut around the slots that are locals and the
    /// promoted objects, and where the C under assumptions knows the `objects`,
    /// into them ([`Self::objects`]). Every other slot in a `Frame`
    /// variable is one of its own.
    fn regions(&mut self, objects: Option<&Objects>) {
        // First, past the last, memory, an object, its elements' size.
        let mut spans: Vec<(i64, i64, bool, bool, Option<u64>)> = Vec::new();
        let mut pieces: Vec<(i64, i64)> = Vec::new();
        for slot in &self.slots {
            if slot.home != Home::Frame {
                continue;
            }
            if slot.reached && slot.offset < 0 {
                pieces.push((slot.offset, slot.end));
            } else {
                spans.push((slot.offset, slot.end, slot.reached, false, None));
            }
        }
        for (&offset, &far) in &self.reach {
            if offset < 0 {
                pieces.push((offset, if far == i64::MAX { offset + 1 } else { far }));
            }
        }
        let low = if self.escaped {
            pieces.iter().map(|&(start, _)| start).min()
        } else {
            self.reach
                .iter()
                .filter(|&(&offset, &far)| offset < 0 && far == i64::MAX)
                .map(|(&offset, _)| offset)
                .min()
        };
        pieces.sort_unstable();
        let mut own: Vec<(i64, i64)> = Vec::new();
        for (start, end) in pieces {
            let joins = |last: &(i64, i64)| start < last.1 || low.is_some_and(|low| last.0 >= low);
            match own.last_mut() {
                Some(last) if joins(last) => last.1 = last.1.max(end),
                Some(_) | None => own.push((start, end)),
            }
        }
        if let Some(top) = self.taken_end()
            && let Some(last) = own.last_mut()
            && low.is_some_and(|low| last.0 >= low)
        {
            last.1 = last.1.max(top);
        }
        // Cut around the locals and promoted objects inside.
        let mut holes: Vec<(i64, i64)> = self
            .slots
            .iter()
            .filter(|slot| slot.home == Home::Local)
            .map(|slot| (slot.offset, slot.end))
            .chain(self.promoted.iter().map(|&(start, end, _)| (start, end)))
            .collect();
        holes.sort_unstable();
        for (start, end) in own {
            let mut cut = Vec::new();
            let mut at = start;
            for &(hole_start, hole_end) in &holes {
                if hole_end <= at || hole_start >= end {
                    continue;
                }
                if hole_start > at {
                    cut.push((at, hole_start));
                }
                at = at.max(hole_end);
            }
            if at < end {
                cut.push((at, end));
            }
            match objects
                .filter(|_| end <= 0)
                .and_then(|objects| self.split(&cut, objects))
            {
                Some(split) => spans.extend(
                    split
                        .into_iter()
                        .map(|(start, end, element)| (start, end, true, true, element)),
                ),
                None => spans.extend(
                    cut.into_iter()
                        .map(|(start, end)| (start, end, true, false, None)),
                ),
            }
        }
        spans.sort_unstable();
        for (start, end, memory, object, element) in spans {
            self.regions.push(Region {
                object,
                element,
                ..self.span(start, end, memory)
            });
        }
        for &(start, end, ty) in &self.promoted {
            self.regions.push(Region {
                offset: start,
                bytes: end.abs_diff(start),
                whole: false,
                promoted: Some(ty),
                memory: true,
                object: false,
                element: None,
            });
        }
        self.regions.sort_by_key(|region| region.offset);
        self.finish(None);
    }

    /// The pieces `cut` of one span of memory below the entry stack
    /// pointer split into the assumptions' `objects`
    /// ([`Self::objects`]); `None` where a slot the function only writes
    /// is in none an address starts (a save area past a saved register,
    /// reached by stepping back from its top): the pieces then stay
    /// frame structs.
    fn split(&self, cut: &[(i64, i64)], objects: &Objects) -> Option<Vec<(i64, i64, Option<u64>)>> {
        let split: Vec<(i64, i64, Option<u64>)> = cut
            .iter()
            .flat_map(|&(start, end)| self.objects(start, end, objects))
            .collect();
        let stranded = |first: i64, past: i64| {
            objects.anchors.range(first..past).next().is_none()
                && self.slots.iter().any(|slot| {
                    slot.home == Home::Frame
                        && slot.offset >= first
                        && slot.end <= past
                        && slot.written
                        && !slot.read
                })
        };
        (!split.iter().any(|&(first, past, _)| stranded(first, past))).then_some(split)
    }

    /// The objects in the memory `start..end` below the entry stack
    /// pointer as the assumptions take them (`objects`), each a
    /// `Frame` variable of its own: every slot in memory, and the object
    /// at each address used as a value, which reaches as far as its slot
    /// there and what is `known` of it, and where no slot starts there
    /// and nothing is known of it, or it is a buffer, up to the next slot
    /// or address (or `end`); those that overlap one object, by first
    /// byte. With each, the size of its elements where it is an array of
    /// scalars the function indexes from its first byte, a whole number
    /// of them, every slot in it one, or bytes ([`Region::element`]). The bytes of
    /// none are no variable's.
    fn objects(&self, start: i64, end: i64, objects: &Objects) -> Vec<(i64, i64, Option<u64>)> {
        let slots: Vec<&Slot> = self
            .slots
            .iter()
            .filter(|slot| slot.home == Home::Frame && slot.offset >= start && slot.end <= end)
            .collect();
        let next = |at: i64| {
            slots
                .iter()
                .map(|slot| slot.offset)
                .chain(objects.anchors.range(at + 1..end).copied())
                .filter(|&offset| offset > at)
                .min()
                .unwrap_or(end)
        };
        let known: Vec<(i64, i64)> = objects
            .known
            .iter()
            .copied()
            .filter(|&(first, past)| first >= start && first < past && past <= end)
            .collect();
        let mut items: Vec<(i64, i64)> = slots.iter().map(|slot| (slot.offset, slot.end)).collect();
        // The anchors whose objects take slots only written above them:
        // a struct where those read as its fields ([`fields`]) and it is
        // no buffer, else bytes.
        let mut written_only = BTreeSet::new();
        for &anchor in objects.anchors.range(start..end) {
            let slot = slots.iter().find(|slot| slot.offset == anchor);
            let mut far = slot.map_or(anchor + 1, |slot| slot.end);
            let stated = known.iter().any(|&(first, _)| first == anchor);
            if (slot.is_none() && !stated) || objects.buffers.contains(&anchor) {
                far = far.max(next(anchor));
            }
            // A slot above, before the next address, that the function
            // writes and never reads itself is what is given the address
            // (a string's NUL, the fields set before a call): the object
            // reaches it, and the slots between. An address of such a slot
            // is no end (a `sigset_t` cleared 16 bytes at a time).
            let written_only_at = |at: i64| {
                slots
                    .iter()
                    .any(|slot| slot.offset == at && slot.written && !slot.read)
            };
            let limit = objects
                .anchors
                .range(anchor + 1..end)
                .copied()
                .find(|&at| !written_only_at(at))
                .unwrap_or(end);
            let above: Vec<&&Slot> = slots
                .iter()
                .filter(|slot| slot.offset >= far && slot.end <= limit)
                .collect();
            if let Some(last) = above.iter().rposition(|slot| slot.written && !slot.read)
                && let Some(slot) = above.get(last)
            {
                far = slot.end;
                if above
                    .iter()
                    .take(last)
                    .all(|slot| slot.written && !slot.read)
                {
                    written_only.insert(anchor);
                }
            }
            // Below the lowest address, a slot the function writes and
            // never reads itself is reached only by stepping back from an
            // address above it (AArch64's `va_list` holds the tops of its
            // save areas): the object starts there.
            let mut first = anchor;
            if objects.anchors.range(start..anchor).next().is_none()
                && let Some((lowest, only)) = written_below(&slots, anchor)
            {
                first = lowest;
                if only {
                    written_only.insert(first);
                }
            }
            items.push((first, far));
        }
        items.extend(known);
        items.sort_unstable();
        let mut merged: Vec<(i64, i64)> = Vec::new();
        for (first, past) in items {
            match merged.last_mut() {
                Some(last) if first < last.1 => last.1 = last.1.max(past),
                Some(_) | None => merged.push((first, past)),
            }
        }
        merged
            .into_iter()
            .map(|(first, past)| {
                let element = objects
                    .elements
                    .get(&first)
                    .copied()
                    .filter(|&size| {
                        first.abs_diff(past).is_multiple_of(size)
                            && slots
                                .iter()
                                .filter(|slot| slot.offset >= first && slot.end <= past)
                                .all(|slot| slot.shape && slot.bytes() == size)
                    })
                    .or_else(|| {
                        let taken = objects.anchors.range(first..past).copied();
                        (written_only.range(first..past).next().is_some()
                            && (objects.buffers.range(first..past).next().is_some()
                                || !fields(&slots, first..past, taken)))
                        .then_some(1)
                    });
                (first, past, element)
            })
            .collect()
    }
}

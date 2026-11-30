//! The values at a stop as the Variables, Registers and Stack panels show
//! them: what each panel reads (only what a shown panel shows: the
//! selected frame's variables and the values opened under them, its
//! registers, the stack words on screen and the pointer chains of what
//! they hold), the replies kept per frame, and what changed since the
//! last stop, compared by bytes.
//!
//! - A frame is known across stops by its function and its CFA
//!   ([`FrameKey`]): a step keeps the frame, so its opened values stay
//!   open and its values are compared with the last stop's.
//! - The registers of the innermost frame are the thread's, compared with
//!   the last stop's innermost; a caller's are its own.
//! - Stack words are compared by address.
//! - While the program runs, after it ended and until a new stop's reads
//!   come, the last stop's values stay, greyed: nothing collapses or
//!   empties mid-step.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;

use binbun::decompile::View;
#[cfg(target_os = "linux")]
use binbun_session::debug::{self, Kind};
use binbun_session::debugger::{
    Chain, ChainContent, Frame, Read, Register, Reply, Request, StackWord,
};
#[cfg(target_os = "linux")]
use binbun_session::debugger::{ShownValue, ShownVariable};

use crate::debug::{DebugState, DebugView, Fold, FrameView, offsets_written};

/// The bytes of a stack word.
const WORD: u64 = 8;

/// The most stack words read (the session's cap).
pub const STACK_WORDS: usize = 4096;

/// Stack words are read in runs of this many, past the rows on screen.
const STACK_RUN: usize = 32;

/// The least value a pointer chain is read for: below it, a number.
const POINTER_LEAST: u64 = 0x1_0000;

/// The registers listed first where a description has no flags register
/// to end its core ones.
const CORE: usize = 16;

/// The flags register's bits, by position: x86's `eflags`.
const FLAGS: [(u32, &str); 9] = [
    (0, "CF"),
    (2, "PF"),
    (4, "AF"),
    (6, "ZF"),
    (7, "SF"),
    (8, "TF"),
    (9, "IF"),
    (10, "DF"),
    (11, "OF"),
];

/// A frame as known across stops: its function's entry and its CFA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameKey {
    /// The binary's function holding its pc, if one does.
    pub function: Option<u64>,
    /// Its canonical frame address.
    pub cfa: u64,
}

impl From<&Frame> for FrameKey {
    fn from(frame: &Frame) -> Self {
        Self {
            function: frame.function,
            cfa: frame.cfa,
        }
    }
}

/// Whose registers: the thread's (the innermost frame's), or a caller
/// frame's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Owner {
    /// Thread `.0`'s (none: the one that stopped).
    Thread(Option<u64>),
    /// A caller frame's.
    Frame(FrameKey),
}

/// What a changed mark compares.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    /// A frame's variable or a part of one, by how it was reached
    /// (`req->codes[2]`).
    Variable(FrameKey, String),
    /// A register.
    Register(Owner, String),
    /// A stack word, by address.
    Word(u64),
}

/// A read sent and not answered yet.
#[derive(Clone, Debug)]
pub(crate) enum Pending {
    /// A frame's variables.
    Variables(FrameKey),
    /// One level under a frame's value reached as `.1`.
    Children(FrameKey, String),
    /// Registers.
    Registers(Owner),
    /// A frame's stack words.
    Stack(FrameKey),
    /// The pointer chain of a value.
    Chain(u64),
}

/// A read asked at the stop now, so it is asked once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Asked {
    Variables(usize),
    Children(usize, String),
    Registers(usize),
    Stack(usize, usize),
    Chain(u64),
}

/// A reply kept: the stop it was read at, and what it was.
#[derive(Clone, Debug)]
struct Got<T> {
    generation: u64,
    result: Result<T, String>,
}

/// A value of the Variables tree, as read.
#[derive(Clone, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "what a value is (live, opens, summarized, a pointer, a parameter), each its own"
)]
struct Node {
    /// How it was reached (`req->codes[2]`): its key.
    path: String,
    /// Its type as the C names it.
    type_name: String,
    /// Where it was read (`rdi`, `[entry_sp-0x18]`, an address).
    place: Option<String>,
    /// Its live address, if in memory.
    address: Option<u64>,
    /// Its text, or why it does not read.
    text: Result<String, String>,
    /// Why it is not live, if it is not.
    why: Option<String>,
    /// Whether it differs from the last stop's.
    changed: bool,
    /// Whether it opens (a struct, a union, an array, a pointer).
    opens: bool,
    /// Whether it is shown closed by a summary of its parts (a struct, a
    /// union, a pointer), its parts read for it.
    summarized: bool,
    /// Whether it is a pointer (its summary `→ {…}`).
    pointer: bool,
    /// Whether it is a parameter of the frame's function.
    parameter: bool,
    /// The stop it was read at.
    generation: u64,
    /// Its parts, once read (one level).
    children: Option<Got<Vec<Self>>>,
    /// The value, to read its parts.
    #[cfg(target_os = "linux")]
    value: debug::Value,
}

/// A register as read.
#[derive(Clone, Debug)]
struct RegisterValue {
    register: Register,
    changed: bool,
}

/// A stack word as read.
#[derive(Clone, Debug)]
struct WordValue {
    word: StackWord,
    changed: bool,
}

/// The values read for the panels, kept per frame across stops.
#[derive(Clone, Debug, Default)]
pub struct Values {
    /// Reads sent, by request number: the stop they are for and what.
    pending: HashMap<u64, (u64, Pending)>,
    /// The stop the frames' keys are of.
    generation: Option<u64>,
    /// The frames at that stop, innermost first, once read.
    keys: Vec<FrameKey>,
    /// The last stop's frames, shown until this stop's are read.
    last_keys: Vec<FrameKey>,
    /// Reads asked at that stop, by thread.
    asked: HashSet<(Option<u64>, Asked)>,
    variables: HashMap<FrameKey, Got<Vec<Node>>>,
    registers: HashMap<Owner, Got<Vec<RegisterValue>>>,
    stack: HashMap<FrameKey, Got<Vec<WordValue>>>,
    /// Each value's pointer chain as a note (none: nothing to say).
    chains: HashMap<u64, Option<String>>,
    /// The bytes read at this stop, and at the last.
    now: HashMap<Key, Option<Vec<u8>>>,
    last: HashMap<Key, Option<Vec<u8>>>,
    /// The values opened in Variables, by frame and path.
    opened: HashSet<(FrameKey, String)>,
    /// The register groups opened in Registers.
    groups: HashSet<String>,
    /// The Stack panel's rows on screen.
    window: Range<usize>,
}

impl Values {
    /// The program stopped at `generation`: what was read is the last
    /// stop's now.
    pub(crate) fn stopped(&mut self, generation: u64) {
        if self.generation == Some(generation) {
            return;
        }
        self.generation = Some(generation);
        if !self.keys.is_empty() {
            self.last_keys = std::mem::take(&mut self.keys);
        }
        self.asked.clear();
        self.last = std::mem::take(&mut self.now);
    }

    /// The frames of stop `generation` came.
    pub(crate) fn frames(&mut self, generation: u64, frames: &[Frame]) {
        if self.generation == Some(generation) {
            self.keys = frames.iter().map(FrameKey::from).collect();
        }
    }

    /// Another thread selected at this stop: its frames' `keys` are those
    /// the panels read; what was read on the others is kept (reads are
    /// asked per thread).
    pub(crate) fn select_thread(&mut self, keys: Vec<FrameKey>) {
        self.keys = keys;
    }

    /// A new program: nothing read before is its; what the person opened
    /// stays open.
    pub(crate) fn started(&mut self) {
        *self = Self {
            opened: std::mem::take(&mut self.opened),
            groups: std::mem::take(&mut self.groups),
            ..Self::default()
        };
    }

    /// Takes the read request `number` was, if it was one of these.
    pub(crate) fn take(&mut self, number: u64) -> Option<(u64, Pending)> {
        self.pending.remove(&number)
    }

    /// Whether `bytes` differ from what `key` held at the last stop, noted
    /// as what it holds now.
    fn compare(&mut self, key: Key, bytes: Option<Vec<u8>>) -> bool {
        let changed = self.last.get(&key).is_some_and(|last| *last != bytes);
        self.now.insert(key, bytes);
        changed
    }
}

/// Which of the panels show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// Variables.
    pub variables: bool,
    /// Registers.
    pub registers: bool,
    /// Stack.
    pub stack: bool,
}

/// Why a panel shows nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Empty {
    /// Why.
    pub sentence: String,
    /// Whether Run… would fill it.
    pub run: bool,
}

/// A row of Variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableRow {
    /// How deep it is (0: the frame's own).
    pub depth: usize,
    /// How it was reached (`req->codes[2]`): what opening it names.
    pub path: String,
    /// Its name in its parent (`total`, `codes`, `[2]`).
    pub name: String,
    /// Its value's text; "not live here"; or why it does not read.
    pub value: String,
    /// Its value's state.
    pub state: ValueState,
    /// Its type as the C names it (`int64_t`, `struct request *`).
    pub type_name: String,
    /// Where it was read (`rbp-18h`, `rdi`), if it is live.
    pub place: Option<String>,
    /// Why it is not live or does not read, for its tooltip.
    pub why: Option<String>,
    /// Its disclosure: none for a value that does not open.
    pub open: Option<bool>,
}

/// How a value is shown (`ui::value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueState {
    /// As read at this stop.
    Plain,
    /// Changed since the last stop: the `--modified` wash.
    Changed,
    /// The last stop's (the program runs, or the new read has not come):
    /// greyed, its changed wash kept faded.
    Stale {
        /// Whether it had changed at its stop.
        changed: bool,
    },
    /// Nothing to show: not live here, not known in this frame, or not
    /// read; in the placeholder's colour.
    Absent,
}

impl ValueState {
    /// A value read at a stop, `changed` or not, `live` (this stop's) or
    /// not.
    const fn of(changed: bool, live: bool) -> Self {
        match (live, changed) {
            (false, changed) => Self::Stale { changed },
            (true, true) => Self::Changed,
            (true, false) => Self::Plain,
        }
    }
}

/// What Variables shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VariablesBody {
    /// The selected frame's parameters and locals, each followed by what
    /// is opened under it.
    Sections {
        /// The parameters, in order.
        parameters: Vec<VariableRow>,
        /// The locals.
        locals: Vec<VariableRow>,
    },
    /// The frame's variables do not read: why.
    Refused(String),
    /// Nothing.
    Empty(Empty),
}

/// A row of Registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterRow {
    /// Its name.
    pub name: String,
    /// Its value in hex (its bytes' width), or "not known in this frame".
    pub value: String,
    /// Its value's state.
    pub state: ValueState,
    /// What it holds: the flags set, or where it points.
    pub note: Option<String>,
}

/// A group of the registers the function does not use, folded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterGroup {
    /// The target description's group (`general`, `sse`), else `other`.
    pub name: String,
    /// Whether it is open.
    pub open: bool,
    /// Its registers (shown while open).
    pub rows: Vec<RegisterRow>,
}

/// What Registers shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistersBody {
    /// The registers.
    Rows {
        /// Those the frame's function reads or writes.
        used: Vec<RegisterRow>,
        /// The others, by group.
        groups: Vec<RegisterGroup>,
    },
    /// They do not read: why.
    Refused(String),
    /// Nothing.
    Empty(Empty),
}

/// A stack word's note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The frame's variable there and its value (`total = 98`), or a part
    /// of a larger one (`req+8h`).
    Variable(String),
    /// A return address: where it returns (`→ describe_request+7Ah`).
    Return(String),
    /// A saved frame pointer: whose (`saved rbp · describe_request`).
    SavedFrame(String),
    /// Where the word points (`→ [stack] … → "GET /"`).
    Chain(String),
}

impl Note {
    /// Its text.
    pub fn text(&self) -> &str {
        match self {
            Self::Variable(text)
            | Self::Return(text)
            | Self::SavedFrame(text)
            | Self::Chain(text) => text,
        }
    }
}

/// A row of Stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackRow {
    /// Its index from the frame's stack pointer.
    pub index: usize,
    /// The frame's registers pointing at it (`rsp`, `rbp`).
    pub registers: Vec<String>,
    /// Its live address.
    pub address: u64,
    /// Its value in hex, if read.
    pub value: Option<String>,
    /// Its value's state.
    pub state: ValueState,
    /// What it is.
    pub note: Option<Note>,
    /// Whether it is the word at the frame's stack pointer (lit).
    pub at_sp: bool,
}

/// What Stack shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StackBody {
    /// The words of the rows asked.
    Rows {
        /// The rows asked, as many as there are.
        rows: Vec<StackRow>,
        /// How many rows the stack has (the most read).
        total: usize,
        /// Whether the frame is the innermost (its stack pointer's row
        /// lit as the stop's, else as a caller's).
        innermost: bool,
        /// Whether they are this stop's (else the last stop's: the stack
        /// pointer's row fades as the values grey).
        live: bool,
    },
    /// It does not read: why.
    Refused(String),
    /// Nothing.
    Empty(Empty),
}

impl DebugView {
    /// The selected frame's key and index, while the frames are the
    /// stop's.
    fn selected_key(&self) -> Option<(usize, FrameKey)> {
        let index = self.selected_frame;
        let key = *self.values.keys.get(index)?;
        Some((index, key))
    }

    /// The selected frame's key: the stop's frames' if read, else the last
    /// frames read (greyed values are theirs).
    fn shown_key(&self) -> Option<FrameKey> {
        self.selected_key()
            .map(|(_, key)| key)
            .or_else(|| self.values.last_keys.get(self.selected_frame).copied())
    }

    /// The generation of the stop now, if stopped.
    fn generation_now(&self) -> Option<u64> {
        (self.state == DebugState::Stopped)
            .then(|| self.stop.as_ref().map(|stop| stop.generation))
            .flatten()
    }

    /// Whether `generation` is the stop now's.
    fn is_now(&self, generation: u64) -> bool {
        self.generation_now() == Some(generation)
    }

    /// Sends the reads the panels `shown` need and have not asked at this
    /// stop, by `send` (the debugger's, giving each its number).
    pub fn ask_values(&mut self, shown: Shown, mut send: impl FnMut(Request) -> u64) {
        let Some(generation) = self.generation_now() else {
            return;
        };
        if self.values.generation != Some(generation) {
            return;
        }
        let Some((index, key)) = self.selected_key() else {
            return;
        };
        let mut reads: Vec<(Asked, Pending, Read)> = Vec::new();
        let thread = self.frames_thread;
        let owner = owner(index, key, thread);
        if shown.variables || shown.registers {
            // Variables places stack values from the frame's `rbp`.
            reads.push((
                Asked::Registers(index),
                Pending::Registers(owner),
                Read::Registers {
                    thread,
                    frame: index,
                },
            ));
        }
        let in_binary = self.frames.get(index).is_some_and(FrameView::in_binary);
        if shown.variables && in_binary {
            reads.push((
                Asked::Variables(index),
                Pending::Variables(key),
                Read::Variables {
                    thread,
                    frame: index,
                },
            ));
            #[cfg(target_os = "linux")]
            reads.extend(self.children_reads(index, key, generation));
        }
        if shown.registers {
            reads.extend(self.register_chains(owner, generation));
        }
        if shown.stack {
            reads.extend(self.stack_reads(index, key, generation));
        }
        for (asked, pending, read) in reads {
            if !self.values.asked.insert((thread, asked)) {
                continue;
            }
            let number = send(Request::Read { generation, read });
            self.values.pending.insert(number, (generation, pending));
        }
    }

    /// The parts of the opened values of frame `index` (`key`) read at
    /// this stop whose parts are not.
    #[cfg(target_os = "linux")]
    fn children_reads(
        &self,
        index: usize,
        key: FrameKey,
        generation: u64,
    ) -> Vec<(Asked, Pending, Read)> {
        let mut reads = Vec::new();
        let Some(Got {
            generation: read_at,
            result: Ok(nodes),
        }) = self.values.variables.get(&key)
        else {
            return reads;
        };
        if *read_at != generation {
            return reads;
        }
        let mut stack: Vec<&Node> = nodes.iter().collect();
        while let Some(node) = stack.pop() {
            // Read: an opened value's parts, and a closed one's for its
            // summary.
            let opened = self.values.opened.contains(&(key, node.path.clone()));
            if node.generation != generation || !node.opens || !(opened || node.summarized) {
                continue;
            }
            match &node.children {
                Some(Got {
                    generation: children_at,
                    result,
                }) if *children_at == generation => {
                    if let (true, Ok(children)) = (opened, result) {
                        stack.extend(children);
                    }
                }
                _ => reads.push((
                    Asked::Children(index, node.path.clone()),
                    Pending::Children(key, node.path.clone()),
                    Read::Children(node.value.clone()),
                )),
            }
        }
        reads
    }

    /// The pointer chains of `owner`'s registers read at this stop that
    /// Registers shows (the used ones and the open groups') and may point
    /// somewhere.
    fn register_chains(&self, owner: Owner, generation: u64) -> Vec<(Asked, Pending, Read)> {
        let Some(Got {
            generation: read_at,
            result: Ok(registers),
        }) = self.values.registers.get(&owner)
        else {
            return Vec::new();
        };
        if *read_at != generation {
            return Vec::new();
        }
        let first = first_shown(registers);
        registers
            .iter()
            .enumerate()
            .filter(|&(index, value)| {
                first(index, value) || self.values.groups.contains(&group_name(&value.register))
            })
            .map(|(_, value)| value)
            .filter(|value| value.register.name != "eflags")
            .filter_map(|value| value.register.to_u64())
            .filter(|&value| value >= POINTER_LEAST)
            .map(|value| chain_read(self.frames_thread, value))
            .collect()
    }

    /// The reads of the Stack's rows on screen in frame `index` (`key`):
    /// the words, the variables of the frames they hold, the chains of
    /// what they hold.
    fn stack_reads(
        &self,
        index: usize,
        key: FrameKey,
        generation: u64,
    ) -> Vec<(Asked, Pending, Read)> {
        let mut reads = Vec::new();
        let wanted = self
            .values
            .window
            .end
            .div_ceil(STACK_RUN)
            .max(1)
            .saturating_mul(STACK_RUN)
            .min(STACK_WORDS);
        let words = match self.values.stack.get(&key) {
            Some(Got {
                generation: read_at,
                result,
            }) if *read_at == generation => match result {
                Ok(words) => Some(words),
                Err(_) => return reads,
            },
            _ => None,
        };
        let have = words.map_or(0, Vec::len);
        if have < wanted {
            reads.push((
                Asked::Stack(index, wanted),
                Pending::Stack(key),
                Read::Stack {
                    thread: self.frames_thread,
                    frame: index,
                    words: wanted,
                },
            ));
        }
        let Some(words) = words else {
            return reads;
        };
        let Some(sp) = words.first().map(|word| word.word.address) else {
            return reads;
        };
        let end = sp.saturating_add(WORD.saturating_mul(self.values.window.end as u64));
        // The frames whose words show: this one and its callers up to the
        // last row on screen.
        let mut below = sp;
        for (frame, frame_key) in self.values.keys.iter().enumerate().skip(index) {
            if below >= end {
                break;
            }
            if self.frames.get(frame).is_some_and(FrameView::in_binary) {
                reads.push((
                    Asked::Variables(frame),
                    Pending::Variables(*frame_key),
                    Read::Variables {
                        thread: self.frames_thread,
                        frame,
                    },
                ));
            }
            below = frame_key.cfa;
        }
        let notes = self.frame_notes(index);
        for value in words
            .iter()
            .skip(self.values.window.start)
            .take(self.values.window.len())
        {
            if notes.contains_key(&value.word.address) {
                continue;
            }
            if let Some(held) = value.word.value.filter(|&held| held >= POINTER_LEAST) {
                reads.push(chain_read(self.frames_thread, held));
            }
        }
        reads
    }

    /// Folds in the answer to a read of these panels.
    pub(crate) fn values_replied(
        &mut self,
        generation: u64,
        pending: Pending,
        result: &Result<Reply, String>,
    ) -> Fold {
        if matches!(result, Ok(Reply::Stale)) || self.values.generation != Some(generation) {
            return Fold::Changed;
        }
        match pending {
            Pending::Registers(owner) => {
                if let Some(result) = self.registers_read(owner, result) {
                    let got = Got { generation, result };
                    self.values.registers.insert(owner, got);
                }
            }
            Pending::Stack(key) => {
                if let Some(result) = self.stack_read(result) {
                    self.values.stack.insert(key, Got { generation, result });
                }
            }
            Pending::Variables(key) => {
                if let Some(mut result) = self.variables_read(key, generation, result) {
                    // An opened value keeps its last parts until its new
                    // ones come: the tree never collapses.
                    if let (
                        Ok(nodes),
                        Some(Got {
                            result: Ok(old), ..
                        }),
                    ) = (&mut result, self.values.variables.get_mut(&key))
                    {
                        keep_parts(nodes, old);
                    }
                    self.values
                        .variables
                        .insert(key, Got { generation, result });
                }
            }
            Pending::Children(key, path) => {
                if let Some(mut result) = self.children_read(key, generation, result)
                    && let Some(node) = self.node_mut(key, &path)
                {
                    if let (
                        Ok(nodes),
                        Some(Got {
                            result: Ok(old), ..
                        }),
                    ) = (&mut result, &mut node.children)
                    {
                        keep_parts(nodes, old);
                    }
                    node.children = Some(Got { generation, result });
                }
            }
            Pending::Chain(value) => match result {
                Ok(Reply::Chain(chain)) => {
                    self.values.chains.insert(value, chain_note(chain));
                }
                Err(_) => {
                    self.values.chains.insert(value, None);
                }
                Ok(_) => {}
            },
        }
        Fold::Changed
    }

    /// `owner`'s registers as read, each compared with the last stop's;
    /// none for another reply.
    fn registers_read(
        &mut self,
        owner: Owner,
        result: &Result<Reply, String>,
    ) -> Option<Result<Vec<RegisterValue>, String>> {
        match result {
            Ok(Reply::Registers(registers)) => Some(Ok(registers
                .iter()
                .map(|register| RegisterValue {
                    changed: self.values.compare(
                        Key::Register(owner, register.name.clone()),
                        register.value.clone(),
                    ),
                    register: register.clone(),
                })
                .collect())),
            Err(why) => Some(Err(why.clone())),
            Ok(_) => None,
        }
    }

    /// Stack words as read, each compared with the last stop's at its
    /// address; none for another reply.
    fn stack_read(
        &mut self,
        result: &Result<Reply, String>,
    ) -> Option<Result<Vec<WordValue>, String>> {
        match result {
            Ok(Reply::Stack(words)) => Some(Ok(words
                .iter()
                .map(|word| WordValue {
                    changed: self.values.compare(
                        Key::Word(word.address),
                        word.value.map(|value| value.to_le_bytes().to_vec()),
                    ),
                    word: word.clone(),
                })
                .collect())),
            Err(why) => Some(Err(why.clone())),
            Ok(_) => None,
        }
    }

    /// Frame `key`'s variables as read at `generation`; none for another
    /// reply.
    fn variables_read(
        &mut self,
        key: FrameKey,
        generation: u64,
        result: &Result<Reply, String>,
    ) -> Option<Result<Vec<Node>, String>> {
        match result {
            #[cfg(target_os = "linux")]
            Ok(Reply::Variables(variables)) => Some(Ok(variables
                .iter()
                .map(|shown| self.variable_node(key, generation, shown))
                .collect())),
            Err(why) => Some(Err(why.clone())),
            Ok(_) => {
                let _ = (key, generation);
                None
            }
        }
    }

    /// A value's parts in frame `key` as read at `generation`; none for
    /// another reply.
    fn children_read(
        &mut self,
        key: FrameKey,
        generation: u64,
        result: &Result<Reply, String>,
    ) -> Option<Result<Vec<Node>, String>> {
        match result {
            #[cfg(target_os = "linux")]
            Ok(Reply::Children(children)) => Some(Ok(children
                .iter()
                .map(|shown| self.value_node(key, generation, shown))
                .collect())),
            Err(why) => Some(Err(why.clone())),
            Ok(_) => {
                let _ = (key, generation);
                None
            }
        }
    }

    /// A frame's variable as a node, compared with the last stop's.
    #[cfg(target_os = "linux")]
    fn variable_node(&mut self, key: FrameKey, generation: u64, shown: &ShownVariable) -> Node {
        let value = &shown.variable.value;
        let mut node = self.node(key, generation, value, &shown.text, shown.bytes.clone());
        node.parameter = matches!(shown.variable.kind, debug::VariableKind::Parameter(_));
        node
    }

    /// A value's part as a node, compared with the last stop's.
    #[cfg(target_os = "linux")]
    fn value_node(&mut self, key: FrameKey, generation: u64, shown: &ShownValue) -> Node {
        self.node(
            key,
            generation,
            &shown.value,
            &shown.text,
            shown.bytes.clone(),
        )
    }

    #[cfg(target_os = "linux")]
    fn node(
        &mut self,
        key: FrameKey,
        generation: u64,
        value: &debug::Value,
        text: &Result<String, String>,
        bytes: Option<Vec<u8>>,
    ) -> Node {
        let path = value.name().to_owned();
        let changed = self.values.compare(Key::Variable(key, path.clone()), bytes);
        let kind = value.kind().filter(|_| value.is_live());
        Node {
            opens: matches!(
                kind,
                Some(Kind::Struct | Kind::Union | Kind::Array | Kind::Pointer)
            ),
            summarized: matches!(kind, Some(Kind::Struct | Kind::Union | Kind::Pointer)),
            pointer: kind == Some(Kind::Pointer),
            parameter: false,
            path,
            type_name: value.type_name(),
            place: value.place().map(str::to_owned),
            address: value.address(),
            text: text.clone(),
            why: value.why().map(str::to_owned),
            changed,
            generation,
            children: None,
            value: value.clone(),
        }
    }

    /// The node of frame `key` reached as `path`, wherever it is opened.
    fn node_mut(&mut self, key: FrameKey, path: &str) -> Option<&mut Node> {
        let Got {
            result: Ok(nodes), ..
        } = self.values.variables.get_mut(&key)?
        else {
            return None;
        };
        find_node(nodes, path)
    }

    /// Opens or closes the value reached as `path` in the selected frame.
    pub fn toggle_value(&mut self, path: &str) {
        let Some(key) = self.shown_key() else {
            return;
        };
        let entry = (key, path.to_owned());
        if !self.values.opened.remove(&entry) {
            self.values.opened.insert(entry);
        }
    }

    /// Opens or closes a group of Registers.
    pub fn toggle_group(&mut self, group: &str) {
        if !self.values.groups.remove(group) {
            self.values.groups.insert(group.to_owned());
        }
    }

    /// The Stack panel's rows on screen.
    pub fn set_stack_window(&mut self, rows: Range<usize>) {
        self.values.window = rows;
    }

    /// Why a panel shows nothing, if it does (`what`: `variables`).
    fn values_empty(&self, what: &str, read: bool) -> Option<Empty> {
        if read {
            return None;
        }
        let (sentence, run) = match &self.state {
            DebugState::Idle => (format!("Run a program to see its {what} here"), true),
            DebugState::Starting => ("The program is starting".to_owned(), false),
            DebugState::Running | DebugState::Pausing => (
                format!("The program runs: its {what} show when it stops"),
                false,
            ),
            DebugState::Stopped if self.frames.get(self.selected_frame).is_none() => {
                ("Reading the frames…".to_owned(), false)
            }
            DebugState::Stopped => (format!("Reading the {what}…"), false),
            DebugState::Failed(_) => ("The program did not start".to_owned(), true),
            DebugState::Exited(_)
            | DebugState::Killed(_)
            | DebugState::Terminated
            | DebugState::Detached
            | DebugState::Lost(_) => ("The program ended".to_owned(), true),
        };
        Some(Empty { sentence, run })
    }

    /// The selected frame's register `name`'s value, if read.
    fn register_value(&self, name: &str) -> Option<u64> {
        let key = self.shown_key()?;
        let owner = owner(self.selected_frame, key, self.frames_thread);
        let Got {
            result: Ok(registers),
            ..
        } = self.values.registers.get(&owner)?
        else {
            return None;
        };
        registers
            .iter()
            .find(|value| value.register.name == name)?
            .register
            .to_u64()
    }

    /// What Variables shows: the selected frame's variables, the values
    /// opened under them, one row each.
    pub fn variables_body(&self) -> VariablesBody {
        if let Some(frame) = self.frames.get(self.selected_frame)
            && !frame.in_binary()
        {
            return VariablesBody::Empty(Empty {
                sentence: "No variables outside the binary".to_owned(),
                run: false,
            });
        }
        let key = self.shown_key();
        let got = key.and_then(|key| self.values.variables.get(&key));
        if let Some(empty) = self.values_empty("variables", got.is_some()) {
            return VariablesBody::Empty(empty);
        }
        let (Some(key), Some(got)) = (key, got) else {
            return VariablesBody::Sections {
                parameters: Vec::new(),
                locals: Vec::new(),
            };
        };
        let nodes = match &got.result {
            Ok(nodes) => nodes,
            Err(why) => return VariablesBody::Refused(why.clone()),
        };
        let rbp = self.register_value("rbp");
        let (parameters, locals): (Vec<Node>, Vec<Node>) =
            nodes.iter().cloned().partition(|node| node.parameter);
        let mut sections = [Vec::new(), Vec::new()];
        for (nodes, rows) in [parameters, locals].iter().zip(&mut sections) {
            self.variable_rows(key, nodes, None, 0, rbp, rows);
        }
        let [parameters, locals] = sections;
        VariablesBody::Sections { parameters, locals }
    }

    /// `nodes`' rows at `depth` under `parent`, each followed by its parts
    /// if opened.
    fn variable_rows(
        &self,
        key: FrameKey,
        nodes: &[Node],
        parent: Option<&str>,
        depth: usize,
        rbp: Option<u64>,
        rows: &mut Vec<VariableRow>,
    ) {
        for node in nodes {
            let live = self.is_now(node.generation);
            let open = self.values.opened.contains(&(key, node.path.clone()));
            let (value, state, why) = match (&node.why, &node.text) {
                (Some(why), _) => (
                    "not live here".to_owned(),
                    ValueState::Absent,
                    Some(why.clone()),
                ),
                (None, Ok(text)) => (
                    summary(node)
                        .filter(|_| !open)
                        .unwrap_or_else(|| text.clone()),
                    ValueState::of(node.changed, live),
                    None,
                ),
                (None, Err(why)) => (why.clone(), ValueState::Absent, Some(why.clone())),
            };
            rows.push(VariableRow {
                depth,
                path: node.path.clone(),
                name: part_name(parent, &node.path),
                value,
                state,
                type_name: node.type_name.clone(),
                place: node_place(node, rbp),
                why,
                open: node.opens.then_some(open),
            });
            if !open {
                continue;
            }
            match &node.children {
                Some(Got {
                    result: Ok(children),
                    ..
                }) => self.variable_rows(key, children, Some(&node.path), depth + 1, rbp, rows),
                Some(Got {
                    result: Err(why), ..
                }) => rows.push(VariableRow {
                    depth: depth + 1,
                    path: format!("{}\u{0}", node.path),
                    name: String::new(),
                    value: why.clone(),
                    state: ValueState::Absent,
                    type_name: String::new(),
                    place: None,
                    why: Some(why.clone()),
                    open: None,
                }),
                None => {}
            }
        }
    }

    /// What Registers shows: the selected frame's registers, those its
    /// function uses first, the rest by group.
    pub fn registers_body(&self) -> RegistersBody {
        let key = self.shown_key();
        let got = key.and_then(|key| {
            self.values
                .registers
                .get(&owner(self.selected_frame, key, self.frames_thread))
        });
        if let Some(empty) = self.values_empty("registers", got.is_some()) {
            return RegistersBody::Empty(empty);
        }
        let Some(got) = got else {
            return RegistersBody::Empty(Empty {
                sentence: String::new(),
                run: false,
            });
        };
        let registers = match &got.result {
            Ok(registers) => registers,
            Err(why) => return RegistersBody::Refused(why.clone()),
        };
        let live = self.is_now(got.generation);
        let first = first_shown(registers);
        let mut used = Vec::new();
        let mut groups: Vec<RegisterGroup> = Vec::new();
        for (index, value) in registers.iter().enumerate() {
            let group = group_name(&value.register);
            let row = self.register_row(value, live);
            if first(index, value) {
                used.push(row);
                continue;
            }
            match groups.iter_mut().find(|known| known.name == group) {
                Some(known) => known.rows.push(row),
                None => groups.push(RegisterGroup {
                    open: self.values.groups.contains(&group),
                    name: group,
                    rows: vec![row],
                }),
            }
        }
        RegistersBody::Rows { used, groups }
    }

    /// A register's row.
    fn register_row(&self, value: &RegisterValue, live: bool) -> RegisterRow {
        let register = &value.register;
        let Some(bytes) = &register.value else {
            return RegisterRow {
                name: register.name.clone(),
                value: "not known in this frame".to_owned(),
                state: ValueState::Absent,
                note: None,
            };
        };
        let note = if register.name == "eflags" {
            register.to_u64().map(flags)
        } else {
            register
                .to_u64()
                .and_then(|held| self.values.chains.get(&held).cloned().flatten())
        };
        RegisterRow {
            name: register.name.clone(),
            value: hex(bytes),
            state: ValueState::of(value.changed, live),
            note,
        }
    }

    /// The notes the frames from `index` up give their words: each
    /// frame's variables, return address and saved frame pointer, by
    /// address.
    fn frame_notes(&self, index: usize) -> HashMap<u64, Note> {
        let mut notes = HashMap::new();
        let keys = if self.values.keys.is_empty() {
            &self.values.last_keys
        } else {
            &self.values.keys
        };
        for (frame, key) in keys.iter().enumerate().skip(index) {
            if let Some(Got {
                result: Ok(nodes), ..
            }) = self.values.variables.get(key)
            {
                for node in nodes {
                    let (Some(address), Ok(text), None) = (node.address, &node.text, &node.why)
                    else {
                        continue;
                    };
                    let size = node_size(node).max(1);
                    let mut at = address;
                    while at < address.saturating_add(size) {
                        let word = at - at % WORD;
                        // The word holding its start names its value; a
                        // larger one's later words, their offset in it.
                        let note = if word <= address {
                            format!("{} = {text}", node.path)
                        } else {
                            format!("{}+{:X}h", node.path, word - address)
                        };
                        notes.entry(word).or_insert(Note::Variable(note));
                        at = word + WORD;
                    }
                }
            }
            // A caller's return address under the frame's CFA, its saved
            // frame pointer under that (where the word holds one).
            if let Some(caller) = self.frames.get(frame + 1) {
                notes.insert(
                    key.cfa.wrapping_sub(WORD),
                    Note::Return(format!("→ {}", caller.label())),
                );
                notes.insert(
                    key.cfa.wrapping_sub(2 * WORD),
                    Note::SavedFrame(format!("saved rbp · {}", caller_name(caller))),
                );
            }
        }
        notes
    }

    /// What Stack shows: the rows `window` of the selected frame's stack,
    /// from its stack pointer up.
    pub fn stack_body(&self, window: Range<usize>) -> StackBody {
        let key = self.shown_key();
        let got = key.and_then(|key| self.values.stack.get(&key));
        if let Some(empty) = self.values_empty("stack", got.is_some()) {
            return StackBody::Empty(empty);
        }
        let Some(got) = got else {
            return StackBody::Rows {
                rows: Vec::new(),
                total: 0,
                innermost: true,
                live: false,
            };
        };
        let words = match &got.result {
            Ok(words) => words,
            Err(why) => return StackBody::Refused(why.clone()),
        };
        let live = self.is_now(got.generation);
        let notes = self.frame_notes(self.selected_frame);
        let keys = if self.values.keys.is_empty() {
            &self.values.last_keys
        } else {
            &self.values.keys
        };
        let Some(sp) = words.first().map(|word| word.word.address) else {
            return StackBody::Rows {
                rows: Vec::new(),
                total: 0,
                innermost: self.selected_frame == 0,
                live,
            };
        };
        // The stack ends at the first word that does not read.
        let total = words
            .iter()
            .position(|value| value.word.value.is_none())
            .unwrap_or(STACK_WORDS);
        let rows = window
            .take_while(|&index| index < total)
            .map(|index| {
                let address = sp.wrapping_add(WORD.wrapping_mul(index as u64));
                let Some(value) = words.get(index) else {
                    return StackRow {
                        index,
                        registers: Vec::new(),
                        address,
                        value: None,
                        state: ValueState::Absent,
                        note: None,
                        at_sp: index == 0,
                    };
                };
                let held = value.word.value;
                let note = notes
                    .get(&address)
                    .filter(|note| match note {
                        // A saved frame pointer only where the word holds
                        // the caller's frame pointer.
                        Note::SavedFrame(_) => held.is_some_and(|held| {
                            keys.iter()
                                .any(|key| key.cfa.wrapping_sub(2 * WORD) == held)
                        }),
                        Note::Variable(_) | Note::Return(_) | Note::Chain(_) => true,
                    })
                    .cloned()
                    .or_else(|| {
                        held.and_then(|held| self.values.chains.get(&held).cloned().flatten())
                            .map(Note::Chain)
                    });
                StackRow {
                    index,
                    registers: value.word.registers.clone(),
                    address,
                    value: held.map(|held| format!("{held:016X}")),
                    state: match held {
                        Some(_) => ValueState::of(value.changed, live),
                        None => ValueState::Absent,
                    },
                    note,
                    at_sp: index == 0,
                }
            })
            .collect();
        StackBody::Rows {
            rows,
            total,
            innermost: self.selected_frame == 0,
            live,
        }
    }
}

/// Whose registers frame `index` (`key`) of `thread` shows.
const fn owner(index: usize, key: FrameKey, thread: Option<u64>) -> Owner {
    if index == 0 {
        Owner::Thread(thread)
    } else {
        Owner::Frame(key)
    }
}

/// The node reached as `path` among `nodes` and their parts read.
fn find_node<'n>(nodes: &'n mut [Node], path: &str) -> Option<&'n mut Node> {
    for node in nodes {
        if node.path == path {
            return Some(node);
        }
        if let Some(Got {
            result: Ok(children),
            ..
        }) = &mut node.children
            && let Some(found) = find_node(children, path)
        {
            return Some(found);
        }
    }
    None
}

/// Each of `nodes` takes the parts read before of its namesake in `old`
/// (shown greyed until its own are read).
fn keep_parts(nodes: &mut [Node], old: &mut [Node]) {
    for node in nodes {
        if let Some(was) = old.iter_mut().find(|was| was.path == node.path) {
            node.children = was.children.take();
        }
    }
}

/// The most parts a closed value's summary names.
const SUMMARY_PARTS: usize = 4;

/// A closed struct's or pointer's summary from its parts read: `{buf,
/// len 24, codes[4]}`, a pointer's after an arrow. A pointer to a scalar
/// keeps its own text (a string's shows the string).
fn summary(node: &Node) -> Option<String> {
    if !node.summarized {
        return None;
    }
    let Some(Got {
        result: Ok(children),
        ..
    }) = &node.children
    else {
        return None;
    };
    if let [only] = &children[..]
        && only.path.starts_with('*')
    {
        return None;
    }
    let mut parts: Vec<String> = children
        .iter()
        .take(SUMMARY_PARTS)
        .map(|child| {
            let name = part_name(Some(&node.path), &child.path);
            match (&child.text, child.opens, &child.why) {
                (_, true, _) => match array_length(&child.type_name) {
                    Some(length) => format!("{name}[{length}]"),
                    None => name,
                },
                (Ok(text), false, None) => format!("{name} {text}"),
                (_, false, _) => name,
            }
        })
        .collect();
    if children.len() > SUMMARY_PARTS {
        parts.push("…".to_owned());
    }
    let arrow = if node.pointer { "→ " } else { "" };
    Some(format!("{arrow}{{{}}}", parts.join(", ")))
}

/// An array type's length (`uint32_t[4]`: 4).
fn array_length(type_name: &str) -> Option<u64> {
    let (_, rest) = type_name.rsplit_once('[')?;
    rest.strip_suffix(']')?.trim().parse().ok()
}

/// The read of `value`'s pointer chain, at `thread`'s stop.
fn chain_read(thread: Option<u64>, value: u64) -> (Asked, Pending, Read) {
    let read = Read::Chain {
        thread,
        value,
        view: View::Exact,
    };
    (Asked::Chain(value), Pending::Chain(value), read)
}

/// A register's group as Registers names it.
fn group_name(register: &Register) -> String {
    register.group.clone().unwrap_or_else(|| "other".to_owned())
}

/// Whether Registers lists register `index` of `registers` first: those
/// the frame's function uses; where it uses none (a frame outside the
/// binary), the description's core registers, up to the flags.
fn first_shown(registers: &[RegisterValue]) -> impl Fn(usize, &RegisterValue) -> bool {
    let core = if registers.iter().any(|value| value.register.used) {
        0
    } else {
        registers
            .iter()
            .position(|value| value.register.name == "eflags")
            .map_or(CORE.min(registers.len()), |flags| flags + 1)
    };
    move |index, value| value.register.used || index < core
}

/// `bytes` (little-endian) in hex, all their digits.
fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes.iter().rev() {
        let _ = write!(text, "{byte:02X}");
    }
    text
}

/// The flags set in `eflags`, by name.
fn flags(value: u64) -> String {
    let set: Vec<&str> = FLAGS
        .iter()
        .filter(|&&(bit, _)| value >> bit & 1 == 1)
        .map(|&(_, name)| name)
        .collect();
    if set.is_empty() {
        "none set".to_owned()
    } else {
        set.join(" ")
    }
}

/// The name a part reached as `path` has under `parent` (`codes` under
/// `req`, `[2]` under `req->codes`); a frame's own variable its path.
fn part_name(parent: Option<&str>, path: &str) -> String {
    let Some(rest) = parent.and_then(|parent| path.strip_prefix(parent)) else {
        return path.to_owned();
    };
    let rest = rest
        .strip_prefix("->")
        .or_else(|| rest.strip_prefix('.'))
        .unwrap_or(rest);
    if rest.is_empty() {
        path.to_owned()
    } else {
        rest.to_owned()
    }
}

/// Where `node` was read, binbun's way: a stack value from the frame's
/// `rbp` (`rbp-18h`) where it is known, a register by name, else the
/// session's place with its numbers in binbun's hex.
fn node_place(node: &Node, rbp: Option<u64>) -> Option<String> {
    if let (Some(address), Some(rbp)) = (node.address, rbp)
        && node
            .place
            .as_deref()
            .is_some_and(|place| place.starts_with('['))
    {
        return Some(if address >= rbp {
            format!("rbp+{:X}h", address - rbp)
        } else {
            format!("rbp-{:X}h", rbp - address)
        });
    }
    let place = node.place.as_deref()?;
    let place = place
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(place);
    Some(hex_written(place))
}

/// `text`'s `0x` numbers in binbun's hex: an offset `+18h`, an address
/// `7FFD1000`.
fn hex_written(text: &str) -> String {
    let text = offsets_written(&text.replace("-0x", "\u{1}"));
    let mut written = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find(['\u{1}', '0']) {
        let (before, after) = rest.split_at(at);
        written.push_str(before);
        let (negative, digits_from) = if let Some(after) = after.strip_prefix('\u{1}') {
            (true, after)
        } else if let Some(after) = after.strip_prefix("0x") {
            (false, after)
        } else {
            written.push('0');
            rest = after.get(1..).unwrap_or_default();
            continue;
        };
        let end = digits_from
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(digits_from.len());
        let (digits, tail) = digits_from.split_at(end);
        match (u64::from_str_radix(digits, 16), negative) {
            (Ok(value), true) => {
                let _ = write!(written, "-{value:X}h");
            }
            (Ok(value), false) => {
                let _ = write!(written, "{value:X}");
            }
            (Err(_), true) => {
                written.push_str("-0x");
                written.push_str(digits);
            }
            (Err(_), false) => {
                written.push_str("0x");
                written.push_str(digits);
            }
        }
        rest = tail;
    }
    written.push_str(rest);
    written
}

/// A value's size in bytes, else a word.
fn node_size(node: &Node) -> u64 {
    #[cfg(target_os = "linux")]
    if let Some(size) = node.value.size() {
        return size;
    }
    let _ = node;
    WORD
}

/// A caller frame's name for a note.
fn caller_name(frame: &FrameView) -> String {
    frame.name.clone().unwrap_or_else(|| frame.label())
}

/// A pointer chain as a note (`→ [stack] … → "GET /"`), if it points
/// somewhere.
fn chain_note(chain: &Chain) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for link in &chain.links {
        match &link.content {
            ChainContent::String { text, more } => {
                let more = if *more { "…" } else { "" };
                parts.push(format!("{text:?}{more}"));
                break;
            }
            ChainContent::Code(_) | ChainContent::Word(_) => {
                parts.push(offsets_written(&link.place));
            }
        }
    }
    if let Some(ChainContent::Word(Some(word))) = chain.links.last().map(|link| &link.content)
        && !chain.cycle
    {
        parts.push(format!("{word:X}"));
    }
    if parts.is_empty() {
        return None;
    }
    let mut note = format!("→ {}", parts.join(" → "));
    if chain.cycle {
        note.push_str(" ↺");
    }
    Some(note)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use binbun_session::debugger::{
        Debug, Frame, How, Read, Reason, Register, Reply, Request, StackWord, State, Stopped,
    };

    use super::{Note, RegistersBody, Shown, StackBody, ValueState, flags, hex_written, part_name};
    use crate::debug::DebugView;

    /// The fixture's stop's frames: `count_request` called by
    /// `describe_request` called by `main`.
    fn frames() -> Vec<Frame> {
        let frame = |pc: u64, address: u64, function: u64, name: &str, cfa: u64| Frame {
            pc,
            address: Some(address),
            function: Some(function),
            name: Some(name.to_owned()),
            symbol: None,
            cfa,
            return_address: None,
            module: Some("/bin/debuggee".to_owned()),
            how: How::Cfi,
        };
        vec![
            frame(
                0x5555_5555_54ed,
                0x14ed,
                0x14a6,
                "count_request",
                0x7fff_f000_0040,
            ),
            frame(
                0x5555_5555_558b,
                0x158b,
                0x1511,
                "describe_request",
                0x7fff_f000_0080,
            ),
            frame(0x5555_5555_5600, 0x1600, 0x15a0, "main", 0x7fff_f000_00c0),
        ]
    }

    /// `view` stopped at `generation`, its frames read.
    fn stopped(view: &mut DebugView, generation: u64) {
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation,
            thread: Some(1),
            pc: 0x5555_5555_54ed,
            address: Some(0x14ed),
            place: None,
            reason: Reason::Step,
        }))));
        let number = 1000 + generation;
        view.send(view.frames_request().unwrap(), |_| number);
        view.apply(&Debug::Reply {
            request: number,
            result: Ok(Reply::Frames(frames().into())),
        });
    }

    /// The reads `view` asks for `shown`, each numbered after the last.
    fn ask(view: &mut DebugView, shown: Shown, sent: &mut Vec<(u64, Request)>) -> Vec<(u64, Read)> {
        let mut asked = Vec::new();
        view.ask_values(shown, |request| {
            let number = 1 + sent.len() as u64;
            sent.push((number, request.clone()));
            if let Request::Read { read, .. } = request {
                asked.push((number, read));
            }
            number
        });
        asked
    }

    fn register(name: &str, group: &str, value: Option<u64>, used: bool) -> Register {
        Register {
            name: name.to_owned(),
            group: Some(group.to_owned()),
            value: value.map(|value| value.to_le_bytes().to_vec()),
            used,
        }
    }

    fn registers(rax: u64) -> Arc<[Register]> {
        vec![
            register("rax", "general", Some(rax), true),
            register("rbx", "general", Some(0), false),
            register("rbp", "general", Some(0x7fff_f000_0030), true),
            register("eflags", "general", Some(0x246), true),
        ]
        .into()
    }

    fn reply(view: &mut DebugView, number: u64, reply: Reply) {
        view.apply(&Debug::Reply {
            request: number,
            result: Ok(reply),
        });
    }

    fn number_of(asked: &[(u64, Read)], wanted: fn(&Read) -> bool) -> u64 {
        asked
            .iter()
            .find(|(_, read)| wanted(read))
            .map(|(number, _)| *number)
            .unwrap()
    }

    const REGISTERS: Shown = Shown {
        variables: false,
        registers: true,
        stack: false,
    };

    #[test]
    fn a_step_marks_the_registers_that_changed() {
        let mut view = DebugView::default();
        let mut sent = Vec::new();
        stopped(&mut view, 1);
        let asked = ask(&mut view, REGISTERS, &mut sent);
        let number = number_of(&asked, |read| {
            matches!(read, Read::Registers { frame: 0, .. })
        });
        reply(&mut view, number, Reply::Registers(registers(0x62)));
        // Asked once a stop; then where the used ones point (rbp).
        let again = ask(&mut view, REGISTERS, &mut sent);
        let reads: Vec<_> = again.iter().map(|(_, read)| read).collect();
        assert!(
            matches!(
                reads[..],
                [Read::Chain {
                    value: 0x7fff_f000_0030,
                    ..
                }]
            ),
            "{reads:?}"
        );
        assert!(ask(&mut view, REGISTERS, &mut sent).is_empty());
        let RegistersBody::Rows { used, groups } = view.registers_body() else {
            panic!("no rows");
        };
        let names: Vec<_> = used.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["rax", "rbp", "eflags"]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].rows[0].name, "rbx");
        assert!(!groups[0].open);
        assert_eq!(used[0].value, "0000000000000062");
        assert_eq!(used[0].state, ValueState::Plain);
        assert_eq!(used[2].note.as_deref(), Some("PF ZF IF"));
        // Running: the last stop's, greyed.
        view.apply(&Debug::State(State::Running));
        let RegistersBody::Rows { used, .. } = view.registers_body() else {
            panic!("no rows");
        };
        assert_eq!(used[0].state, ValueState::Stale { changed: false });
        // The step changed rax.
        stopped(&mut view, 2);
        let asked = ask(&mut view, REGISTERS, &mut sent);
        let number = number_of(&asked, |read| {
            matches!(read, Read::Registers { frame: 0, .. })
        });
        reply(&mut view, number, Reply::Registers(registers(0x34)));
        let RegistersBody::Rows { used, .. } = view.registers_body() else {
            panic!("no rows");
        };
        assert_eq!(used[0].state, ValueState::Changed);
        assert_eq!(used[1].state, ValueState::Plain);
    }

    #[test]
    fn a_caller_frame_greys_the_registers_it_does_not_know() {
        let mut view = DebugView::default();
        let mut sent = Vec::new();
        stopped(&mut view, 1);
        view.select_frame(1);
        let asked = ask(&mut view, REGISTERS, &mut sent);
        let number = number_of(&asked, |read| {
            matches!(read, Read::Registers { frame: 1, .. })
        });
        let known = vec![
            register("rax", "general", None, true),
            register("rbp", "general", Some(0x7fff_f000_0070), true),
        ];
        reply(&mut view, number, Reply::Registers(known.into()));
        let RegistersBody::Rows { used, .. } = view.registers_body() else {
            panic!("no rows");
        };
        assert_eq!(used[0].value, "not known in this frame");
        assert_eq!(used[0].state, ValueState::Absent);
        assert_eq!(used[1].state, ValueState::Plain);
    }

    #[test]
    fn stack_rows_note_return_addresses_and_saved_frame_pointers() {
        let mut view = DebugView::default();
        let mut sent = Vec::new();
        stopped(&mut view, 1);
        view.set_stack_window(0..8);
        let shown = Shown {
            variables: false,
            registers: false,
            stack: true,
        };
        let asked = ask(&mut view, shown, &mut sent);
        let number = number_of(&asked, |read| {
            matches!(
                read,
                Read::Stack {
                    frame: 0,
                    words: 32,
                    ..
                }
            )
        });
        let sp = 0x7fff_f000_0000_u64;
        let words: Vec<StackWord> = (0..32)
            .map(|index| {
                let address = sp + 8 * index;
                let value = match address {
                    // count_request's: the saved rbp (describe_request's
                    // frame base) and the return address.
                    0x7fff_f000_0030 => 0x7fff_f000_0070,
                    0x7fff_f000_0038 => 0x5555_5555_558b,
                    _ => index,
                };
                StackWord {
                    address,
                    value: Some(value),
                    registers: if index == 0 {
                        vec!["rsp".to_owned()]
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect();
        reply(&mut view, number, Reply::Stack(words.into()));
        let StackBody::Rows { rows, .. } = view.stack_body(0..8) else {
            panic!("no rows");
        };
        assert!(rows[0].at_sp);
        assert_eq!(rows[0].registers, ["rsp"]);
        assert_eq!(
            rows[6].note,
            Some(Note::SavedFrame("saved rbp · describe_request".to_owned()))
        );
        assert_eq!(
            rows[7].note,
            Some(Note::Return("→ describe_request+7Ah".to_owned()))
        );
        // Asked again with more rows on screen.
        view.set_stack_window(30..40);
        let asked = ask(&mut view, shown, &mut sent);
        assert!(
            asked
                .iter()
                .any(|(_, read)| matches!(read, Read::Stack { words: 64, .. }))
        );
    }

    #[test]
    fn names_and_places_are_written_binbuns_way() {
        assert_eq!(part_name(Some("req"), "req->codes"), "codes");
        assert_eq!(part_name(Some("req->codes"), "req->codes[2]"), "[2]");
        assert_eq!(part_name(Some("req"), "req.len"), "len");
        assert_eq!(part_name(None, "total"), "total");
        assert_eq!(hex_written("entry_sp-0x18"), "entry_sp-18h");
        assert_eq!(hex_written("0x7ffd1000"), "7FFD1000");
        assert_eq!(hex_written("rdi"), "rdi");
        assert_eq!(flags(0x246), "PF ZF IF");
        assert_eq!(flags(0), "none set");
    }
}

//! The Frames panel: each thread as a section header over its frames
//! (the stop's thread first and open, the others folded until opened,
//! their frames read then; a program of one thread has its one header),
//! innermost first, each a two-line row: its icon (the stop's
//! arrow, a caller's return, a library), the function and the offset of
//! its place (frame 0's pc, a caller's call), its static address; under
//! them the code at that place (the app reads it: the C line, else the
//! instruction) or, outside the binary, the module's path. A frame
//! unwound the weaker way (the frame pointer, the analysis's offsets) is
//! tagged. Runs of frames outside the binary fold into one row that opens
//! on a click. The selected frame is lit (another thread's selects that
//! thread); the last stop's frames are greyed while the program runs and
//! after it ended; with no session, how to start one.

use std::collections::{HashMap, HashSet};

use binbun_session::debugger::{How, Request, ThreadState};

use crate::debug::{DebugState, DebugView, FrameView, ThreadView};

/// A frame's icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameIcon {
    /// The innermost frame: the stop's arrow.
    Stop,
    /// The innermost frame of a thread held with the program: the
    /// caller line's arrow, as the views draw it.
    Held,
    /// A caller in the binary: a return.
    Caller,
    /// A caller outside the binary: a library.
    Library,
}

/// A frame unwound the weaker way, tagged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weak {
    /// By the frame pointer.
    FramePointer,
    /// By the analysis's stack offsets.
    Analysis,
}

impl Weak {
    /// Its tag.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::FramePointer => "frame pointer",
            Self::Analysis => "analysis",
        }
    }

    /// Its tag's tooltip: why it matters.
    pub const fn why(self) -> &'static str {
        match self {
            Self::FramePointer => {
                "Unwound by the frame pointer: no call frame information covers it, so \
                 the values read in this frame may be less certain"
            }
            Self::Analysis => {
                "Unwound by binbun's stack offsets: no call frame information covers \
                 it, so the values read in this frame may be less certain"
            }
        }
    }
}

/// A frame's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRow {
    /// Its frame's index (0, the innermost).
    pub index: usize,
    /// Its icon.
    pub icon: FrameIcon,
    /// Its function's name (the symbol outside the binary), else none.
    pub name: Option<String>,
    /// The offset of its place in its function, binbun's way (`+75h`),
    /// past its start.
    pub offset: Option<String>,
    /// Its place's address: static in the binary, else the live pc.
    pub address: u64,
    /// Its place in the binary (frame 0's pc, a caller's call), whose
    /// code its second line shows.
    pub code: Option<u64>,
    /// Outside the binary: its module's path.
    pub module: Option<String>,
    /// Unwound the weaker way.
    pub weak: Option<Weak>,
    /// Whether it is the selected frame.
    pub selected: bool,
}

/// A row of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A frame.
    Frame(FrameRow),
    /// A run of frames outside the binary, folded: the first's index,
    /// how many, their module's file name.
    Folded {
        /// The first frame's index.
        first: usize,
        /// How many frames.
        count: usize,
        /// Their module's file name.
        module: String,
    },
}

/// What the panel shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FramesBody {
    /// The frames under their threads' headers.
    List {
        /// The threads, the stop's first.
        threads: Vec<ThreadSection>,
        /// They are the stop's (else the last stop's: greyed, and not
        /// selectable).
        live: bool,
    },
    /// Nothing to list.
    Empty {
        /// Why.
        sentence: &'static str,
        /// Whether Run… would fill it.
        run: bool,
    },
}

/// A thread's header and its frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadSection {
    /// Its thread's id, if known.
    pub thread: Option<u64>,
    /// Its header: `Main thread · debuggee` (the one thread of a
    /// program), `Main thread`, its name, `Thread 2`.
    pub title: String,
    /// With more than one thread: whether it is the stop's or held.
    pub state: Option<ThreadState>,
    /// With more than one thread: whether it is open (it folds).
    pub open: Option<bool>,
    /// Its rows, innermost first, while open.
    pub entries: Vec<Entry>,
    /// While open without rows: why (being read, or did not read).
    pub note: Option<String>,
}

/// What a thread's state says beside its header.
pub const fn state_word(state: ThreadState) -> &'static str {
    match state {
        ThreadState::Stopped => "stopped",
        ThreadState::Held => "held",
    }
}

/// What a thread's state means, for its tooltip.
pub const fn state_why(state: ThreadState) -> &'static str {
    match state {
        ThreadState::Stopped => "The thread whose stop it is",
        ThreadState::Held => "Stopped with the program, where it was",
    }
}

/// The panel's own state: the runs of library frames opened, for the
/// frames read at one stop; the threads opened or folded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FramesPanel {
    generation: Option<u64>,
    open: HashSet<(Option<u64>, usize)>,
    /// Threads opened or folded by the person (else the stop's and the
    /// selected one open, the others folded).
    threads: HashMap<u64, bool>,
}

impl FramesPanel {
    /// Opens the folded run starting at frame `first` of `thread`'s
    /// frames in `view`.
    pub fn open(&mut self, view: &DebugView, thread: Option<u64>, first: usize) {
        if self.generation != view.frames_generation {
            self.generation = view.frames_generation;
            self.open.clear();
        }
        self.open.insert((thread, first));
    }

    /// Whether the run starting at frame `first` of `thread`'s frames in
    /// `view` is open.
    fn is_open(&self, view: &DebugView, thread: Option<u64>, first: usize) -> bool {
        self.generation == view.frames_generation && self.open.contains(&(thread, first))
    }

    /// Whether thread `thread`'s header is open in `view`.
    fn thread_open(&self, view: &DebugView, thread: &ThreadView) -> bool {
        self.threads.get(&thread.id).copied().unwrap_or(
            thread.state == ThreadState::Stopped || Some(thread.id) == view.frames_thread,
        )
    }

    /// Opens thread `id`'s header in `view`, or folds it.
    pub fn toggle_thread(&mut self, view: &DebugView, id: u64) {
        let open = view
            .threads
            .iter()
            .find(|thread| thread.id == id)
            .is_some_and(|thread| self.thread_open(view, thread));
        self.threads.insert(id, !open);
    }

    /// The reads of the frames of the threads opened that are not read or
    /// asked at the stop.
    pub fn reads(&self, view: &DebugView) -> Vec<Request> {
        if view.threads.len() < 2 {
            return Vec::new();
        }
        view.threads
            .iter()
            .filter(|thread| self.thread_open(view, thread))
            .filter_map(|thread| view.thread_frames_request(thread.id))
            .collect()
    }

    /// The panel's body for `view`.
    pub fn body(&self, view: &DebugView) -> FramesBody {
        if view.frames.is_empty() {
            let (sentence, run) = match &view.state {
                DebugState::Idle => ("Run a program to see its frames here", true),
                DebugState::Starting => ("The program is starting", false),
                DebugState::Running | DebugState::Pausing => {
                    ("The program runs: its frames show when it stops", false)
                }
                DebugState::Stopped => ("Reading the frames…", false),
                DebugState::Failed(_) => ("The program did not start", true),
                DebugState::Exited(_)
                | DebugState::Killed(_)
                | DebugState::Terminated
                | DebugState::Detached
                | DebugState::Lost(_) => ("The program ended", true),
            };
            return FramesBody::Empty { sentence, run };
        }
        let live = view.frames_live();
        if view.threads.len() < 2 {
            let section = ThreadSection {
                thread: view.frames_thread,
                title: one_thread(view),
                state: None,
                open: None,
                entries: self.entries(view, view.frames_thread, &view.frames, true),
                note: None,
            };
            return FramesBody::List {
                threads: vec![section],
                live,
            };
        }
        // The stop's thread first, the others as the stub lists them.
        let mut threads: Vec<_> = view.threads.iter().collect();
        threads.sort_by_key(|thread| thread.state != ThreadState::Stopped);
        let threads = threads
            .into_iter()
            .map(|thread| {
                let open = self.thread_open(view, thread);
                let (entries, note) = match (open, view.frames_of(thread.id)) {
                    (false, _) => (Vec::new(), None),
                    (true, Some(Ok(frames))) => {
                        let stopped = thread.state == ThreadState::Stopped;
                        (self.entries(view, Some(thread.id), frames, stopped), None)
                    }
                    (true, Some(Err(why))) => (Vec::new(), Some(why.to_owned())),
                    (true, None) if live => (Vec::new(), Some("Reading the frames…".to_owned())),
                    (true, None) => (Vec::new(), Some("Not read at this stop".to_owned())),
                };
                ThreadSection {
                    thread: Some(thread.id),
                    title: thread_title(view, thread),
                    state: Some(thread.state),
                    open: Some(open),
                    entries,
                    note,
                }
            })
            .collect();
        FramesBody::List { threads, live }
    }

    /// The rows of `frames`, `thread`'s in `view` (`stopped`: the stop's).
    fn entries(
        &self,
        view: &DebugView,
        thread: Option<u64>,
        frames: &[FrameView],
        stopped: bool,
    ) -> Vec<Entry> {
        let selected = (thread == view.frames_thread).then_some(view.selected_frame);
        let mut entries = Vec::new();
        let mut index = 0;
        while let Some(frame) = frames.get(index) {
            // A run of two or more frames outside the binary in one
            // module, past the innermost, folds unless opened.
            let run = if index > 0 && !frame.in_binary() {
                frames
                    .iter()
                    .skip(index)
                    .take_while(|other| !other.in_binary() && other.module == frame.module)
                    .count()
            } else {
                1
            };
            if run >= 2 && !self.is_open(view, thread, index) {
                entries.push(Entry::Folded {
                    first: index,
                    count: run,
                    module: frame.module.as_deref().map_or("", file_name).to_owned(),
                });
                index += run;
                continue;
            }
            let mut shown = row(index, frame, Some(index) == selected);
            if index == 0 && !stopped {
                shown.icon = FrameIcon::Held;
            }
            entries.push(Entry::Frame(shown));
            index += 1;
        }
        entries
    }
}

/// The one thread's header: `Main thread · debuggee` (the thread whose
/// id is the process's is its main thread).
fn one_thread(view: &DebugView) -> String {
    let program = view
        .started
        .as_ref()
        .map(|started| file_name(&started.program).to_owned());
    let pid = view.started.as_ref().and_then(|started| started.pid);
    let thread = match view.frames_thread {
        Some(thread) if Some(thread) == pid => "Main thread".to_owned(),
        Some(thread) => format!("Thread {thread}"),
        None => "Thread".to_owned(),
    };
    match program {
        Some(program) => format!("{thread} · {program}"),
        None => thread,
    }
}

/// A thread's header among several: `Main thread` (its id the
/// process's), the name the program gave it, else `Thread 2` (its number
/// in the run, else its id).
fn thread_title(view: &DebugView, thread: &ThreadView) -> String {
    let pid = view.started.as_ref().and_then(|started| started.pid);
    if Some(thread.id) == pid {
        return "Main thread".to_owned();
    }
    // A thread's name is the program's own unless the program named it.
    let main = view
        .threads
        .iter()
        .find(|other| Some(other.id) == pid)
        .and_then(|main| main.name.as_deref());
    match thread.name.as_deref() {
        Some(name) if !name.is_empty() && pid.is_some() && Some(name) != main => name.to_owned(),
        _ => match view.thread_number(thread.id) {
            Some(number) => format!("Thread {number}"),
            None => format!("Thread {}", thread.id),
        },
    }
}

/// Frame `index`'s row.
fn row(index: usize, frame: &FrameView, selected: bool) -> FrameRow {
    let icon = match (index, frame.in_binary()) {
        (0, _) => FrameIcon::Stop,
        (_, true) => FrameIcon::Caller,
        (_, false) => FrameIcon::Library,
    };
    let weak = match frame.how {
        How::Registers | How::Cfi => None,
        How::FramePointer => Some(Weak::FramePointer),
        How::Analysis => Some(Weak::Analysis),
    };
    let written = |by: u64| (by > 0).then(|| format!("+{by:X}h"));
    if let Some(address) = frame.address {
        let code = frame.call.unwrap_or(address);
        let offset = frame
            .function
            .and_then(|entry| written(code.saturating_sub(entry)));
        return FrameRow {
            index,
            icon,
            name: frame.name.clone(),
            offset,
            address: code,
            code: Some(code),
            module: None,
            weak,
            selected,
        };
    }
    let (name, offset) = match frame.symbol.as_deref() {
        Some(symbol) => match symbol.rsplit_once("+0x") {
            Some((name, hex)) => match u64::from_str_radix(hex, 16) {
                Ok(by) => (Some(name.to_owned()), written(by)),
                Err(_) => (Some(symbol.to_owned()), None),
            },
            None => (Some(symbol.to_owned()), None),
        },
        None => (None, None),
    };
    FrameRow {
        index,
        icon,
        name,
        offset,
        address: frame.pc,
        code: None,
        module: frame.module.clone(),
        weak,
        selected,
    }
}

/// The last component of a path.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use binbun_session::debugger::{
        Debug, Frame, How, Read, Reason, Reply, Request, Started, State, Stopped, Thread,
        ThreadState,
    };

    use super::{Entry, FrameIcon, FramesBody, FramesPanel, ThreadSection, Weak};
    use crate::debug::{DebugView, FRAMES};

    const BINARY: &str = "/repo/tests/fixtures/debuggee-O0-x86_64.elf";
    const LIBC: &str = "/usr/lib/libc.so.6";

    fn inside(pc: u64, entry: u64, name: &str, how: How) -> Frame {
        Frame {
            pc,
            address: Some(pc - 0x5555_5555_4000),
            function: Some(entry),
            name: Some(name.into()),
            symbol: None,
            cfa: 0,
            return_address: None,
            module: Some(BINARY.into()),
            how,
        }
    }

    fn outside(pc: u64, symbol: Option<&str>) -> Frame {
        Frame {
            pc,
            address: None,
            function: None,
            name: None,
            symbol: symbol.map(str::to_owned),
            cfa: 0,
            return_address: None,
            module: Some(LIBC.into()),
            how: How::Cfi,
        }
    }

    /// The fixture's stop (`values`, at `count_request`'s 0x14ED), its
    /// frames read as the Debugger reads them.
    fn at_the_stop() -> DebugView {
        let mut view = DebugView::default();
        view.apply(&Debug::State(State::Starting));
        view.apply(&Debug::Started(Arc::new(Started {
            program: BINARY.into(),
            args: vec!["values".into()],
            pid: Some(1),
            launched: true,
        })));
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation: 3,
            thread: Some(1),
            pc: 0x5555_5555_54ed,
            address: Some(0x14ed),
            place: None,
            reason: Reason::Breakpoint { id: 1 },
        }))));
        let read = view.frames_request().expect("stopped");
        assert!(matches!(
            read,
            Request::Read {
                generation: 3,
                read: Read::Frames {
                    thread: None,
                    limit: FRAMES
                }
            }
        ));
        view.send(read, |_| 1);
        view.apply(&Debug::Reply {
            request: 1,
            result: Ok(Reply::Frames(Arc::from([
                inside(0x5555_5555_54ed, 0x14cd, "count_request", How::Registers),
                inside(0x5555_5555_55b9, 0x153f, "describe_request", How::Cfi),
                inside(0x5555_5555_59f8, 0x17c1, "main", How::Cfi),
                outside(0x7fff_f7c2_7781, Some("__libc_init_first+0x91")),
                outside(0x7fff_f7c2_78b9, Some("__libc_start_main+0x89")),
                inside(0x5555_5555_5145, 0x1120, "_start", How::Analysis),
            ]))),
        });
        // The call before each return address: 5 bytes long.
        view.locate_calls(|address| Some(address - 5));
        view
    }

    /// The body's threads.
    fn sections(body: &FramesBody) -> &[ThreadSection] {
        let FramesBody::List { threads, .. } = body else {
            panic!("a list");
        };
        threads
    }

    /// Each entry of the first thread in short.
    fn shown(body: &FramesBody) -> Vec<String> {
        entries(&sections(body)[0])
    }

    /// Each entry in short: a frame's icon, name and offset, address,
    /// code place or module, tag; a fold's count and module.
    fn entries(section: &ThreadSection) -> Vec<String> {
        section
            .entries
            .iter()
            .map(|entry| match entry {
                Entry::Frame(row) => format!(
                    "{:?} {}{} {:X} {} {}",
                    row.icon,
                    row.name.as_deref().unwrap_or("?"),
                    row.offset.as_deref().unwrap_or(""),
                    row.address,
                    row.code.map_or_else(
                        || row.module.clone().unwrap_or_default(),
                        |code| format!("{code:X}")
                    ),
                    row.weak.map_or("", Weak::tag),
                ),
                Entry::Folded {
                    first,
                    count,
                    module,
                } => {
                    format!("{count} frames in {module} from {first}")
                }
            })
            .collect()
    }

    #[test]
    fn rows_at_the_fixtures_stop_fold_libc_until_opened() {
        let view = at_the_stop();
        let mut panel = FramesPanel::default();
        let body = panel.body(&view);
        let FramesBody::List { threads, live } = &body else {
            panic!("a list");
        };
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].title, "Main thread · debuggee-O0-x86_64.elf");
        assert_eq!((threads[0].state, threads[0].open), (None, None));
        assert!(live);
        // A caller's place is its call (5 bytes before its return).
        assert_eq!(
            shown(&body),
            [
                "Stop count_request+20h 14ED 14ED ",
                "Caller describe_request+75h 15B4 15B4 ",
                "Caller main+232h 19F3 19F3 ",
                "2 frames in libc.so.6 from 3",
                "Caller _start+20h 1140 1140 analysis",
            ]
        );
        panel.open(&view, Some(1), 3);
        assert_eq!(
            shown(&panel.body(&view))[3..5],
            [
                format!("Library __libc_init_first+91h 7FFFF7C27781 {LIBC} "),
                format!("Library __libc_start_main+89h 7FFFF7C278B9 {LIBC} "),
            ]
        );
        // The next stop's frames fold again.
        let mut next = at_the_stop();
        next.frames_generation = Some(4);
        assert_eq!(shown(&panel.body(&next))[3], "2 frames in libc.so.6 from 3");
    }

    #[test]
    fn a_stop_in_a_library_shows_its_innermost_frame_and_folds_the_rest() {
        let mut view = DebugView::default();
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation: 1,
            thread: Some(1),
            pc: 0x7fff_f7e9_d1ad,
            address: None,
            place: Some("read+0x9d in libc.so.6".into()),
            reason: Reason::Pause,
        }))));
        view.send(view.frames_request().expect("stopped"), |_| 1);
        view.apply(&Debug::Reply {
            request: 1,
            result: Ok(Reply::Frames(Arc::from([
                outside(0x7fff_f7e9_d1ad, Some("read+0x9d")),
                outside(0x7fff_f7e1_0000, Some("_IO_file_underflow+0x10")),
                outside(0x7fff_f7e1_1000, Some("_IO_default_uflow+0x30")),
                inside(0x5555_5555_5531, 0x14cd, "main", How::FramePointer),
            ]))),
        });
        let body = FramesPanel::default().body(&view);
        let entries = shown(&body);
        assert!(entries[0].starts_with("Stop read+9Dh 7FFFF7E9D1AD"));
        assert_eq!(entries[1], "2 frames in libc.so.6 from 1");
        assert!(entries[2].ends_with("frame pointer"));
        assert_eq!(sections(&body)[0].title, "Thread 1");
    }

    #[test]
    fn selecting_a_frame_lights_its_row_and_moves_to_its_call() {
        let mut view = at_the_stop();
        assert_eq!(view.select_frame(1), Some(0x15b4));
        assert_eq!(view.frame_line(), Some(0x15b4));
        let body = FramesPanel::default().body(&view);
        let lit: Vec<usize> = sections(&body)[0]
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Frame(row) if row.selected => Some(row.index),
                Entry::Frame(_) | Entry::Folded { .. } => None,
            })
            .collect();
        assert_eq!(lit, [1]);
        // Outside the binary: selected, nowhere to move the views.
        assert_eq!(view.select_frame(3), None);
        assert_eq!(view.selected_frame, 3);
        assert_eq!(view.frame_line(), None);
    }

    #[test]
    fn running_and_ended_grey_the_last_stops_frames() {
        let mut view = at_the_stop();
        view.select_frame(1);
        view.apply(&Debug::State(State::Running));
        let panel = FramesPanel::default();
        let body = panel.body(&view);
        let FramesBody::List { threads, live } = &body else {
            panic!("the last stop's rows");
        };
        assert!(!live);
        assert_eq!(threads[0].entries.len(), 5);
        assert_eq!(threads[0].title, "Main thread · debuggee-O0-x86_64.elf");
        // Not live: selecting does nothing.
        assert_eq!(view.select_frame(2), None);
        assert_eq!(view.selected_frame, 1);
        view.apply(&Debug::State(State::Exited { code: 3 }));
        assert!(matches!(
            panel.body(&view),
            FramesBody::List { live: false, .. }
        ));
        // A new run starts empty.
        view.apply(&Debug::State(State::Starting));
        assert!(matches!(
            panel.body(&view),
            FramesBody::Empty { run: false, .. }
        ));
    }

    #[test]
    fn with_no_session_it_says_how_to_start_one() {
        assert!(matches!(
            FramesPanel::default().body(&DebugView::default()),
            FramesBody::Empty { run: true, .. }
        ));
    }

    #[test]
    fn a_lone_library_frame_is_not_folded() {
        let mut view = at_the_stop();
        view.frames.remove(4);
        let entries = shown(&FramesPanel::default().body(&view));
        assert!(entries[3].starts_with("Library __libc_init_first+91h"));
    }

    /// The threads fixture's stop: main (thread 1) at `main_stop`, the
    /// worker (thread 2) held in `worker_spin`.
    const WORKER: u64 = 2;

    fn threads_stop(view: &mut DebugView, generation: u64, number: &mut u64) {
        fn send(view: &mut DebugView, request: Request, number: &mut u64) -> u64 {
            *number += 1;
            view.send(request, |_| *number);
            *number
        }
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation,
            thread: Some(1),
            pc: 0x5555_5555_51d0,
            address: Some(0x11d0),
            place: None,
            reason: Reason::Breakpoint { id: 1 },
        }))));
        let read = view.frames_request().expect("stopped");
        let request = send(view, read, number);
        view.apply(&Debug::Reply {
            request,
            result: Ok(Reply::Frames(Arc::from([
                inside(0x5555_5555_51d0, 0x11c9, "main_stop", How::Registers),
                inside(0x5555_5555_5260, 0x11e0, "main", How::Cfi),
            ]))),
        });
        let read = view.threads_request().expect("stopped");
        let request = send(view, read, number);
        view.apply(&Debug::Reply {
            request,
            result: Ok(Reply::Threads(Arc::from([
                Thread {
                    id: 1,
                    name: Some("threads-O0-x86_".into()),
                    core: Some(0),
                    state: ThreadState::Stopped,
                },
                Thread {
                    id: WORKER,
                    name: Some("threads-O0-x86_".into()),
                    core: Some(1),
                    state: ThreadState::Held,
                },
            ]))),
        });
    }

    #[test]
    fn each_thread_has_a_header_the_others_read_when_opened() {
        let mut view = DebugView::default();
        view.apply(&Debug::State(State::Starting));
        view.apply(&Debug::Started(Arc::new(Started {
            program: "/repo/tests/fixtures/threads-O0-x86_64.elf".into(),
            args: Vec::new(),
            pid: Some(1),
            launched: true,
        })));
        let mut number = 0;
        threads_stop(&mut view, 3, &mut number);
        let mut panel = FramesPanel::default();
        let body = panel.body(&view);
        let threads = sections(&body);
        let heads: Vec<_> = threads
            .iter()
            .map(|thread| (thread.title.as_str(), thread.state, thread.open))
            .collect();
        assert_eq!(
            heads,
            [
                ("Main thread", Some(ThreadState::Stopped), Some(true)),
                ("Thread 2", Some(ThreadState::Held), Some(false)),
            ]
        );
        assert_eq!(entries(&threads[0]).len(), 2);
        assert_eq!(threads[1].entries, Vec::<Entry>::new());
        // Folded: nothing read.
        assert!(panel.reads(&view).is_empty());
        panel.toggle_thread(&view, WORKER);
        let reads = panel.reads(&view);
        assert!(matches!(
            reads.as_slice(),
            [Request::Read {
                generation: 3,
                read: Read::Frames {
                    thread: Some(WORKER),
                    limit: FRAMES
                }
            }]
        ));
        let body = panel.body(&view);
        assert_eq!(
            sections(&body)[1].note.as_deref(),
            Some("Reading the frames…")
        );
        for read in reads {
            view.send(read, |_| 10);
        }
        // Asked once.
        assert!(panel.reads(&view).is_empty());
        view.apply(&Debug::Reply {
            request: 10,
            result: Ok(Reply::Frames(Arc::from([
                inside(0x5555_5555_5190, 0x1169, "worker_spin", How::Registers),
                inside(0x5555_5555_51c0, 0x11a0, "worker_main", How::Cfi),
            ]))),
        });
        view.locate_calls(|address| Some(address - 5));
        let body = panel.body(&view);
        let worker = &sections(&body)[1];
        assert_eq!(
            entries(worker),
            [
                "Held worker_spin+27h 1190 1190 ",
                "Caller worker_main+1Bh 11BB 11BB "
            ]
        );
        assert!(worker.entries.iter().all(|entry| !matches!(
            entry,
            Entry::Frame(row) if row.selected
        )));
        assert!(matches!(
            &sections(&body)[0].entries[0],
            Entry::Frame(row) if row.selected && row.icon == FrameIcon::Stop
        ));
        // Folded again, it stays read; the next stop reads it again.
        panel.toggle_thread(&view, WORKER);
        assert_eq!(sections(&panel.body(&view))[1].open, Some(false));
        panel.toggle_thread(&view, WORKER);
        threads_stop(&mut view, 4, &mut number);
        assert_eq!(panel.reads(&view).len(), 1);
    }

    #[test]
    fn a_lone_thread_keeps_its_one_header_once_threads_are_read() {
        let mut view = at_the_stop();
        view.send(view.threads_request().expect("stopped"), |_| 9);
        view.apply(&Debug::Reply {
            request: 9,
            result: Ok(Reply::Threads(Arc::from([Thread {
                id: 1,
                name: None,
                core: None,
                state: ThreadState::Stopped,
            }]))),
        });
        let body = FramesPanel::default().body(&view);
        assert_eq!(sections(&body).len(), 1);
        assert_eq!(
            sections(&body)[0].title,
            "Main thread · debuggee-O0-x86_64.elf"
        );
        assert!(FramesPanel::default().reads(&view).is_empty());
    }
}

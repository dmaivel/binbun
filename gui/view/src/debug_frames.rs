//! The Frames panel: the stop's thread as a section header over its
//! frames, innermost first, each a two-line row: its icon (the stop's
//! arrow, a caller's return, a library), the function and the offset of
//! its place (frame 0's pc, a caller's call), its static address; under
//! them the code at that place (the app reads it: the C line, else the
//! instruction) or, outside the binary, the module's path. A frame
//! unwound the weaker way (the frame pointer, the analysis's offsets) is
//! tagged. Runs of frames outside the binary fold into one row that opens
//! on a click. The selected frame is lit; the last stop's frames are
//! greyed while the program runs and after it ended; with no session, how
//! to start one.

use std::collections::HashSet;

use binbun_session::debugger::How;

use crate::debug::{DebugState, DebugView, FrameView};

/// A frame's icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameIcon {
    /// The innermost frame: the stop's arrow.
    Stop,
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
    /// The frames under their thread's header.
    List {
        /// The header: `Thread 1 · debuggee`.
        thread: String,
        /// The rows, innermost first.
        entries: Vec<Entry>,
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

/// The panel's own state: the runs of library frames opened, for the
/// frames read at one stop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FramesPanel {
    generation: Option<u64>,
    open: HashSet<usize>,
}

impl FramesPanel {
    /// Opens the folded run starting at frame `first` of `view`'s frames.
    pub fn open(&mut self, view: &DebugView, first: usize) {
        if self.generation != view.frames_generation {
            self.generation = view.frames_generation;
            self.open.clear();
        }
        self.open.insert(first);
    }

    /// Whether the run starting at frame `first` of `view`'s frames is
    /// open.
    fn is_open(&self, view: &DebugView, first: usize) -> bool {
        self.generation == view.frames_generation && self.open.contains(&first)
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
        let program = view
            .started
            .as_ref()
            .map(|started| file_name(&started.program).to_owned());
        // The thread whose id is the process's is its main thread.
        let pid = view.started.as_ref().and_then(|started| started.pid);
        let thread = match view.frames_thread {
            Some(thread) if Some(thread) == pid => "Main thread".to_owned(),
            Some(thread) => format!("Thread {thread}"),
            None => "Thread".to_owned(),
        };
        let thread = match program {
            Some(program) => format!("{thread} · {program}"),
            None => thread,
        };
        let mut entries = Vec::new();
        let frames = &view.frames;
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
            if run >= 2 && !self.is_open(view, index) {
                entries.push(Entry::Folded {
                    first: index,
                    count: run,
                    module: frame.module.as_deref().map_or("", file_name).to_owned(),
                });
                index += run;
                continue;
            }
            entries.push(Entry::Frame(row(
                index,
                frame,
                index == view.selected_frame,
            )));
            index += 1;
        }
        FramesBody::List {
            thread,
            entries,
            live: view.frames_live(),
        }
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
        Debug, Frame, How, Read, Reason, Reply, Request, Started, State, Stopped,
    };

    use super::{Entry, FramesBody, FramesPanel, Weak};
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
                read: Read::Frames { limit: FRAMES }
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

    /// Each entry in short: a frame's icon, name and offset, address,
    /// code place or module, tag; a fold's count and module.
    fn shown(body: &FramesBody) -> Vec<String> {
        let FramesBody::List { entries, .. } = body else {
            panic!("a list");
        };
        entries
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
        let FramesBody::List { thread, live, .. } = &body else {
            panic!("a list");
        };
        assert_eq!(thread, "Main thread · debuggee-O0-x86_64.elf");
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
        panel.open(&view, 3);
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
        let FramesBody::List { thread, .. } = body else {
            panic!("a list");
        };
        assert_eq!(thread, "Thread 1");
    }

    #[test]
    fn selecting_a_frame_lights_its_row_and_moves_to_its_call() {
        let mut view = at_the_stop();
        assert_eq!(view.select_frame(1), Some(0x15b4));
        assert_eq!(view.frame_line(), Some(0x15b4));
        let FramesBody::List { entries, .. } = FramesPanel::default().body(&view) else {
            panic!("a list");
        };
        let lit: Vec<usize> = entries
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
        let FramesBody::List {
            entries,
            live,
            thread,
        } = panel.body(&view)
        else {
            panic!("the last stop's rows");
        };
        assert!(!live);
        assert_eq!(entries.len(), 5);
        assert_eq!(thread, "Main thread · debuggee-O0-x86_64.elf");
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
}

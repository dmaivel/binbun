//! Where the debugger's marks go in the code views: the stop's row (its
//! band and its arrow), a caller frame's (a paler band, a hollow arrow),
//! the breakpoints' glyphs in the debug column, and which way the pc is
//! from a pane that does not show it.
//!
//! The listing marks the instruction rows at those static addresses. The
//! C marks the line [`CDocument::line_for`] gives (the line holding the
//! instruction, else the nearest statement after it), underlining only
//! the stop line's tokens that came from the pc. A C line's breakpoint is
//! drawn on the line it was set on where its entry instructions are
//! there, else on their lines; an instruction's on its line.

use std::collections::BTreeMap;

use crate::cdoc::CDocument;
use crate::debug::{BreakpointView, DebugView, Glyph};
use crate::listing::{LineKind, Listing};

/// The arrow in the debug column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrow {
    /// The stop's row: filled, over the stop line.
    Stop,
    /// A selected caller frame's call instruction, or the innermost frame
    /// in the binary at a stop outside it: hollow, over the caller line.
    Caller,
}

/// Where the stop and the caller line are, as static addresses: the
/// stop's own address (in the binary), and [`DebugView::frame_line`].
pub fn stop_and_caller(debug: &DebugView) -> (Option<u64>, Option<u64>) {
    let stop = debug.stop.as_ref().and_then(|stop| stop.address);
    (stop, debug.frame_line())
}

/// The arrow on the instruction at `address`, if the stop or the caller
/// line is there (the stop's wins where both are).
pub fn arrow_at(debug: &DebugView, address: u64) -> Option<Arrow> {
    match stop_and_caller(debug) {
        (Some(stop), _) if stop == address => Some(Arrow::Stop),
        (_, Some(caller)) if caller == address => Some(Arrow::Caller),
        _ => None,
    }
}

/// The listing's row of the instruction at `address`, if it is one.
pub fn listing_row(listing: &Listing, address: u64) -> Option<u64> {
    let n = listing.line_of(address);
    listing
        .line(n)
        .filter(|line| line.kind == LineKind::Instruction && line.address == address)
        .map(|_| n)
}

/// Which way a row is from the rows a pane shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Before the first row shown.
    Above,
    /// After the last.
    Below,
}

/// Where `row` is from the `rows` shown from `first`: `None` if shown.
pub fn elsewhere(row: u64, first: u64, rows: u64) -> Option<Side> {
    if row < first {
        Some(Side::Above)
    } else if row >= first.saturating_add(rows.max(1)) {
        Some(Side::Below)
    } else {
        None
    }
}

/// A breakpoint drawn on a C line: its id and glyph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineBreakpoint {
    /// The breakpoint's id (a click on its glyph removes it).
    pub id: u64,
    /// Its glyph.
    pub glyph: Glyph,
}

/// The debugger's marks in one C document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CMarks {
    /// The stop line.
    pub stop: Option<usize>,
    /// The caller line.
    pub caller: Option<usize>,
    /// The stop line's tokens (indices of [`CDocument::spans`]) that came
    /// from the pc: underlined.
    pub pc_spans: Vec<usize>,
    /// Each line's breakpoint, the most telling where several share one.
    pub breakpoints: BTreeMap<usize, LineBreakpoint>,
}

impl CMarks {
    /// The arrow on line `n`, if any (the stop's wins).
    pub fn arrow(&self, n: usize) -> Option<Arrow> {
        if self.stop == Some(n) {
            Some(Arrow::Stop)
        } else if self.caller == Some(n) {
            Some(Arrow::Caller)
        } else {
            None
        }
    }
}

/// The debugger's marks in `document`; `inside` says which instructions
/// are of its function (a place outside it marks no line).
pub fn c_marks(debug: &DebugView, document: &CDocument, inside: impl Fn(u64) -> bool) -> CMarks {
    let (stop, caller) = stop_and_caller(debug);
    let line = |address: Option<u64>| {
        address
            .filter(|&a| inside(a))
            .and_then(|a| document.line_for(a))
    };
    let stop_line = line(stop);
    let pc_spans = match (stop_line, stop.filter(|&a| inside(a))) {
        (Some(n), Some(pc)) => {
            let on = document.lines.get(n).map_or(0..0, |l| l.spans.clone());
            document
                .spans_of(pc)
                .into_iter()
                .filter(|s| on.contains(s))
                .collect()
        }
        _ => Vec::new(),
    };
    let mut breakpoints: BTreeMap<usize, LineBreakpoint> = BTreeMap::new();
    for breakpoint in &debug.breakpoints {
        let mine: Vec<u64> = breakpoint
            .addresses
            .iter()
            .copied()
            .filter(|&a| inside(a))
            .collect();
        let address_lines: Vec<usize> = mine.iter().filter_map(|&a| document.line_for(a)).collect();
        // Its own line where its instructions are there (a line number
        // is its view's), else theirs.
        let set_on = breakpoint
            .line
            .filter(|&(entry, n)| entry == document.entry && n < document.lines.len())
            .map(|(_, n)| n)
            .filter(|&n| {
                mine.is_empty() || mine.iter().any(|&a| document.lines_of(a).any(|l| l == n))
            });
        let lines = set_on.map_or(address_lines, |n| vec![n]);
        let drawn = LineBreakpoint {
            id: breakpoint.id,
            glyph: breakpoint.glyph,
        };
        for n in lines {
            breakpoints
                .entry(n)
                .and_modify(|b| {
                    if telling(drawn.glyph) > telling(b.glyph) {
                        *b = drawn;
                    }
                })
                .or_insert(drawn);
        }
    }
    CMarks {
        stop: stop_line,
        caller: line(caller),
        pc_spans,
        breakpoints,
    }
}

/// How much a glyph tells where several breakpoints share a line: one
/// that stops the program before one that may, before one that will not.
const fn telling(glyph: Glyph) -> u8 {
    match glyph {
        Glyph::Enabled => 4,
        Glyph::Conditional => 3,
        Glyph::Pending => 2,
        Glyph::Disabled => 1,
        Glyph::Unbound => 0,
    }
}

/// What a breakpoint's glyph says on hovering it: its number and its
/// state, the times it stopped the program, why it is not set.
pub fn breakpoint_tip(breakpoint: &BreakpointView) -> String {
    let id = breakpoint.id;
    match breakpoint.glyph {
        Glyph::Enabled | Glyph::Conditional if breakpoint.hits > 0 => {
            format!("Breakpoint {id} \u{b7} hit {}", breakpoint.hits)
        }
        Glyph::Enabled | Glyph::Conditional => format!("Breakpoint {id}"),
        Glyph::Disabled => format!("Breakpoint {id} \u{b7} disabled"),
        Glyph::Pending => format!("Breakpoint {id} \u{b7} set at the next stop"),
        Glyph::Unbound => match &breakpoint.reason {
            Some(reason) => format!("Breakpoint {id} can't be set: {reason}"),
            None => format!("Breakpoint {id} can't be set"),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use binbun_session::View;
    use binbun_session::debugger::{
        Binding, Breakpoint, Debug, How, LineRef, ModuleId, Reason, State, Stopped,
    };

    use super::{Arrow, Side, breakpoint_tip, c_marks, elsewhere, listing_row, stop_and_caller};
    use crate::cdoc::CDocument;
    use crate::debug::{BreakpointView, DebugView, FrameView, Glyph};
    use crate::listing::{Listing, Options as ListingOptions};
    use crate::session::{Event, Session};
    use crate::settings::SymbolDownload;

    /// The fixture's stop: `count_request` at 0x14ED, where its loop's
    /// `mov rax, [rbp-18h]` loads `req` for the next statement.
    const STOP: u64 = 0x14ed;

    fn poll_until(session: &mut Session, done: impl Fn(&Event) -> bool) -> Vec<Event> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut seen = Vec::new();
        loop {
            let events = session.poll();
            let found = events.iter().any(&done);
            seen.extend(events);
            if found {
                return seen;
            }
            assert!(Instant::now() < deadline, "timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The O0 fixture's listing and `count_request`'s C (the reading
    /// view, the C's default).
    fn fixture() -> (Session, Arc<Listing>, Arc<CDocument>) {
        let dir =
            std::env::temp_dir().join(format!("binbun-gui-debug-marks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/debuggee-O0-x86_64.elf");
        let mut session = Session::open_in(
            path,
            Some(&dir),
            ListingOptions::default(),
            SymbolDownload::Never,
            Arc::new(|| {}),
        )
        .unwrap();
        let listing = poll_until(&mut session, |e| matches!(e, Event::Listing(_)))
            .into_iter()
            .find_map(|e| {
                if let Event::Listing(listing) = e {
                    Some(listing)
                } else {
                    None
                }
            })
            .unwrap();
        let function = session
            .database()
            .unwrap()
            .find_function("count_request")
            .unwrap();
        session.ensure(function, View::Reading);
        poll_until(
            &mut session,
            |e| matches!(e, Event::Document { function: f, result: Ok(_), .. } if *f == function),
        );
        let document = Arc::clone(session.document(function, View::Reading).unwrap());
        (session, listing, document)
    }

    /// Stopped at static `address` (a breakpoint's stop, generation 1).
    fn stopped(address: Option<u64>) -> DebugView {
        let mut debug = DebugView::default();
        debug.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation: 1,
            thread: Some(1),
            pc: 0x5555_5555_4000 + STOP,
            address,
            place: address
                .is_none()
                .then(|| "read+0x9d in libc.so.6".to_owned()),
            reason: Reason::Breakpoint { id: 1 },
        }))));
        debug
    }

    fn breakpoint(
        id: u64,
        addresses: Vec<u64>,
        line: Option<(u64, usize)>,
        enabled: bool,
    ) -> Breakpoint {
        Breakpoint {
            id,
            module: ModuleId {
                name: "debuggee-O0-x86_64.elf".to_owned(),
                build_id: None,
            },
            addresses,
            line: line.map(|(function, line)| LineRef { function, line }),
            enabled,
            binding: Binding::Bound,
            hits: 0,
        }
    }

    #[test]
    fn a_row_out_of_view_is_above_or_below() {
        assert_eq!(elsewhere(9, 10, 20), Some(Side::Above));
        assert_eq!(elsewhere(10, 10, 20), None);
        assert_eq!(elsewhere(29, 10, 20), None);
        assert_eq!(elsewhere(30, 10, 20), Some(Side::Below));
    }

    /// A glyph's tooltip: its hits once it stopped the program, why it
    /// is not set (the session's reason).
    #[test]
    fn a_breakpoints_tooltip_says_its_hits_or_why_it_is_not_set() {
        let mut set = BreakpointView::from(&breakpoint(2, vec![STOP], None, true));
        assert_eq!(breakpoint_tip(&set), "Breakpoint 2");
        set.hits = 3;
        assert_eq!(breakpoint_tip(&set), "Breakpoint 2 \u{b7} hit 3");
        let off = BreakpointView::from(&breakpoint(2, vec![STOP], None, false));
        assert_eq!(breakpoint_tip(&off), "Breakpoint 2 \u{b7} disabled");
        let mut other = breakpoint(2, vec![STOP], None, true);
        other.binding = Binding::Unbound("set in another build of debuggee".to_owned());
        assert_eq!(
            breakpoint_tip(&BreakpointView::from(&other)),
            "Breakpoint 2 can't be set: set in another build of debuggee"
        );
    }

    /// The fixture's stop bands `total += weigh(...)` by `line_for`, its
    /// listing row the instruction's; no token came from the pc, so none
    /// is underlined. A caller frame's line and the breakpoints follow.
    #[test]
    fn the_fixtures_stop_marks_its_row_and_its_c_line() {
        let (session, listing, document) = fixture();
        let db = session.database().unwrap();
        let entry = document.entry;
        let inside = |a: u64| listing.function_of(a).is_some_and(|(_, e)| e == entry);

        // The listing: the instruction's own row.
        let row = listing_row(&listing, STOP).unwrap();
        let rendered = listing.render(db, row, session.overlay()).text();
        assert!(rendered.contains("mov"), "{rendered}");
        assert!(rendered.contains("rbp-18h"), "{rendered}");
        assert_eq!(listing_row(&listing, STOP + 1), None);

        // The C: the stop line, no underline.
        let mut debug = stopped(Some(STOP));
        assert_eq!(stop_and_caller(&debug), (Some(STOP), None));
        let marks = c_marks(&debug, &document, inside);
        let n = marks.stop.unwrap();
        assert_eq!(Some(n), document.line_for(STOP));
        let text = document.line_text(n);
        assert!(text.contains("+= weigh("), "{text}");
        assert_eq!(marks.pc_spans, Vec::<usize>::new());
        assert_eq!(marks.arrow(n), Some(Arrow::Stop));
        assert_eq!(marks.caller, None);

        // After a step out of `weigh`: 0x150A (`cdqe`), which no line
        // holds, inside the `+=` line's instructions (0x14F7 to 0x150C):
        // that line, not the next statement's.
        let out = stopped(Some(0x150a));
        assert_eq!(document.lines_of(0x150a).next(), None);
        assert_eq!(c_marks(&out, &document, inside).stop, Some(n));

        // Stopped in `weigh`, `count_request`'s frame selected: its
        // `call weigh` is the caller line, on the stop's statement; the
        // stop, outside this function, marks no line here.
        let weigh = listing.find("weigh", session.overlay()).unwrap();
        let call = (row..row + 16)
            .filter_map(|r| listing.line(r))
            .map(|l| l.address)
            .find(|&a| {
                let n = listing.line_of(a);
                let text = listing.render(db, n, session.overlay()).text();
                text.contains("call") && text.contains("weigh")
            })
            .unwrap();
        let mut caller = stopped(Some(weigh));
        read(
            &mut caller,
            vec![
                frame(Some(weigh), Some(weigh)),
                frame(Some(call + 5), Some(call)),
            ],
        );
        assert_eq!(caller.select_frame(1), Some(call));
        assert_eq!(stop_and_caller(&caller), (Some(weigh), Some(call)));
        let marks = c_marks(&caller, &document, inside);
        assert_eq!((marks.stop, marks.caller), (None, Some(n)));
        assert_eq!(marks.arrow(n), Some(Arrow::Caller));
        assert_eq!(marks.pc_spans, Vec::<usize>::new());

        // Stopped outside the binary: no stop line, the innermost frame
        // inside it a caller line.
        let mut outside = stopped(None);
        read(
            &mut outside,
            vec![frame(None, None), frame(Some(STOP), Some(STOP))],
        );
        assert_eq!(stop_and_caller(&outside), (None, Some(STOP)));
        let marks = c_marks(&outside, &document, inside);
        assert_eq!((marks.stop, marks.caller), (None, Some(n)));

        // Breakpoints: an instruction's on its line, a line's on its own
        // line; a place outside the function on none.
        let mut placed = |set: Vec<Breakpoint>| {
            debug.apply(&Debug::Breakpoints(Arc::from(set)));
            c_marks(&debug, &document, inside)
                .breakpoints
                .iter()
                .map(|(&n, b)| (n, b.id, b.glyph))
                .collect::<Vec<(usize, u64, Glyph)>>()
        };
        assert_eq!(
            placed(vec![
                breakpoint(1, vec![STOP], None, true),
                breakpoint(2, vec![], Some((entry, 0)), true),
                breakpoint(3, vec![0x10], None, true),
            ]),
            vec![(0, 2, Glyph::Enabled), (n, 1, Glyph::Enabled)],
        );
        // A line's whose number is not where its instructions are here
        // (another view's): on its instructions' line.
        assert_eq!(
            placed(vec![breakpoint(4, vec![STOP], Some((entry, 0)), false)]),
            vec![(n, 4, Glyph::Disabled)],
        );
        // Two on one line: the one that stops the program shows, in
        // either order.
        for set in [
            vec![
                breakpoint(4, vec![STOP], None, false),
                breakpoint(1, vec![STOP], None, true),
            ],
            vec![
                breakpoint(1, vec![STOP], None, true),
                breakpoint(4, vec![STOP], None, false),
            ],
        ] {
            assert_eq!(placed(set), vec![(n, 1, Glyph::Enabled)]);
        }
    }

    /// `frames` read at `debug`'s stop.
    fn read(debug: &mut DebugView, frames: Vec<FrameView>) {
        debug.frames = frames;
        debug.frames_generation = debug.stop.as_ref().map(|stop| stop.generation);
    }

    fn frame(address: Option<u64>, call: Option<u64>) -> FrameView {
        FrameView {
            pc: address.unwrap_or(0x7fff_f7e0_0000),
            address,
            call,
            function: None,
            name: None,
            symbol: None,
            module: None,
            how: How::Cfi,
        }
    }
}

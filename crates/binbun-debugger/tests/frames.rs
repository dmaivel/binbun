#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! Frames under gdbserver, for real (skipped where gdbserver is not
//! installed), on `tests/fixtures/debuggee-x86_64.elf` (`debuggee.c`),
//! with ASLR off and on: at `parse_header`'s breakpoint the frames are
//! `parse_header` ← `main` ← libc's start ← `_start`, by the call frame
//! information; the chain `level_one` → `level_two` → `level_three` the
//! same, and, in a copy of the fixture whose `level_two` has no call frame
//! information (its entry's address range zeroed), by the engine's stack
//! pointer table ([`StackOffsets`] from `binbun`'s
//! `Database::stack_pointer`), read at the call; `dynamic_frame`, whose
//! frame is sized at run time, with its CFI hidden the same, by the
//! table's frame-pointer base, its caller's registers from its save slots
//! as the CFI has them (`rbx`, which the caller keeps its value in while
//! `dynamic_frame` uses it), the call's (`rax`) unavailable; the callee
//! `pops_argument`, which pops its argument (`ret 8`), and its caller,
//! neither with CFI, by the table read at the call; a fault inside libc's
//! `memset` has its frame in libc and its caller in the fixture, without
//! the slide said at launch.

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::cfg::FunctionId;
use binbun::decompile::{Assumptions, Options as DecompileOptions};
use binbun::locations::{Base as Located, SpTable};
use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::frames::{Base, Frame, How, StackOffsets, dwarf_number};
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::stop::{Fault, StopKind};
use binbun_debugger::target::{Options, Target};
use binbun_loader::Image;
use binbun_semantics::RegisterId;
use gdb_remote::signal::Signal;
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use object::{Object, ObjectSection};

const LONG: Duration = Duration::from_secs(20);
const INPUT: &[u8] = b"GET / HTTP/1.0\nHost: binbun\n\n";
const LIMIT: usize = 64;

/// Whether gdbserver is installed; says so when it is not.
fn have_gdbserver() -> bool {
    let found = std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .any(|dir| dir.join("gdbserver").is_file());
    if !found {
        eprintln!("gdbserver not installed: skipped");
    }
    found
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/debuggee-x86_64.elf")
        .canonicalize()
        .unwrap()
}

/// The fixture's functions, `[start, end)` static, by name.
struct Symbols(Vec<(String, u64, u64)>);

impl Symbols {
    fn of(path: &Path) -> (Self, u64) {
        let data = std::fs::read(path).unwrap();
        let image = Image::parse(&data).unwrap();
        let symbols = image
            .symbols
            .iter()
            .filter_map(|symbol| {
                let size = symbol.size.filter(|&size| size > 0)?;
                Some((symbol.name.clone(), symbol.address, symbol.address + size))
            })
            .collect();
        (Self(symbols), image.entry.unwrap())
    }

    fn range(&self, name: &str) -> (u64, u64) {
        let (_, start, end) = self.0.iter().find(|(symbol, ..)| symbol == name).unwrap();
        (*start, *end)
    }

    /// Whether the live `pc` is in function `name`, the image slid by
    /// `slide`.
    fn has(&self, name: &str, slide: u64, pc: u64) -> bool {
        let (start, end) = self.range(name);
        (start + slide..end + slide).contains(&pc)
    }
}

/// `path` launched with `arguments` and the input, stopped at its entry;
/// the slide said at launch if `static_entry`.
fn started(path: &Path, arguments: &[&str], aslr: bool, static_entry: Option<u64>) -> Target {
    let argv = std::iter::once(path.as_os_str().to_owned())
        .chain(arguments.iter().map(OsString::from))
        .collect();
    let launch = Launch {
        argv,
        cwd: None,
        env: Vec::new(),
        aslr,
        gdbserver: None,
        helper: Helper::new(
            env!("CARGO_BIN_EXE_binbun-debugger-exec"),
            Vec::<OsString>::new(),
        ),
        output_limit: 1 << 20,
        stdio: Stdio::Pipes,
    };
    let options = Options {
        static_entry,
        timeout: LONG,
    };
    let target = Target::launch(&launch, options).unwrap();
    let stdin = target.stdin().unwrap();
    stdin.write(INPUT).unwrap();
    stdin.close();
    target
}

/// Runs `target` to a breakpoint at the static `address`.
fn run_to(target: &mut Target, address: u64) {
    let live = target.to_live(address).unwrap();
    let id = target
        .add_breakpoint(live, BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
}

/// Each frame returns to the next, and each CFA is above the one before.
fn assert_chained(frames: &[Frame]) {
    for pair in frames.windows(2) {
        assert_eq!(pair[0].return_address, Some(pair[1].pc), "{frames:#x?}");
        assert!(pair[0].cfa < pair[1].cfa, "{frames:#x?}");
    }
}

fn is_libc(frame: &Frame) -> bool {
    frame
        .module
        .as_deref()
        .is_some_and(|module| module.ends_with("/libc.so.6"))
}

fn parse_header_frames(aslr: bool) {
    let path = fixture();
    let (symbols, entry) = Symbols::of(&path);
    let mut target = started(&path, &[], aslr, Some(entry));
    run_to(&mut target, symbols.range("parse_header").0);
    let slide = target.slide().unwrap();
    let frames = target.frames(None, LIMIT, None).unwrap();
    let main = path.to_str().unwrap();

    // Frame 0: the registers, at the function's entry: the CFA just above
    // the return address the call pushed.
    let rsp = target.register("rsp").unwrap().unwrap().to_u64().unwrap();
    let mut pushed = [0u8; 8];
    target.read_memory(rsp, &mut pushed).unwrap();
    assert_eq!(frames[0].how, How::Registers);
    assert!(symbols.has("parse_header", slide, frames[0].pc));
    assert_eq!(frames[0].cfa, rsp + 8);
    assert_eq!(frames[0].return_address, Some(u64::from_le_bytes(pushed)));
    assert_eq!(frames[0].module.as_deref(), Some(main));

    // Then main, libc's start, and `_start`, the outermost, all by CFI.
    assert!(symbols.has("main", slide, frames[1].pc), "{frames:#x?}");
    assert_eq!(frames[1].module.as_deref(), Some(main));
    assert!(is_libc(&frames[2]), "{frames:#x?}");
    let last = frames.last().unwrap();
    assert!(symbols.has("_start", slide, last.pc), "{frames:#x?}");
    assert_eq!(last.return_address, None);
    assert!(frames[2..frames.len() - 1].iter().all(is_libc));
    assert!(frames[1..].iter().all(|frame| frame.how == How::Cfi));
    assert_chained(&frames);

    // The limit cuts the walk short, the frames the same.
    assert_eq!(target.frames(None, 2, None).unwrap(), frames[..2]);
    target.kill().unwrap();
    target.finish();
}

#[test]
fn parse_header_unwinds_to_main_and_libc_start_without_aslr() {
    if have_gdbserver() {
        parse_header_frames(false);
    }
}

#[test]
fn parse_header_unwinds_to_main_and_libc_start_with_aslr() {
    if have_gdbserver() {
        parse_header_frames(true);
    }
}

/// The engine's stack pointer tables and save slots of the fixture's
/// functions (`binbun`'s `Database::stack_pointer`), each made when first
/// asked, of the function holding the pc asked about.
struct Engine<'a> {
    database: Database<'a>,
    tables: RefCell<BTreeMap<FunctionId, Option<SpTable>>>,
}

impl<'a> Engine<'a> {
    fn new(image: &'a Image<'a>) -> Self {
        Self {
            database: Database::new(image, Seeds::ALL).unwrap(),
            tables: RefCell::new(BTreeMap::new()),
        }
    }

    /// `f` of the table of the function holding `pc`.
    fn with<T>(&self, pc: u64, f: impl FnOnce(&SpTable) -> T) -> Option<T> {
        let program = self.database.program();
        let block = program.block_containing(pc)?;
        let (id, _) = self
            .database
            .functions()
            .find(|(_, function)| function.blocks.contains(&block))?;
        let mut tables = self.tables.borrow_mut();
        let table = tables.entry(id).or_insert_with(|| {
            let decompiled = self
                .database
                .decompile(id, &DecompileOptions::default())
                .result
                .ok()?;
            self.database
                .stack_pointer(id, Assumptions::NONE, &[], &decompiled)
        });
        table.as_ref().map(f)
    }

    /// The DWARF number of the engine's register `register`.
    fn dwarf(&self, register: RegisterId) -> Option<u16> {
        dwarf_number(self.database.declarations()?.info(register)?.name)
    }
}

impl StackOffsets for Engine<'_> {
    fn stack_pointer(&self, pc: u64) -> Option<Base> {
        match self.with(pc, |table| table.at(pc))?? {
            Located::Entry(offset) => Some(Base::Entry(offset)),
            Located::Register { register, offset } => Some(Base::Register {
                register: self.dwarf(register)?,
                offset,
            }),
        }
    }

    fn save_slots(&self, pc: u64) -> Vec<(u16, i64)> {
        self.with(pc, |table| {
            table
                .saves_at(pc)
                .iter()
                .filter_map(|save| Some((self.dwarf(save.register)?, save.offset)))
                .collect()
        })
        .unwrap_or_default()
    }
}

/// A copy of the fixture at `to` whose function at `start` has no call
/// frame information: its `.eh_frame` entry's address range zeroed (the
/// entry after its length, CIE pointer and 4-byte pc-relative start),
/// which no unwinder finds it by.
fn hide_cfi(to: &Path, start: u64) {
    let mut data = std::fs::read(fixture()).unwrap();
    let (at, offset) = {
        let file = object::File::parse(&*data).unwrap();
        let section = file.section_by_name(".eh_frame").unwrap();
        let eh_frame = EhFrame::new(section.data().unwrap(), LittleEndian);
        let bases = BaseAddresses::default().set_eh_frame(section.address());
        let mut entries = eh_frame.entries(&bases);
        let mut found = None;
        while let Some(entry) = entries.next().unwrap() {
            if let CieOrFde::Fde(partial) = entry {
                let fde = partial.parse(EhFrame::cie_from_offset).unwrap();
                if fde.initial_address() == start {
                    found = Some(fde.offset());
                }
            }
        }
        let (file_offset, _) = section.file_range().unwrap();
        (usize::try_from(file_offset).unwrap(), found.unwrap())
    };
    let range = at + offset + 12;
    data[range..range + 4].copy_from_slice(&[0; 4]);
    // The entry is still there, covering nothing.
    {
        let file = object::File::parse(&*data).unwrap();
        let section = file.section_by_name(".eh_frame").unwrap();
        let eh_frame = EhFrame::new(section.data().unwrap(), LittleEndian);
        let bases = BaseAddresses::default().set_eh_frame(section.address());
        let fde = eh_frame
            .partial_fde_from_offset(&bases, offset.into())
            .unwrap()
            .parse(EhFrame::cie_from_offset)
            .unwrap();
        assert_eq!((fde.initial_address(), fde.len()), (start, 0));
    }
    std::fs::copy(fixture(), to).unwrap();
    std::fs::write(to, data).unwrap();
}

#[test]
fn the_chain_unwinds_by_cfi_and_by_stack_offsets_where_its_cfi_is_hidden() {
    if !have_gdbserver() {
        return;
    }
    let path = fixture();
    let (symbols, entry) = Symbols::of(&path);
    let level_two = symbols.range("level_two").0;
    let scratch = std::env::temp_dir().join(format!("binbun-frames-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let hidden = scratch.join("debuggee-hidden.elf");
    hide_cfi(&hidden, level_two);
    let data = std::fs::read(&path).unwrap();
    let image = Image::parse(&data).unwrap();
    let engine = Engine::new(&image);
    let chain = ["level_three", "level_two", "level_one", "main"];

    for aslr in [false, true] {
        // The fixture: all by CFI.
        let mut target = started(&path, &[], aslr, Some(entry));
        run_to(&mut target, symbols.range("level_three").0);
        let slide = target.slide().unwrap();
        let frames = target.frames(None, LIMIT, None).unwrap();
        for (frame, name) in frames.iter().zip(chain) {
            assert!(symbols.has(name, slide, frame.pc), "{name}: {frames:#x?}");
        }
        assert!(frames[1..].iter().all(|frame| frame.how == How::Cfi));
        assert_chained(&frames);
        let statics = |frames: &[Frame], slide: u64| -> Vec<u64> {
            frames
                .iter()
                .take(4)
                .map(|frame| frame.pc - slide)
                .collect()
        };
        let fixture_pcs = statics(&frames, slide);
        target.kill().unwrap();
        target.finish();

        // Its copy without level_two's CFI: level_one is found by the
        // engine's table, the rest by CFI as before.
        let mut target = started(&hidden, &[], aslr, Some(entry));
        run_to(&mut target, symbols.range("level_three").0);
        let slide = target.slide().unwrap();
        let unwound = target.frames(None, LIMIT, Some(&engine)).unwrap();
        for (frame, name) in unwound.iter().zip(chain) {
            assert!(symbols.has(name, slide, frame.pc), "{name}: {unwound:#x?}");
        }
        let hows: Vec<How> = unwound.iter().map(|frame| frame.how).collect();
        assert_eq!(
            hows[..4],
            [How::Registers, How::Cfi, How::Analysis, How::Cfi]
        );
        assert!(unwound[4..].iter().all(|frame| frame.how == How::Cfi));
        assert_chained(&unwound);
        // The same functions' frames as the fixture's, at the same pcs.
        assert_eq!(statics(&unwound, slide), fixture_pcs);
        // Each caller's stack pointer is its callee's CFA.
        for pair in unwound[..4].windows(2) {
            assert_eq!(pair[1].registers.get("rsp"), Some(pair[0].cfa));
        }
        // level_one at its call: what the call changes unavailable, and
        // the registers callees keep too (level_two saves none: none is
        // taken unchanged from it).
        for name in ["rax", "rdi", "r11", "rbx", "rbp", "r12"] {
            assert_eq!(unwound[2].registers.get(name), None, "{name}");
        }
        assert_eq!(unwound[2].registers.get("rip"), Some(unwound[2].pc));
        // Without the offsets, level_one is not found by them.
        let without = target.frames(None, LIMIT, None).unwrap();
        assert!(symbols.has("level_two", slide, without[1].pc));
        assert!(
            without
                .get(2)
                .is_none_or(|frame| frame.how == How::FramePointer),
            "{without:#x?}"
        );
        target.kill().unwrap();
        target.finish();
    }
    std::fs::remove_dir_all(&scratch).unwrap();
}

#[test]
fn a_frame_sized_at_run_time_unwinds_by_its_frame_pointer_and_gives_back_saved_registers() {
    if !have_gdbserver() {
        return;
    }
    let path = fixture();
    let (symbols, entry) = Symbols::of(&path);
    let dynamic_frame = symbols.range("dynamic_frame").0;
    let scratch = std::env::temp_dir().join(format!("binbun-dynamic-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    // The two copies' paths of one length: the same stack, so the same
    // register values (main keeps argv[1] in rbp).
    let intact = scratch.join("debuggee-intact.elf");
    std::fs::copy(&path, &intact).unwrap();
    let hidden = scratch.join("debuggee-hidden.elf");
    hide_cfi(&hidden, dynamic_frame);
    let data = std::fs::read(&path).unwrap();
    let image = Image::parse(&data).unwrap();
    let engine = Engine::new(&image);
    let chain = ["dynamic_leaf", "dynamic_frame", "keeps_rbx", "main"];
    let leaf = symbols.range("dynamic_leaf").0;

    // The fixture, all by CFI.
    let mut target = started(&intact, &["dynamic"], false, Some(entry));
    run_to(&mut target, leaf);
    let by_cfi = target.frames(None, LIMIT, None).unwrap();
    let slide = target.slide().unwrap();
    for (frame, name) in by_cfi.iter().zip(chain) {
        assert!(symbols.has(name, slide, frame.pc), "{name}: {by_cfi:#x?}");
    }
    assert!(by_cfi[1..].iter().all(|frame| frame.how == How::Cfi));
    target.kill().unwrap();
    target.finish();

    // Its copy without dynamic_frame's CFI: keeps_rbx by the engine's
    // table (the stack pointer known through rbp at the call), its
    // registers as the CFI had them.
    let mut target = started(&hidden, &["dynamic"], false, Some(entry));
    run_to(&mut target, leaf);
    let unwound = target.frames(None, LIMIT, Some(&engine)).unwrap();
    let hows: Vec<How> = unwound.iter().map(|frame| frame.how).collect();
    assert_eq!(
        hows[..4],
        [How::Registers, How::Cfi, How::Analysis, How::Cfi],
        "{unwound:#x?}"
    );
    assert_chained(&unwound);
    let pcs = |frames: &[Frame]| -> Vec<u64> { frames.iter().map(|frame| frame.pc).collect() };
    assert_eq!(pcs(&unwound), pcs(&by_cfi));
    let caller = &unwound[2];
    // keeps_rbx keeps its argument (the input's length) in rbx across the
    // call; dynamic_frame uses rbx, r12 and rbp, saved at its entry.
    let length = u64::try_from(INPUT.len()).unwrap();
    assert_eq!(caller.registers.get("rbx"), Some(length));
    for name in ["rbx", "rbp", "r12", "rsp", "rip"] {
        assert!(caller.registers.get(name).is_some(), "{name}");
        assert_eq!(
            caller.registers.get(name),
            by_cfi[2].registers.get(name),
            "{name}"
        );
    }
    assert_eq!(caller.registers.get("rax"), None);
    assert_eq!(by_cfi[2].registers.get("rax"), None);
    target.kill().unwrap();
    target.finish();
    std::fs::remove_dir_all(&scratch).unwrap();
}

#[test]
fn a_callee_that_pops_its_argument_and_its_caller_unwind_by_the_table_at_the_call() {
    if !have_gdbserver() {
        return;
    }
    let path = fixture();
    let (symbols, entry) = Symbols::of(&path);
    let data = std::fs::read(&path).unwrap();
    let image = Image::parse(&data).unwrap();
    let engine = Engine::new(&image);
    let mut target = started(&path, &["pops"], false, Some(entry));
    let (pops, _) = symbols.range("pops_argument");
    run_to(&mut target, pops);
    let slide = target.slide().unwrap();
    // Neither has call frame information: both by the table. At
    // pushes_argument's call the argument it pushed is still on the stack
    // (after it, the callee has popped it): read at the return address,
    // the return address would be taken 8 bytes too low.
    let frames = target.frames(None, LIMIT, Some(&engine)).unwrap();
    let chain = ["pops_argument", "pushes_argument", "main"];
    for (frame, name) in frames.iter().zip(chain) {
        assert!(symbols.has(name, slide, frame.pc), "{name}: {frames:#x?}");
    }
    let hows: Vec<How> = frames.iter().map(|frame| frame.how).collect();
    assert_eq!(
        hows[..4],
        [How::Registers, How::Analysis, How::Analysis, How::Cfi],
        "{frames:#x?}"
    );
    assert_chained(&frames);
    assert!(frames.last().unwrap().return_address.is_none());
    // The argument between the two return addresses.
    let rsp = target.register("rsp").unwrap().unwrap().to_u64().unwrap();
    assert_eq!(frames[0].cfa, rsp + 8);
    assert_eq!(frames[1].cfa, rsp + 8 + 8 + 8);
    target.kill().unwrap();
    target.finish();
}

#[test]
fn a_fault_in_libc_has_its_caller_in_the_fixture() {
    if !have_gdbserver() {
        return;
    }
    let path = fixture();
    let (symbols, _) = Symbols::of(&path);
    for aslr in [false, true] {
        // No slide said at launch: the unwinder learns it.
        let mut target = started(&path, &["crash-libc"], aslr, None);
        assert_eq!(target.slide(), None);
        target.cont().unwrap();
        let stop = target.wait(LONG).unwrap().unwrap();
        assert_eq!(
            stop.kind,
            StopKind::Signal {
                signal: Signal::SEGV,
                fault: Some(Fault {
                    code: 1,
                    address: 0x10
                }),
            }
        );
        let frames = target.frames(None, LIMIT, None).unwrap();
        assert!(is_libc(&frames[0]), "{frames:#x?}");
        assert_eq!(Some(frames[0].pc), stop.pc);
        let main = path.to_str().unwrap();
        assert_eq!(frames[1].module.as_deref(), Some(main));
        assert_eq!(frames[1].how, How::Cfi);
        // The image's slide, from the fixture's first frame.
        let (start, _) = symbols.range("fault_in_libc");
        let slide = (frames[1].pc - start) & !0xfff;
        assert!(
            symbols.has("fault_in_libc", slide, frames[1].pc),
            "{frames:#x?}"
        );
        assert!(symbols.has("main", slide, frames[2].pc), "{frames:#x?}");
        if !aslr {
            assert_eq!(slide, 0x5555_5555_4000);
        }
        assert_chained(&frames);
        target.kill().unwrap();
        target.finish();
    }
}

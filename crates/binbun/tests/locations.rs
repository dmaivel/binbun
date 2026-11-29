#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]

//! The stack pointer per machine instruction and the save slots
//! ([`Database::stack_pointer`]), on `debuggee-x86_64.elf`
//! (`debuggee.c`): wherever the fixture's call frame information has the
//! CFA at the stack pointer plus a constant (a plain prologue's pushes and
//! `sub rsp, imm`), the table has the stack pointer at the entry's less
//! what that says, at every instruction; in a frame sized at run time,
//! after `sub rsp, rax`, the table has `rbp`'s offset, as the CFI's CFA
//! at `rbp` says; a call that does not return and a call whose callee
//! pops its argument (`ret 8`) have their rows at the call; the save
//! slots are the pushes of the registers callees keep, each holding from
//! the instruction after its push to its pop. Lifted again with a
//! recording, every function of several fixtures (both views; Microsoft
//! x64 funclets; AArch64) has the L1 its decompilation kept (the debug
//! assertion), and lifting records nothing else: the L1 is the one lifted
//! without.

use std::fs;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::cfg::FunctionId;
use binbun::decompile::{Decompiled, Options, View};
use binbun::lift::{lift_function_leaving, lift_function_recorded};
use binbun::locations::SpTable;
use binbun_loader::Image;
use binbun_semantics::core::Memory as _;
use binbun_ssa::locations::{Base, Save};
use binbun_x86_lift::registers::X86;
use gimli::{BaseAddresses, CfaRule, EhFrame, LittleEndian, UnwindContext, UnwindSection};

const DEBUGGEE: &str = "debuggee-x86_64.elf";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The fixture's symbol `name`'s address.
fn symbol(image: &Image<'_>, name: &str) -> u64 {
    image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name)
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

/// Function `name`'s table in the exact view, and its decompilation.
fn table(database: &Database<'_>, name: &str) -> (SpTable, Decompiled) {
    let id = database.find_function(name).unwrap();
    let decompiled = database.decompile(id, &Options::default()).result.unwrap();
    let table = database
        .stack_pointer(id, View::Exact, &[], &decompiled)
        .unwrap();
    (table, decompiled)
}

/// The CFA rule of each row of the call frame information of the
/// function at `start`: `[start, end)`, the register's DWARF number and
/// the offset.
fn cfa_rows(image: &Image<'_>, start: u64) -> Vec<(u64, u64, u16, i64)> {
    let section = image
        .sections
        .iter()
        .find(|section| section.name == ".eh_frame")
        .unwrap();
    let mut data = vec![0u8; usize::try_from(section.size).unwrap()];
    let read = image.read(section.start, &mut data).unwrap();
    assert_eq!(read, data.len());
    let eh_frame = EhFrame::new(&data, LittleEndian);
    let bases = BaseAddresses::default().set_eh_frame(section.start);
    let fde = eh_frame
        .fde_for_address(&bases, start, EhFrame::cie_from_offset)
        .unwrap();
    let mut context = UnwindContext::new();
    let mut rows = fde.rows(&eh_frame, &bases, &mut context).unwrap();
    let mut found = Vec::new();
    while let Some(row) = rows.next_row().unwrap() {
        let CfaRule::RegisterAndOffset { register, offset } = row.cfa() else {
            panic!("a CFA by expression at {:#x}", row.start_address());
        };
        found.push((row.start_address(), row.end_address(), register.0, *offset));
    }
    found
}

const RSP_DWARF: u16 = 7;
const RBP_DWARF: u16 = 6;

/// Every row of `table` in the function at `start` agrees with its call
/// frame information: at the stack pointer plus `k`, the stack pointer is
/// the entry's (the CFA less 8) plus `8 - k`; at `rbp` plus `k` with the
/// stack pointer unknown, `rbp` is the entry's plus `8 - k`. Returns how
/// many rows of each kind were checked.
fn agrees_with_cfi(image: &Image<'_>, table: &SpTable, start: u64) -> (usize, usize) {
    let rbp = X86.find("rbp").unwrap();
    let (mut stack_rows, mut frame_rows) = (0, 0);
    for (from, to, register, offset) in cfa_rows(image, start) {
        for row in table
            .rows()
            .iter()
            .filter(|row| (from..to).contains(&row.address))
        {
            let at = row.address;
            match (register, row.stack_pointer) {
                (RSP_DWARF, found) => {
                    assert_eq!(found, Some(Base::Entry(8 - offset)), "{at:#x}");
                    stack_rows += 1;
                }
                (
                    RBP_DWARF,
                    Some(Base::Register {
                        register,
                        offset: o,
                    }),
                ) => {
                    assert_eq!((register, o), (rbp, 8 - offset), "{at:#x}");
                    frame_rows += 1;
                }
                // The stack pointer known where the CFI goes by rbp: it
                // says nothing of the stack pointer.
                (RBP_DWARF, Some(Base::Entry(_))) => {}
                (_, found) => panic!("{at:#x}: CFA by {register}, the table {found:?}"),
            }
        }
    }
    (stack_rows, frame_rows)
}

#[test]
fn plain_prologues_have_the_offsets_their_call_frame_information_says() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    for name in [
        "main",
        "level_two",
        "level_one",
        "keeps_rbx",
        "fail",
        "parse_header",
    ] {
        let (table, _) = table(&database, name);
        let start = symbol(&image, name);
        let (stack_rows, frame_rows) = agrees_with_cfi(&image, &table, start);
        assert_eq!(frame_rows, 0, "{name}");
        // Every instruction has a row, and every row was checked.
        assert_eq!(stack_rows, table.rows().len(), "{name}");
        assert!(stack_rows > 3, "{name}");
    }
    // `level_two`'s `sub rsp, 0x58`, then its call with the frame in
    // place; `keeps_rbx`'s push, kept across its call.
    let (level_two, _) = table(&database, "level_two");
    let start = symbol(&image, "level_two");
    assert_eq!(level_two.at(start), Some(Base::Entry(0)));
    assert_eq!(level_two.at(start + 4), Some(Base::Entry(-0x58)));
    let (keeps, _) = table(&database, "keeps_rbx");
    let start = symbol(&image, "keeps_rbx");
    assert_eq!(keeps.at(start + 1), Some(Base::Entry(-8)));
    assert_eq!(
        keeps.at(start + 0xc),
        Some(Base::Entry(-8)),
        "after the call"
    );
    // Inside an instruction: its row; past the function: none.
    assert_eq!(keeps.at(start + 2), Some(Base::Entry(-8)));
    assert_eq!(keeps.at(start + 0x19), None);
}

#[test]
fn a_frame_sized_at_run_time_is_known_by_its_frame_pointer() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let (table, decompiled) = table(&database, "dynamic_frame");
    let start = symbol(&image, "dynamic_frame");
    let (stack_rows, frame_rows) = agrees_with_cfi(&image, &table, start);
    assert!(
        stack_rows >= 1 && frame_rows > 10,
        "{stack_rows} {frame_rows}"
    );
    // `push rbp; mov rbp, rsp`: rbp the entry's less 8; after `sub rsp,
    // rax` (at +0x2d) the stack pointer is known only through it, at the
    // call (+0x62) too.
    let rbp = X86.find("rbp").unwrap();
    let framed = Some(Base::Register {
        register: rbp,
        offset: -8,
    });
    assert_eq!(table.at(start + 0x2d), Some(Base::Entry(-0x28)));
    assert_eq!(table.at(start + 0x30), framed);
    assert_eq!(table.at(start + 0x62), framed);
    // The pushes of rbp, r12 and rbx are its save slots: each holds the
    // caller's value from the instruction after its push; at the call,
    // all three.
    let names = |saves: Vec<&Save>| -> Vec<(String, i64)> {
        saves
            .iter()
            .map(|save| {
                (
                    X86.info(save.register).unwrap().name.to_owned(),
                    save.offset,
                )
            })
            .collect()
    };
    let mut all = names(table.saves().iter().collect());
    all.sort();
    assert_eq!(
        all,
        [
            ("r12".to_owned(), -16),
            ("rbp".to_owned(), -8),
            ("rbx".to_owned(), -24)
        ]
    );
    assert_eq!(decompiled.mapping.saves, table.saves());
    assert_eq!(names(table.saves_at(start)), []);
    assert_eq!(names(table.saves_at(start + 1)), [("rbp".to_owned(), -8)]);
    let mut at_call = names(table.saves_at(start + 0x62));
    at_call.sort();
    assert_eq!(at_call, all);
    // After `pop rbx` (+0x8e) the stack pointer is above rbx's slot.
    let after_pop = names(table.saves_at(start + 0x8e));
    assert!(
        !after_pop.iter().any(|(name, _)| name == "rbx"),
        "{after_pop:?}"
    );
}

#[test]
fn calls_that_do_not_return_or_whose_callee_pops_are_read_at_the_call() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    // `fail`: `sub rsp, 8`, then `call exit` (+0x15), the last
    // instruction: its return address is no instruction of the function.
    let (fail, _) = table(&database, "fail");
    let start = symbol(&image, "fail");
    let returns_to = start + 0x1a;
    assert_eq!(fail.at(returns_to - 1), Some(Base::Entry(-8)));
    assert_eq!(fail.at(returns_to), None);
    // `pushes_argument`: `push rdi`, `call pops_argument` (which returns
    // with `ret 8`), `ret`: at the call the argument is on the stack; after
    // it, the callee popped it with its return address.
    let (pushes, _) = table(&database, "pushes_argument");
    let start = symbol(&image, "pushes_argument");
    assert_eq!(pushes.at(start), Some(Base::Entry(0)));
    assert_eq!(pushes.at(start + 1), Some(Base::Entry(-8)));
    assert_eq!(pushes.at(start + 5), Some(Base::Entry(-8)), "the call");
    assert_eq!(pushes.at(start + 6), Some(Base::Entry(0)), "after it");
}

/// Every function of `name` lifted again with a recording, in both views:
/// the debug assertion compares its L1 with the one decompilation kept.
/// Returns how many tables were made.
fn every_function(name: &str) -> usize {
    let data = fixture(name);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let mut made = 0;
    for view in [View::Exact, View::Reading] {
        let options = Options {
            view,
            ..Options::default()
        };
        let ids: Vec<FunctionId> = database.functions().map(|(id, _)| id).collect();
        for id in ids {
            let Ok(decompiled) = database.decompile(id, &options).result else {
                continue;
            };
            if database.stack_pointer(id, view, &[], &decompiled).is_some() {
                made += 1;
            }
        }
    }
    made
}

#[test]
fn lifted_again_every_function_has_its_kept_l1() {
    for name in [
        DEBUGGEE,
        "program-x86_64.elf",
        "eh-x86_64.exe",
        "dozen-aarch64.elf",
    ] {
        assert!(every_function(name) > 0, "{name}");
    }
}

#[test]
fn a_recording_changes_nothing_of_the_l1() {
    for name in [DEBUGGEE, "program-x86_64.elf", "eh-x86_64.exe"] {
        let data = fixture(name);
        let image = Image::parse(&data).unwrap();
        let database = Database::new(&image, Seeds::ALL).unwrap();
        let program = database.program();
        let summaries = database.summaries();
        for (id, _) in database.functions() {
            let Ok(plain) = lift_function_leaving(&image, program, id, summaries) else {
                continue;
            };
            let mut recorded =
                lift_function_recorded(&image, program, id, summaries, true).unwrap();
            let recording = recorded.recording.take().unwrap();
            assert_eq!(recorded, plain, "{name}: {id:?}");
            assert!(!recording.arrivals.is_empty(), "{name}: {id:?}");
        }
    }
}

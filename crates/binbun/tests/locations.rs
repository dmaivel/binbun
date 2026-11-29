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
//!
//! The variables' rows ([`Database::locations`]): on the `-O2` fixture, a
//! frame variable (`describe_request`'s request) at its offset at every
//! instruction whose stack pointer is known; one stack slot reused for two
//! values (`reuses_slot`) two variables, each live from its own store to
//! the other's and each access named by its own; a stack parameter
//! (`pops_argument`'s) from the entry on. On the `-O0` fixture with its
//! debug information (`debuggee-O0-x86_64.elf`), `count_request`'s
//! parameters in their registers at the entry only, its locals live from
//! their first store (not before) through its calls. On every function of
//! several fixtures, in both views, no row's place and no access named is
//! a save slot's, and the rows are sorted and not empty.

use std::fs;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::cfg::FunctionId;
use binbun::decompile::{Decompiled, Options, View};
use binbun::lift::{lift_function_leaving, lift_function_recorded};
use binbun::locations::{Location, Locations, Source, SpTable, stack_operands};
use binbun_ast::ir::{VarId, VarKind};
use binbun_decompile::mapping::StackAccess;
use binbun_loader::Image;
use binbun_semantics::core::Memory as _;
use binbun_ssa::locations::{Base, Save};
use binbun_x86_lift::registers::X86;
use gimli::{BaseAddresses, CfaRule, EhFrame, LittleEndian, UnwindContext, UnwindSection};

const DEBUGGEE: &str = "debuggee-x86_64.elf";
const DEBUGGEE_O0: &str = "debuggee-O0-x86_64.elf";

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

/// Function `name`'s locations in the exact view, and its decompilation.
fn locations(database: &Database<'_>, name: &str) -> (Locations, Decompiled) {
    let id = database.find_function(name).unwrap();
    let decompiled = database.decompile(id, &Options::default()).result.unwrap();
    let locations = database
        .locations(id, View::Exact, &[], &decompiled)
        .unwrap();
    (locations, decompiled)
}

/// The variable of `decompiled` named `name` (its debug information's).
fn named(decompiled: &Decompiled, name: &str) -> VarId {
    let index = decompiled
        .l2
        .variables
        .iter()
        .position(|v| v.name.as_ref().is_some_and(|n| n.text == name))
        .unwrap_or_else(|| panic!("no variable {name}"));
    VarId(u32::try_from(index).unwrap())
}

/// Where `var` is on arrival at `address`, by its rows.
fn places(locations: &Locations, var: VarId, address: u64) -> Vec<Source> {
    locations
        .at(address)
        .into_iter()
        .filter(|row| row.variable == var)
        .map(|row| row.place)
        .collect()
}

/// The stack accesses at `offset`, by address.
fn accesses_at(locations: &Locations, offset: i64) -> Vec<StackAccess> {
    let mut found: Vec<StackAccess> = locations
        .accesses()
        .iter()
        .filter(|access| access.offset == offset)
        .copied()
        .collect();
    found.sort_by_key(|access| access.address);
    found
}

#[test]
fn a_frame_variable_is_at_its_offset_wherever_the_stack_pointer_is_known() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let (locations, decompiled) = locations(&database, "describe_request");
    // The request (with the canary beside it) is memory below the entry.
    let (var, offset, bytes) = decompiled
        .l2
        .variables
        .iter()
        .enumerate()
        .find_map(|(index, v)| match v.kind {
            VarKind::Frame(offset) if offset < 0 => Some((
                VarId(u32::try_from(index).unwrap()),
                offset,
                decompiled.l2.types.width(v.ty).unwrap() / 8,
            )),
            VarKind::Frame(_)
            | VarKind::Parameter
            | VarKind::Local
            | VarKind::Global(_)
            | VarKind::Environment(_) => None,
        })
        .unwrap();
    let place = Source::Stack {
        offset,
        bytes: u16::try_from(bytes).unwrap(),
    };
    let mut checked = 0;
    for row in locations.stack_pointer().rows() {
        let at = places(&locations, var, row.address);
        if row.stack_pointer.is_some() {
            assert_eq!(at, [place], "{:#x}", row.address);
            checked += 1;
        } else {
            assert_eq!(at, [], "{:#x}", row.address);
        }
    }
    assert_eq!(checked, locations.stack_pointer().rows().len());
}

#[test]
fn two_reuses_of_one_slot_are_two_variables_each_from_its_own_store() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let (locations, decompiled) = locations(&database, "reuses_slot");
    // `push rbx; sub rsp, 16`: rsp+8 is the entry's less 0x10. Stored,
    // loaded, stored again, loaded again: two slots.
    let at = accesses_at(&locations, -0x10);
    let kinds: Vec<bool> = at.iter().map(|access| access.store).collect();
    assert_eq!(kinds, [true, false, true, false], "{at:?}");
    let [first, first_read, second, second_read] = at[..] else {
        unreachable!()
    };
    assert_eq!(first.slot, first_read.slot);
    assert_eq!(second.slot, second_read.slot);
    assert_ne!(first.slot, second.slot);
    // Each access named by its own slot's variable, two variables.
    let operands = stack_operands(&decompiled);
    let of = |access: StackAccess| operands.get(&access.address).unwrap().variable;
    assert_eq!(of(first), of(first_read));
    assert_eq!(of(second), of(second_read));
    assert_ne!(of(first), of(second));
    let slot = [Source::Stack {
        offset: -0x10,
        bytes: 8,
    }];
    // The first is there from after its store to the second's store; the
    // second from after its own.
    assert_eq!(places(&locations, of(first), first.address), []);
    assert_eq!(places(&locations, of(first), first_read.address), slot);
    assert_eq!(places(&locations, of(first), second.address), slot);
    assert_eq!(places(&locations, of(second), second.address), []);
    assert_eq!(places(&locations, of(first), second_read.address), []);
    assert_eq!(places(&locations, of(second), second_read.address), slot);
    // `push rbx`'s slot is no variable's.
    for access in accesses_at(&locations, -8) {
        assert!(!operands.contains_key(&access.address));
    }
}

#[test]
fn a_stack_parameter_is_there_from_the_entry() {
    let data = fixture(DEBUGGEE);
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let (locations, decompiled) = locations(&database, "pops_argument");
    let start = symbol(&image, "pops_argument");
    let (index, _) = decompiled
        .mapping
        .parameters
        .iter()
        .enumerate()
        .find(|(_, source)| matches!(source, Source::Stack { offset: 8, .. }))
        .unwrap();
    let var = decompiled.l2.parameters[index];
    let place = [Source::Stack {
        offset: 8,
        bytes: 8,
    }];
    // `mov rax, [rsp+8]; add rax, 1; ret 8`: nothing stores it.
    for address in [start, start + 5, start + 9] {
        assert_eq!(places(&locations, var, address), place, "{address:#x}");
    }
    // Its register parameters, at the entry only.
    let rdi = decompiled.l2.parameters[0];
    assert!(matches!(
        places(&locations, rdi, start)[..],
        [Source::Register(_)]
    ));
    assert_eq!(places(&locations, rdi, start + 5), []);
}

#[test]
fn at_o0_parameters_are_at_the_entry_and_locals_from_their_first_store() {
    let data = fixture(DEBUGGEE_O0);
    let image = Image::parse(&data).unwrap();
    let model = binbun_debuginfo::info::read(&data, &data).unwrap();
    let database = Database::with_debug(&image, Seeds::ALL, Some(model)).unwrap();
    let (locations, decompiled) = locations(&database, "count_request");
    let start = symbol(&image, "count_request");
    let rdi = X86.find("rdi").unwrap();
    let rsi = X86.find("rsi").unwrap();
    // `req` in rdi, `scale` in esi, at the entry; not after it.
    let req = named(&decompiled, "req");
    let scale = named(&decompiled, "scale");
    assert!(
        matches!(places(&locations, req, start)[..], [Source::Register(piece)] if piece.register == rdi && piece.width == 64)
    );
    assert!(
        matches!(places(&locations, scale, start)[..], [Source::Register(piece)] if piece.register == rsi && piece.width == 32)
    );
    assert_eq!(places(&locations, req, start + 1), []);
    // `total` (`movq [rbp-8], 0` at +0xf, rbp the entry's less 0x10) and
    // `i` (`movl [rbp-0xc], 0` at +0x17): live from after their first
    // stores, through the loop's call of `weigh` (+0x38).
    let total = named(&decompiled, "total");
    let i = named(&decompiled, "i");
    let at_total = [Source::Stack {
        offset: -0x10,
        bytes: 8,
    }];
    let at_i = [Source::Stack {
        offset: -0x14,
        bytes: 4,
    }];
    assert_eq!(places(&locations, total, start), []);
    assert_eq!(places(&locations, total, start + 0xf), []);
    assert_eq!(places(&locations, total, start + 0x17), at_total);
    assert_eq!(places(&locations, i, start + 0x17), []);
    assert_eq!(places(&locations, i, start + 0x1e), at_i);
    assert_eq!(places(&locations, total, start + 0x38), at_total);
    assert_eq!(places(&locations, i, start + 0x38), at_i);
    // The listing's names: each access of the two slots is its variable.
    let operands = stack_operands(&decompiled);
    assert_eq!(operands.get(&(start + 0xf)).unwrap().variable, total);
    assert_eq!(operands.get(&(start + 0x17)).unwrap().variable, i);
}

/// Whether the bytes of `place` overlap one of `saves`.
fn in_save(place: Source, saves: &[Save]) -> bool {
    let Source::Stack { offset, bytes } = place else {
        return false;
    };
    saves.iter().any(|save| {
        save.offset < offset + i64::from(bytes) && offset < save.offset + i64::from(save.bytes)
    })
}

#[test]
fn no_place_is_a_save_slot_and_the_rows_are_in_order() {
    for name in [DEBUGGEE, DEBUGGEE_O0, "program-x86_64.elf", "eh-x86_64.exe"] {
        let data = fixture(name);
        let image = Image::parse(&data).unwrap();
        let database = Database::new(&image, Seeds::ALL).unwrap();
        let mut rows = 0;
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
                let Some(locations) = database.locations(id, view, &[], &decompiled) else {
                    continue;
                };
                let saves = locations.stack_pointer().saves();
                let sorted = locations.rows().windows(2).all(|pair| {
                    (pair[0].start, pair[0].variable) <= (pair[1].start, pair[1].variable)
                });
                assert!(sorted, "{name}: {id:?}");
                for &Location {
                    start, end, place, ..
                } in locations.rows()
                {
                    assert!(start < end, "{name}: {id:?}");
                    assert!(!in_save(place, saves), "{name}: {id:?} {place:?}");
                }
                rows += locations.rows().len();
                for (address, _) in stack_operands(&decompiled) {
                    let named = locations.accesses().iter().filter(|a| a.address == address);
                    for access in named {
                        let place = Source::Stack {
                            offset: access.offset,
                            bytes: access.bytes,
                        };
                        assert!(!in_save(place, saves), "{name}: {address:#x}");
                    }
                }
            }
        }
        assert!(rows > 0, "{name}");
    }
}

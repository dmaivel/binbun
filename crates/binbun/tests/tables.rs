//! Jump tables resolved during recovery: the PE fixture's (MinGW's runtime
//! has three switches compiled to tables of 32-bit offsets in `.rdata`),
//! and libc's whose end is inferred; and decompiled as switches on the
//! value that chooses the entry.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]

use binbun::Database;
use binbun::analysis::{Seeds, analyse, type_library};
use binbun::decompile::{Assumptions, Options};
use binbun::queries::verify::{self, Verdict};
use binbun_loader::Image;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The reading C of `function` in `data`, without white space, and
/// whether it agrees with its L1 in each view.
fn switch_c(data: &[u8], function: &str) -> String {
    let image = Image::parse(data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let id = database.find_function(function).unwrap();
    for assume in [Assumptions::NONE, Assumptions::ALL] {
        let options = verify::Options {
            assume,
            ..verify::Options::default()
        };
        let verdict = verify::verify(&database, id, &options).verdict;
        assert!(
            matches!(verdict, Verdict::Agreed(_)),
            "{function}: {verdict:?}"
        );
    }
    let options = Options {
        style: Some("kr".to_owned()),
        assume: Assumptions::ALL,
        ..Options::default()
    };
    let c = database.decompile(id, &options).result.unwrap().c.unwrap();
    c.text.split_whitespace().collect()
}

/// MinGW's `_matherr` switches on the exception's type, a guard and a
/// table: the C switches on that type, with its values as the cases, not
/// on the address the table computes, and neither reads the table nor
/// the type again to keep their faults (they cannot fault).
#[test]
fn a_table_is_a_switch_on_its_index() {
    let c = switch_c(&fixture("program-x86_64.exe"), "_matherr");
    // The guard's short arm first: the type above 6 is an unknown error.
    assert!(c.contains(">6)v1=\"Unknownerror\";else{"), "{c}");
    assert!(c.contains("switch(v3){"), "{c}");
    for case in ["case0:", "case1:", "case6:"] {
        assert!(c.contains(case), "{c}");
    }
    // The type read again, and the table's entry, kept only for a fault.
    for not in [
        "case0x",
        "binbun_unresolved_jump",
        "(void)*(volatileuint32_t*)a1;",
        "(void)*(volatileint32_t*)",
    ] {
        assert!(!c.contains(not), "{c}");
    }
}

/// A guard made a number and tested again (`tests/fixtures/switch-aarch64.s`:
/// AArch64's `cset w9, hi`, then `tbnz w9, #0`) bounds the table as the
/// comparison would: the jump resolves, and the C switches on the
/// character (`c - 'a'` was the index), the guard's own way the rest.
#[test]
fn a_boolean_guard_bounds_its_table() {
    let c = switch_c(&fixture("switch-aarch64.elf"), "pick");
    for case in [
        // The guard's way out first, then the switch.
        "if(!(a1-97U<=21))return0;switch(a1){",
        "case97:case115:return1;",
        "case98:case108:return2;",
        "case99:case109:case118:return3;}return0;",
    ] {
        assert!(c.contains(case), "{c}");
    }
    assert!(!c.contains("binbun_unresolved_jump"), "{c}");
}

/// A table on the low byte of a character less 'a' (`tests/fixtures/
/// switch-x86_64.s`: `lea edx, [rax - 0x61]; cmp dl, 21; movzx edx, dl`)
/// is a switch on the character, and its cases, tested only for
/// characters, are written as characters; the entries going where the
/// guard sends the other values are its default.
#[test]
fn a_switch_on_a_character_has_character_cases() {
    let c = switch_c(&fixture("switch-x86_64.elf"), "kind");
    for case in [
        "switch(v2){",
        "case'a':case's':return1;",
        "case'b':case'l':return2;",
        "case'c':case'm':case'v':return3;}return0;",
    ] {
        assert!(c.contains(case), "{c}");
    }
    for not in ["case'd':", "binbun_unreachable", "binbun_unresolved_jump"] {
        assert!(!c.contains(not), "{c}");
    }
}

#[test]
fn switch_tables_resolve_and_jumps_through_pointers_stay_unresolved() {
    let data = fixture("program-x86_64.exe");
    let image = Image::parse(&data).unwrap();
    let program = analyse(&image, Seeds::ALL, &type_library(&image).unwrap()).unwrap();
    // The `jmp rax` of each switch, and how many cases it has.
    for (jump, cases) in [(0x1_4000_183f, 7), (0x1_4000_1f0f, 10), (0x1_4000_20ab, 10)] {
        let block = program.block_containing(jump).unwrap();
        let table = program
            .table(block)
            .unwrap_or_else(|| panic!("the jump at {jump:#x} is not resolved"));
        assert!(!table.inferred, "{jump:#x}: a guard bounds it");
        let table = &table.targets;
        assert!(
            !table.is_empty() && table.len() <= cases,
            "{jump:#x}: {} targets for {cases} cases",
            table.len()
        );
        let function = program
            .functions
            .values()
            .find(|f| f.blocks.contains(&block))
            .unwrap();
        for &target in table {
            let target_block = program
                .block_at(target)
                .unwrap_or_else(|| panic!("{jump:#x}: no block at target {target:#x}"));
            assert!(
                function.blocks.contains(&target_block),
                "{jump:#x}: target {target:#x} is not code of the same function"
            );
        }
    }
    // A tail call through a pointer read from memory: no table bounds it.
    let pointer = program.block_containing(0x1_4000_20e3).unwrap();
    assert!(program.table(pointer).is_none());
    assert!(program.unresolved().any(|(block, _)| block == pointer));
}

/// libc has switches whose index only its width bounds; the tables
/// inferred for them end before entries that would be read from the next
/// table (whose offsets, taken from the wrong base, land in the middle of
/// instructions): no recovered instructions overlap, and every target is
/// code of the jump's function.
#[test]
fn inferred_tables_end_where_the_table_does() {
    const LIBC: &str = "/usr/lib/libc.so.6";
    if !std::path::Path::new(LIBC).exists() {
        return;
    }
    let data = std::fs::read(LIBC).unwrap();
    let image = Image::parse(&data).unwrap();
    let program = analyse(&image, Seeds::ALL, &type_library(&image).unwrap()).unwrap();
    let mut inferred = 0;
    for (block, _) in program.blocks.iter() {
        let Some(table) = program.table(block).filter(|table| table.inferred) else {
            continue;
        };
        inferred += 1;
        let function = program
            .functions
            .values()
            .find(|f| f.blocks.contains(&block))
            .unwrap();
        for &target in &table.targets {
            let target = program.block_at(target).unwrap();
            assert!(function.blocks.contains(&target));
        }
    }
    assert!(inferred > 0, "no table was inferred");
    assert_eq!(program.conflicts, []);
}

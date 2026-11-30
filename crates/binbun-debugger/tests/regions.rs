#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! Address kinds and pointer chains under gdbserver, for real (skipped
//! where gdbserver is not installed), on `tests/fixtures/debuggee-x86_64.elf`
//! (`debuggee.c`) with `heap`: the mappings are of the image, the heap,
//! the stack, libc and the vDSO; the stack pointer's chain is the return
//! address into `level_two`, code, its instruction decoded; the input's
//! buffer is a string; two words pointing at each other are a cycle; libc
//! names `malloc` by its symbols; the null page reads nothing.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use binbun_debugger::breakpoints::BreakpointKind;
use binbun_debugger::chain::{Content, DEPTH};
use binbun_debugger::helper::Helper;
use binbun_debugger::launch::{Launch, Stdio};
use binbun_debugger::memory::Kind;
use binbun_debugger::stop::StopKind;
use binbun_debugger::symbols::SymbolTable;
use binbun_debugger::target::{Options, Target};
use binbun_loader::Image;

const LONG: Duration = Duration::from_secs(20);
const INPUT: &[u8] = b"GET / HTTP/1.0\nHost: binbun\n\n";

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

/// The fixture's symbol `name`'s static address.
fn symbol(name: &str) -> u64 {
    SymbolTable::read(&fixture())
        .unwrap()
        .defined(name)
        .unwrap()
        .address
}

/// The fixture with `heap`, its input given, stopped at the breakpoint at
/// its function `name` (removed).
fn stopped_at(name: &str) -> Target {
    let data = std::fs::read(fixture()).unwrap();
    let entry = Image::parse(&data).unwrap().entry.unwrap();
    let launch = Launch {
        argv: vec![fixture().into_os_string(), "heap".into()],
        cwd: None,
        env: Vec::new(),
        aslr: false,
        gdbserver: None,
        helper: Helper::new(
            env!("CARGO_BIN_EXE_binbun-debugger-exec"),
            Vec::<OsString>::new(),
        ),
        output_limit: 1 << 20,
        stdio: Stdio::Pipes,
    };
    let options = Options {
        static_entry: Some(entry),
        timeout: LONG,
    };
    let mut target = Target::launch(&launch, options).unwrap();
    let stdin = target.stdin().unwrap();
    stdin.write(INPUT).unwrap();
    stdin.close();
    let live = target.to_live(symbol(name)).unwrap();
    let id = target
        .add_breakpoint(live, BreakpointKind::Software)
        .unwrap();
    target.cont().unwrap();
    let stop = target.wait(LONG).unwrap().unwrap();
    assert_eq!(stop.kind, StopKind::Breakpoint { id });
    target.remove_breakpoint(id).unwrap();
    target
}

fn register(target: &mut Target, name: &str) -> u64 {
    target.register(name).unwrap().unwrap().to_u64().unwrap()
}

/// The kind of the mapping holding the live `address`.
fn kind_at(target: &mut Target, address: u64) -> Option<Kind> {
    target
        .regions()
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|(mapping, _)| mapping.holds(address))
        .map(|(_, kind)| kind)
}

#[test]
fn the_mappings_are_of_the_image_the_heap_the_stack_and_the_libraries() {
    if !have_gdbserver() {
        return;
    }
    let mut target = stopped_at("heap_seen");
    let regions = target.regions().unwrap().unwrap();
    let of = |kind: Kind| {
        regions
            .iter()
            .filter(move |(_, each)| *each == kind)
            .map(|(mapping, _)| mapping)
    };
    let fixture = fixture();
    assert!(of(Kind::Image).count() >= 2);
    assert!(of(Kind::Image).all(|mapping| mapping.path.as_deref() == fixture.to_str()));
    let main = target.to_live(symbol("main")).unwrap();
    assert_eq!(kind_at(&mut target, main), Some(Kind::Image));
    // The block heap_seen is shown is the heap's.
    let block = register(&mut target, "rdi");
    assert_eq!(kind_at(&mut target, block), Some(Kind::Heap));
    let rsp = register(&mut target, "rsp");
    assert_eq!(kind_at(&mut target, rsp), Some(Kind::Stack));
    let libc: Vec<_> = of(Kind::Library)
        .filter(|mapping| {
            mapping
                .path
                .as_deref()
                .is_some_and(|path| path.contains("libc.so"))
        })
        .collect();
    assert!(libc.iter().any(|mapping| mapping.permissions.execute));
    assert!(
        of(Kind::Vdso).any(|mapping| mapping.path.as_deref() == Some("[vdso]")),
        "{regions:?}"
    );
    // The dynamic linker's cache is a file; the linker a library.
    for (mapping, kind) in &regions {
        let path = mapping.path.as_deref().unwrap_or_default();
        if path == "/etc/ld.so.cache" {
            assert_eq!(*kind, Kind::File);
        }
        if path.contains("/ld-linux") {
            assert_eq!(*kind, Kind::Library);
        }
    }
    // Every mapping classified once.
    assert_eq!(regions.len(), target.mappings().unwrap().unwrap().len());
}

#[test]
fn chains_end_at_code_a_string_a_cycle_or_what_does_not_read() {
    if !have_gdbserver() {
        return;
    }
    let mut target = stopped_at("level_three");
    // The stack pointer: the return address into level_two, which is code.
    let rsp = register(&mut target, "rsp");
    let chain = target.chain(rsp, DEPTH).unwrap();
    assert!(!chain.cycle);
    let [word, code] = chain.links.as_slice() else {
        panic!("{chain:?}");
    };
    assert_eq!(word.address, rsp);
    assert_eq!(word.kind, Some(Kind::Stack));
    let Content::Word(Some(back)) = word.content else {
        panic!("{word:?}");
    };
    let frames = target.frames(None, 2, None).unwrap();
    assert_eq!(back, frames[1].pc);
    assert_eq!(code.address, back);
    assert_eq!(code.kind, Some(Kind::Image));
    let named = code.symbol.as_ref().unwrap();
    assert_eq!(named.name, "level_two");
    assert_eq!(
        named.offset,
        target.to_static(back).unwrap() - symbol("level_two")
    );
    assert!(named.holds);
    let Content::Code(Some(bytes)) = &code.content else {
        panic!("{code:?}");
    };
    let mut there = vec![0; bytes.len()];
    target.read_memory(back, &mut there).unwrap();
    assert_eq!(*bytes, there);
    assert_eq!(chain.values(rsp), [rsp, back]);

    // The input's buffer: a string, whole.
    let buffer = target.to_live(symbol("buffer")).unwrap();
    let chain = target.chain(buffer, DEPTH).unwrap();
    let [string] = chain.links.as_slice() else {
        panic!("{chain:?}");
    };
    assert_eq!(
        string.content,
        Content::String {
            text: INPUT.to_vec(),
            more: false
        }
    );

    // Two words pointing at each other: a cycle, after both.
    let mut words = Vec::new();
    words.extend_from_slice(&(buffer + 8).to_le_bytes());
    words.extend_from_slice(&buffer.to_le_bytes());
    target.write_memory(buffer, &words).unwrap();
    let chain = target.chain(buffer, DEPTH).unwrap();
    assert!(chain.cycle);
    assert_eq!(chain.values(buffer), [buffer, buffer + 8, buffer]);
    // At most the depth asked.
    let chain = target.chain(buffer, 1).unwrap();
    assert!(!chain.cycle);
    assert_eq!(chain.values(buffer), [buffer, buffer + 8]);

    // libc's malloc, by its file's symbols.
    let modules = target.modules().unwrap();
    let libc = modules
        .libraries
        .iter()
        .find(|module| module.name.contains("libc.so"))
        .unwrap();
    let malloc = SymbolTable::read(Path::new(&libc.name))
        .unwrap()
        .named("malloc")
        .unwrap()
        .address
        + libc.base;
    let chain = target.chain(malloc + 3, DEPTH).unwrap();
    let [code] = chain.links.as_slice() else {
        panic!("{chain:?}");
    };
    assert_eq!(code.kind, Some(Kind::Library));
    let named = code.symbol.as_ref().unwrap();
    assert_eq!(
        (named.name.as_str(), named.offset, named.holds),
        ("malloc", 3, true)
    );

    // The null page: nothing reads.
    let chain = target.chain(0x10, DEPTH).unwrap();
    assert_eq!(chain.links, []);
    assert_eq!(chain.values(0x10), [0x10]);
}

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! Where a function's variables are at its instructions, as a session's
//! documents carry them where its options ask (`Options::locations`), in
//! the names and types its C prints: what a register holds on arrival
//! (`level_two`'s loop counter in `eax` across its loop, the call's result
//! there after the call; `count_request`'s first parameter in `rdi` until a
//! load overwrites it, none after), a destination by its own instruction
//! (the counter's increment, the load leaving no variable), and the `-O0`
//! `count_request`'s frame laid out by offset with its spills, its locals
//! and its saved `rbp`.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use binbun_session::variables::{Held, Holding, Slot, SlotHolder, Variables};
use binbun_session::{DebugSource, Options, Session, Stage};
use common::Scratch;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests/fixtures/{name}"))
}

/// A session on `binary` (its project and identity in `dir`) with its
/// documents carrying their variables, its functions recovered.
fn open(binary: &Path, dir: &Path, debug: DebugSource) -> Session {
    let session = Session::open(
        binary,
        Options {
            project: Some(dir.join("project")),
            identity: Some(dir.join("identity")),
            warm: false,
            debug,
            locations: true,
            ..Options::default()
        },
    )
    .unwrap();
    session.wait(Stage::Analysed, None);
    session
}

/// Function `name`'s variables in `session`, with its entry.
fn variables(session: &Session, name: &str) -> (Arc<Variables>, u64) {
    let id = session.database().unwrap().find_function(name).unwrap();
    let document = session.document(id).unwrap();
    (document.variables.clone().unwrap(), document.entry)
}

/// What `holding` says: the register, whether written, and each variable
/// as `place name type`.
fn said(holding: Option<Holding<'_>>) -> (String, bool, Vec<String>) {
    let holding = holding.unwrap();
    let held = holding
        .held
        .iter()
        .map(|Held { place, variable }| format!("{place} {} {}", variable.name, variable.ty))
        .collect();
    (holding.register.to_owned(), holding.written, held)
}

#[test]
fn a_register_holds_what_the_rows_put_there_and_a_destination_what_its_writes_leave() {
    let dir = Scratch::new("variables-registers");
    let session = open(&fixture("debuggee-x86_64.elf"), &dir, DebugSource::Without);
    let (level_two, entry) = variables(&session, "level_two");
    let counter = |at: u64| said(level_two.register(entry + at, "eax"));
    // The counter (`uint32_t v17`) in eax from the loop's head (+0x20)
    // through its body and up to the call (+0x36).
    for at in [0x20, 0x23, 0x28, 0x30, 0x33] {
        let (register, written, held) = counter(at);
        assert_eq!(register, "rax");
        assert!(!written, "{at:#x}");
        assert!(
            held.contains(&"eax v17 uint32_t".to_owned()),
            "{at:#x}: {held:?}"
        );
    }
    // `add eax, 1` (+0x25) writes it: eax after it, the counter's new value.
    assert_eq!(
        counter(0x25),
        ("rax".to_owned(), true, vec!["eax v17 uint32_t".to_owned()])
    );
    // The call (+0x36) writes it: the result after it, not the counter.
    assert_eq!(
        counter(0x36),
        ("rax".to_owned(), true, vec!["eax v11 int32_t".to_owned()])
    );

    let (count_request, entry) = variables(&session, "count_request");
    let rdi = |at: u64, name: &str| said(count_request.register(entry + at, name));
    // The first parameter in rdi until `mov edi, [rbx]` (+0x19), however
    // an operand names the register.
    let parameter = ("rdi".to_owned(), false, vec!["rdi a1 void *".to_owned()]);
    assert_eq!(rdi(0x15, "rdi"), parameter);
    assert_eq!(rdi(0x15, "edi"), parameter);
    // The load writes edi: no variable there after it, nor on arrival at
    // the next instruction.
    assert_eq!(rdi(0x19, "edi"), ("rdi".to_owned(), true, vec![]));
    assert_eq!(rdi(0x1b, "rdi"), ("rdi".to_owned(), false, vec![]));
    // `mov rbp, rdi` (+0x11): rbp holds the parameter after it.
    assert_eq!(
        said(count_request.register(entry + 0x11, "rbp")),
        ("rbp".to_owned(), true, vec!["rbp a1 void *".to_owned()])
    );
    // A word no register is called.
    assert_eq!(count_request.register(entry + 0x11, "qword"), None);
    session.close();
}

#[test]
fn the_frame_is_laid_out_by_offset_in_the_cs_names_and_types() {
    let dir = Scratch::new("variables-frame");
    let path = fixture("debuggee-O0-x86_64.elf");
    let session = open(&path, &dir, DebugSource::Path(path.clone()));
    let (count_request, _) = variables(&session, "count_request");
    let frame = &count_request.frame;
    assert_eq!(frame.bytes, 0x28);
    let slots: Vec<(i64, u64, String)> = frame
        .slots
        .iter()
        .map(
            |Slot {
                 offset,
                 bytes,
                 holder,
             }| {
                let what = match holder {
                    SlotHolder::Variable(named) => format!("{} {}", named.name, named.ty),
                    SlotHolder::Saved(register) => format!("saved {register}"),
                };
                (*offset, *bytes, what)
            },
        )
        .collect();
    let expected = [
        (-0x24, 4, "scale int32_t"),
        (-0x20, 8, "req struct request *"),
        (-0x14, 4, "i int32_t"),
        (-0x10, 8, "total int64_t"),
        (-8, 8, "saved rbp"),
    ]
    .map(|(offset, bytes, what)| (offset, bytes, what.to_owned()));
    assert_eq!(slots, expected);
    session.close();
}

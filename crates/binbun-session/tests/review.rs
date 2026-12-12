#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]
//! What a review of agents' work rests on: a finding filed once, its
//! status anyone's and its title its author's; a chosen change undone
//! wherever it is in the history, in whole or in part, a key changed
//! since kept; review marks each reviewer's own, and the history saying
//! which changes edit the program and which functions they are in; the
//! C before a change and after it, later changes in neither; evidence
//! citing a C line by its first instruction.

mod common;

use std::path::Path;
use std::time::Duration;

use binbun_session::journal::talk::AssumeSet;
use binbun_session::journal::{Key, Origin};
use binbun_session::talk::{
    Anchor, Closing, Evidence, EvidenceItem, EvidenceRef, FindingKind, FindingOp, FindingStatus,
    Severity,
};
use binbun_session::{Assumptions, NewFinding, Options, Session, Stage};
use common::Scratch;

/// `tests/fixtures/program-x86_64.elf` (`classify` called by `checked`,
/// called by `loop_sum`).
fn fixture() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/program-x86_64.elf"
    ))
}

/// The fixture analysed, its project in `dir`.
fn open(dir: &Path) -> Session {
    let options = Options {
        project: Some(dir.join("project")),
        identity: Some(dir.join("identity")),
        warm: false,
        ..Options::default()
    };
    let session = Session::open(fixture(), options).unwrap();
    session.wait(Stage::Callers, None);
    session
}

/// The entry of the function named `name`.
fn entry(session: &Session, name: &str) -> u64 {
    let database = session.database().unwrap();
    database
        .functions()
        .find(|(_, f)| session.name(f.entry).as_deref() == Some(name))
        .map(|(_, f)| f.entry)
        .unwrap()
}

/// A finding titled `title` on the function at `entry`.
fn finding(entry: u64, title: &str) -> NewFinding {
    NewFinding {
        anchor: Anchor::Function(entry),
        quote: "int classify(int)".to_owned(),
        kind: FindingKind::Claim,
        title: title.to_owned(),
        severity: None,
        body: "It maps 0..6 to a table.".to_owned(),
        mentions: Vec::new(),
        evidence: Evidence {
            items: vec![EvidenceItem {
                reference: EvidenceRef::Text("a jump table of 7".to_owned()),
                quote: None,
            }],
        },
    }
}

#[test]
fn a_finding_is_filed_once_with_its_thread_and_its_status_and_title_change() {
    let dir = Scratch::new("review-finding");
    let session = open(&dir);
    let classify = entry(&session, "classify");
    let id = session.file_finding(finding(classify, "A table")).unwrap();
    // Filing it again files nothing: the agent re-files what it found.
    assert_eq!(
        session.file_finding(finding(classify, "A table")).unwrap(),
        id
    );
    assert_eq!(session.findings().len(), 1);
    assert!(
        !session.can_undo(),
        "a finding is conversation, no undo step"
    );
    let found = session.finding(id).unwrap();
    let thread = session.thread(found.thread).unwrap();
    assert_eq!(thread.anchor, Anchor::Function(classify));
    assert_eq!(thread.posts[0].body, "It maps 0..6 to a table.");
    assert_eq!(found.status, FindingStatus::Open);
    // Its author changes it; anyone sets its status.
    session
        .change_finding(id, FindingOp::Title("A seven-entry table".to_owned()))
        .unwrap();
    session
        .change_finding(id, FindingOp::Kind(FindingKind::Vulnerability))
        .unwrap();
    session
        .change_finding(id, FindingOp::Severity(Some(Severity::Info)))
        .unwrap();
    session
        .set_finding_status(
            id,
            FindingStatus::Closed {
                reason: None,
                note: "reported".to_owned(),
            },
        )
        .unwrap_err();
    let reported = FindingStatus::Closed {
        reason: Some(Closing::Reported),
        note: "to the vendor".to_owned(),
    };
    session.set_finding_status(id, reported.clone()).unwrap();
    let found = session.finding(id).unwrap();
    assert_eq!(found.title, "A seven-entry table");
    assert_eq!(found.kind, FindingKind::Vulnerability);
    assert_eq!(found.severity, Some(Severity::Info));
    assert_eq!(found.status, reported);
    assert_eq!(found.status_by.unwrap().key, session.identity());
    // Closed, filing the same title again files a new one.
    assert_ne!(
        session
            .file_finding(finding(classify, "A seven-entry table"))
            .unwrap(),
        id
    );
    // Every finding change is conversation: the program's history has
    // none of them.
    assert!(session.history().iter().all(|entry| entry.program == 0));
    session.close();
}

#[test]
fn a_chosen_change_is_undone_wherever_it_is_and_a_key_changed_since_is_kept() {
    let dir = Scratch::new("review-revert");
    let session = open(&dir);
    let classify = entry(&session, "classify");
    let checked = entry(&session, "checked");
    let loop_sum = entry(&session, "loop_sum");
    session.rename_function(classify, Some("sign")).unwrap();
    session.rename_function(checked, Some("guarded")).unwrap();
    let first = session.history()[1].id;
    // The first of two: undone, the second kept.
    let undone = session.undo_change(first, None).unwrap().unwrap();
    assert_eq!(undone.skipped, Vec::new());
    assert_eq!(session.name(classify).as_deref(), Some("classify"));
    assert_eq!(session.name(checked).as_deref(), Some("guarded"));
    // Redo makes it again.
    session.redo().unwrap().unwrap();
    assert_eq!(session.name(classify).as_deref(), Some("sign"));
    // One edit of a step of two.
    session.begin("Two", Origin::Script("agent".to_owned()));
    session.rename_function(loop_sum, Some("total")).unwrap();
    session
        .comment(loop_sum, Some("sums checked values"))
        .unwrap();
    let step = session.commit().unwrap().unwrap().id;
    let edits = session.edits_of(step);
    let comment = edits
        .iter()
        .position(|(key, _, _)| *key == Key::Comment(loop_sum))
        .unwrap();
    session
        .undo_change(step, Some(&[comment]))
        .unwrap()
        .unwrap();
    assert_eq!(session.name(loop_sum).as_deref(), Some("total"));
    assert_eq!(session.edits().comment(loop_sum), None);
    // A key changed since: kept, and said.
    session.rename_function(checked, Some("p")).unwrap();
    let older = session.history()[0].id;
    session.rename_function(checked, Some("q")).unwrap();
    let undone = session.undo_change(older, None).unwrap().unwrap();
    assert_eq!(undone.skipped.len(), 1);
    assert_eq!(session.name(checked).as_deref(), Some("q"));
    // An undo is made again by redo, not undone as a change.
    let undo = session
        .history()
        .into_iter()
        .find(|entry| matches!(entry.origin, Origin::Undo(_)))
        .unwrap();
    assert!(session.undo_change(undo.id, None).unwrap().is_none());
    session.close();
}

#[test]
fn review_marks_are_each_reviewers_and_the_history_says_what_edits_the_program_and_where() {
    let dir = Scratch::new("review-marks");
    let session = open(&dir);
    let classify = entry(&session, "classify");
    let checked = entry(&session, "checked");
    session.rename_function(classify, Some("sign")).unwrap();
    let renamed = session.history()[0].id;
    // A comment on an instruction of `checked` past its entry.
    let function = session.database().unwrap().function_at(checked).unwrap();
    let document = session.document_under(function, Assumptions::NONE).unwrap();
    let inside = document
        .lines()
        .iter()
        .flat_map(|line| line.addresses.iter().copied())
        .find(|&address| address > checked)
        .unwrap();
    session.comment(inside, Some("guard")).unwrap();
    let commented = session.history()[0].id;
    assert_eq!(session.functions_of(renamed), [classify]);
    assert_eq!(session.functions_of(commented), [checked]);
    session.mark_reviewed(&[renamed, commented], true).unwrap();
    let reviews = session.reviews();
    assert_eq!(reviews[&renamed], [session.identity()]);
    assert_eq!(reviews[&commented], [session.identity()]);
    let history = session.history();
    let marks = &history[0];
    assert_eq!(
        (marks.edits, marks.program),
        (2, 0),
        "marks edit no program"
    );
    assert!(history[1..].iter().all(|entry| entry.program == 1));
    session.mark_reviewed(&[renamed], false).unwrap();
    assert!(!session.reviews().contains_key(&renamed));
    session.close();
}

#[test]
fn a_renames_c_before_and_after_differ_by_it_alone_and_a_mark_has_none() {
    let dir = Scratch::new("review-before");
    let session = open(&dir);
    let classify = entry(&session, "classify");
    let checked = entry(&session, "checked");
    let function = session.database().unwrap().function_at(checked).unwrap();
    session.rename_function(classify, Some("sign")).unwrap();
    let renamed = session.history()[0].id;
    // Renamed again since: the first rename's C still shows its own.
    session.rename_function(classify, Some("later")).unwrap();
    let (before, after) = session
        .change_documents(function, Assumptions::NONE, renamed)
        .unwrap()
        .unwrap();
    assert!(before.text.contains("classify(") && !before.text.contains("sign("));
    assert!(after.text.contains("sign(") && !after.text.contains("classify("));
    assert!(!before.text.contains("later(") && !after.text.contains("later("));
    session.mark_reviewed(&[renamed], true).unwrap();
    let marked = session.history()[0].id;
    assert!(
        session
            .change_documents(function, Assumptions::NONE, marked)
            .unwrap()
            .is_none()
    );
    session.close();
}

#[test]
fn evidence_cites_a_c_line_by_its_first_instruction() {
    let dir = Scratch::new("review-line");
    let session = open(&dir);
    let checked = entry(&session, "checked");
    let function = session.database().unwrap().function_at(checked).unwrap();
    let document = session.document_under(function, Assumptions::NONE).unwrap();
    let (line, address) = (0..document.lines().len())
        .find_map(|n| Some((n, *document.lines()[n].addresses.first()?)))
        .unwrap();
    let reference = EvidenceRef::Line {
        function: checked,
        assume: AssumeSet(Assumptions::NONE),
        address,
    };
    let quoted = session
        .quote(&reference, Some(Duration::from_secs(60)))
        .unwrap();
    assert_eq!(quoted.trim_end(), document.line_text(line));
    // Where the instruction prints no more, it is gone, not changed.
    let gone = EvidenceRef::Line {
        function: checked,
        assume: AssumeSet(Assumptions::NONE),
        address: 0,
    };
    assert!(session.quote(&gone, Some(Duration::from_secs(60))).is_err());
    session.close();
}

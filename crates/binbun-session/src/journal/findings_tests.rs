//! Findings' merge rules: a title, kind or severity counts only from the
//! finding's author (anyone else's is in its activity, counting for
//! nothing), a status from anyone, and evidence is every item added;
//! concurrent statuses come to the same one on every peer in every
//! order; a finding whose thread is not made is not shown; a status
//! written before statuses had reasons still reads.

use super::talk::{
    Anchor, Closing, Evidence, EvidenceItem, EvidenceRef, Filing, FindingKind, FindingOp,
    FindingStatus, Opening, Rejection, Severity, ThreadOp,
};
use super::tests::{author, sealed, settled};
use super::{Journal, Key, OpId, Origin, SignedChange, Value};
use crate::edits::Edits;

/// Evidence of `text`, one item.
fn words(text: &str) -> Evidence {
    Evidence {
        items: vec![EvidenceItem {
            reference: EvidenceRef::Text(text.to_owned()),
            quote: None,
        }],
    }
}

/// Files a finding titled `title` on the function at `0x1000`, with its
/// thread, in one change by the user; the finding and the changes made.
fn file(journal: &mut Journal, edits: &mut Edits, title: &str) -> (OpId, Vec<SignedChange>) {
    journal.begin("File finding", Origin::User);
    let thread = journal.next_talk().unwrap();
    let opening = Opening {
        anchor: Anchor::Function(0x1000),
        quote: "int f(void)".to_owned(),
    };
    journal.write(
        &Key::Thread(thread),
        Value::Thread(ThreadOp::Open(Box::new(opening))),
        edits,
    );
    let id = journal.next_talk().unwrap();
    let filing = Filing {
        thread,
        kind: FindingKind::Claim,
        title: title.to_owned(),
        severity: None,
        evidence: words("it xors the config"),
    };
    journal.write(
        &Key::Finding(id),
        Value::Finding(FindingOp::Open(Box::new(filing))),
        edits,
    );
    (id, sealed(journal.commit(edits).unwrap()))
}

/// `op` on finding `id`, as a change of its own (no check: as a forger
/// could write it).
fn on(journal: &mut Journal, edits: &mut Edits, id: OpId, op: FindingOp) -> Vec<SignedChange> {
    journal.begin("finding", Origin::User);
    journal.write(&Key::Finding(id), Value::Finding(op), edits);
    sealed(journal.commit(edits).unwrap())
}

/// Takes `changes`, in order, none refused.
fn take(journal: &mut Journal, edits: &mut Edits, changes: &[SignedChange]) {
    for change in changes {
        let (applied, _) = journal.receive(vec![change.clone()], edits);
        let applied = settled(journal, edits, applied);
        assert!(applied.refused.is_empty(), "{:?}", applied.refused);
    }
}

#[test]
fn a_title_counts_from_the_findings_author_and_a_status_from_anyone() {
    let (mut ann, mut ann_edits) = author(1);
    let (mut bob, mut bob_edits) = author(2);
    let (id, filed) = file(&mut ann, &mut ann_edits, "XORs the config");
    take(&mut bob, &mut bob_edits, &filed);
    // Bob retitles, recategorises and confirms, and adds evidence.
    let retitled = on(
        &mut bob,
        &mut bob_edits,
        id,
        FindingOp::Title("Bob's".into()),
    );
    let kind = on(
        &mut bob,
        &mut bob_edits,
        id,
        FindingOp::Kind(FindingKind::Vulnerability),
    );
    let confirmed = on(
        &mut bob,
        &mut bob_edits,
        id,
        FindingOp::Status(FindingStatus::Confirmed),
    );
    let added = on(
        &mut bob,
        &mut bob_edits,
        id,
        FindingOp::Evidence(words("a run decrypts it")),
    );
    for changes in [&retitled, &kind, &confirmed, &added] {
        take(&mut ann, &mut ann_edits, changes);
    }
    // Ann sets her severity.
    let severity = on(
        &mut ann,
        &mut ann_edits,
        id,
        FindingOp::Severity(Some(Severity::Low)),
    );
    take(&mut bob, &mut bob_edits, &severity);
    for finding in [ann.find_finding(id).unwrap(), bob.find_finding(id).unwrap()] {
        assert_eq!(finding.title, "XORs the config");
        assert_eq!(finding.kind, FindingKind::Claim);
        assert_eq!(finding.severity, Some(Severity::Low));
        assert_eq!(finding.status, FindingStatus::Confirmed);
        assert_eq!(finding.status_by.unwrap().key, bob.author());
        assert_eq!(finding.evidence.items.len(), 2);
        let counted: Vec<bool> = finding.activity.iter().map(|a| a.counts).collect();
        assert_eq!(counted, [false, false, true, true, true]);
    }
}

#[test]
fn concurrent_statuses_come_to_one_on_every_peer() {
    let (mut ann, mut ann_edits) = author(1);
    let (mut bob, mut bob_edits) = author(2);
    let (mut cat, mut cat_edits) = author(3);
    let (id, filed) = file(&mut ann, &mut ann_edits, "Overflows buf");
    take(&mut bob, &mut bob_edits, &filed);
    take(&mut cat, &mut cat_edits, &filed);
    let rejected = on(
        &mut bob,
        &mut bob_edits,
        id,
        FindingOp::Status(FindingStatus::Rejected {
            reason: Some(Rejection::FalsePremise),
            note: "bounded by the mask".into(),
        }),
    );
    let confirmed = on(
        &mut cat,
        &mut cat_edits,
        id,
        FindingOp::Status(FindingStatus::Confirmed),
    );
    take(&mut bob, &mut bob_edits, &confirmed);
    take(&mut cat, &mut cat_edits, &rejected);
    let (mut dan, mut dan_edits) = author(4);
    take(&mut dan, &mut dan_edits, &filed);
    take(&mut dan, &mut dan_edits, &confirmed);
    take(&mut dan, &mut dan_edits, &rejected);
    take(&mut ann, &mut ann_edits, &rejected);
    take(&mut ann, &mut ann_edits, &confirmed);
    let statuses: Vec<FindingStatus> = [&ann, &bob, &cat, &dan]
        .into_iter()
        .map(|journal| journal.find_finding(id).unwrap().status)
        .collect();
    assert!(
        statuses.windows(2).all(|pair| pair[0] == pair[1]),
        "{statuses:?}"
    );
}

#[test]
fn a_finding_whose_thread_is_not_made_is_not_shown() {
    let (mut ann, mut ann_edits) = author(1);
    ann.begin("File finding", Origin::User);
    let thread = ann.next_talk().unwrap();
    let id = ann.next_talk().unwrap();
    let filing = Filing {
        thread,
        kind: FindingKind::Claim,
        title: "No thread".to_owned(),
        severity: None,
        evidence: Evidence::default(),
    };
    ann.write(
        &Key::Finding(id),
        Value::Finding(FindingOp::Open(Box::new(filing))),
        &mut ann_edits,
    );
    ann.commit(&mut ann_edits).unwrap();
    assert!(ann.find_finding(id).is_none());
    assert_eq!(ann.findings(), Vec::new());
}

/// A status in a log written before statuses had reasons (its words
/// alone) reads as one without a reason, its words its note, and is
/// written back the same, so that its change's hash holds; a status with
/// a reason is written apart from it.
#[test]
fn a_status_written_before_reasons_still_reads_and_writes_back_the_same() {
    let words = "bounded by the mask";
    for (variant, status) in [
        (
            2_u8,
            FindingStatus::Rejected {
                reason: None,
                note: words.to_owned(),
            },
        ),
        (
            3,
            FindingStatus::Closed {
                reason: None,
                note: words.to_owned(),
            },
        ),
    ] {
        // postcard: the variant's index, the string's length, its bytes.
        let mut old = vec![variant, u8::try_from(words.len()).unwrap()];
        old.extend_from_slice(words.as_bytes());
        assert_eq!(postcard::from_bytes::<FindingStatus>(&old).unwrap(), status);
        assert_eq!(postcard::to_allocvec(&status).unwrap(), old);
    }
    for status in [
        FindingStatus::Rejected {
            reason: Some(Rejection::Duplicate),
            note: words.to_owned(),
        },
        FindingStatus::Closed {
            reason: Some(Closing::Reported),
            note: String::new(),
        },
    ] {
        let bytes = postcard::to_allocvec(&status).unwrap();
        assert!(bytes[0] >= 4, "{status:?} written as {bytes:?}");
        assert_eq!(
            postcard::from_bytes::<FindingStatus>(&bytes).unwrap(),
            status
        );
    }
}

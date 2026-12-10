//! Findings as the Review panel lists and shows them, without the
//! framework.
//!
//! - **The list** ([`listed`]): the open findings, this person's, or all,
//!   of a kind or any, in the function at the cursor or anywhere; newest
//!   first; how many each of Open, Mine and All shows ([`tally`]); how
//!   long ago each was filed ([`ago`]).
//! - **Moving** ([`step`]): the row J/K or the arrows select.
//! - **Tags** ([`status_shown`], [`kind_text`], [`severity_text`]): a
//!   status as its tag says it and is colored, with its reason and note.
//! - **Activity** ([`activity_text`], [`activity_mark`]): what someone did
//!   to a finding and its mark on the timeline, a title, kind or severity
//!   from anyone but its author said not to count.
//! - **In the code** ([`card_meta`]): a finding as the hover card of its
//!   line's mark says it (the mark itself: `talk::line_mark`).
//! - **Moves** ([`moves`]): the status buttons a finding offers, which
//!   ask a reason ([`Move::asks`]), picked from a list ([`Move::picks`]),
//!   a note beside it.

use std::collections::BTreeSet;

use binbun_session::journal::{OpId, PublicKey};
use binbun_session::talk::{
    Activity, Closing, Finding, FindingKind, FindingOp, FindingStatus, Rejection, Severity,
};

use crate::collab::shown_name;

/// Which findings the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Shown {
    /// Those open: claimed, not yet confirmed, rejected or closed.
    #[default]
    Open,
    /// Those this person filed.
    Mine,
    /// Every one.
    All,
}

/// The findings of `findings` (in the order filed) that the list shows,
/// newest first: those `shown` keeps, of `kind` if given, and of the
/// threads `within` names if given (the function's at the cursor); `me`
/// is this identity.
pub fn listed<'a>(
    findings: &'a [Finding],
    shown: Shown,
    kind: Option<FindingKind>,
    within: Option<&BTreeSet<OpId>>,
    me: PublicKey,
) -> Vec<&'a Finding> {
    findings
        .iter()
        .rev()
        .filter(|finding| match shown {
            Shown::Open => finding.status == FindingStatus::Open,
            Shown::Mine => finding.author.key == me,
            Shown::All => true,
        })
        .filter(|finding| kind.is_none_or(|kind| finding.kind == kind))
        .filter(|finding| within.is_none_or(|threads| threads.contains(&finding.thread)))
        .collect()
}

/// How many findings Open, Mine and All show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Those open.
    pub open: usize,
    /// This person's.
    pub mine: usize,
    /// Every one.
    pub all: usize,
}

impl Tally {
    /// How many `shown` shows.
    pub const fn of(self, shown: Shown) -> usize {
        match shown {
            Shown::Open => self.open,
            Shown::Mine => self.mine,
            Shown::All => self.all,
        }
    }
}

/// How many findings each of Open, Mine and All would list, the kind and
/// the function filtered as [`listed`] does.
pub fn tally(
    findings: &[Finding],
    kind: Option<FindingKind>,
    within: Option<&BTreeSet<OpId>>,
    me: PublicKey,
) -> Tally {
    let count = |shown| listed(findings, shown, kind, within, me).len();
    Tally {
        open: count(Shown::Open),
        mine: count(Shown::Mine),
        all: count(Shown::All),
    }
}

/// How long before `now_ms` `ms` was (Unix milliseconds), as a row says
/// it: `now`, `12m ago`, `3h ago`, `yesterday`, `4d ago`, then `5w ago`.
pub fn ago(ms: u64, now_ms: u64) -> String {
    const MINUTE: u64 = 60_000;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    let gone = now_ms.saturating_sub(ms);
    if gone < MINUTE {
        "now".to_owned()
    } else if gone < HOUR {
        format!("{}m ago", gone / MINUTE)
    } else if gone < DAY {
        format!("{}h ago", gone / HOUR)
    } else if gone < 2 * DAY {
        "yesterday".to_owned()
    } else if gone < 14 * DAY {
        format!("{}d ago", gone / DAY)
    } else {
        format!("{}w ago", gone / (7 * DAY))
    }
}

/// The row selected after one step `down` (else up) from `selected` in
/// `rows`: the first (or last) if none is selected or it is gone, and
/// the same at either end.
pub fn step(rows: &[OpId], selected: Option<OpId>, down: bool) -> Option<OpId> {
    let at = selected.and_then(|selected| rows.iter().position(|row| *row == selected));
    let next = match (at, down) {
        (None, true) => 0,
        (None, false) => rows.len().checked_sub(1)?,
        (Some(at), true) => (at + 1).min(rows.len().saturating_sub(1)),
        (Some(at), false) => at.saturating_sub(1),
    };
    rows.get(next).copied()
}

/// How a status's tag is colored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Open: the accent.
    Open,
    /// Confirmed: success.
    Confirmed,
    /// Rejected: the error color.
    Rejected,
    /// Closed: muted.
    Closed,
}

/// A status as its tag shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusShown {
    /// The tag's text.
    pub text: &'static str,
    /// Why it was rejected or how it was closed, and its note, as shown
    /// (`False premise — bounded by the mask`).
    pub reason: Option<String>,
    /// Its color.
    pub tone: Tone,
}

/// `status` as its tag shows it.
pub fn status_shown(status: &FindingStatus) -> StatusShown {
    let (text, tone) = match status {
        FindingStatus::Open => ("Open", Tone::Open),
        FindingStatus::Confirmed => ("Confirmed", Tone::Confirmed),
        FindingStatus::Rejected { .. } => ("Rejected", Tone::Rejected),
        FindingStatus::Closed { .. } => ("Closed", Tone::Closed),
    };
    StatusShown {
        text,
        reason: reason_shown(status),
        tone,
    }
}

/// A rejection's or closing's reason and note as shown: `False premise —
/// bounded by the mask`, the reason alone, or (set before statuses had
/// reasons) the note alone.
fn reason_shown(status: &FindingStatus) -> Option<String> {
    let reason = match status {
        FindingStatus::Rejected { reason, .. } => reason.map(rejection_text),
        FindingStatus::Closed { reason, .. } => reason.map(closing_text),
        FindingStatus::Open | FindingStatus::Confirmed => None,
    };
    let note = status.note().map(shown_name);
    match (reason, note) {
        (Some(reason), Some(note)) => Some(format!("{reason} \u{2014} {note}")),
        (Some(reason), None) => Some(reason.to_owned()),
        (None, note) => note,
    }
}

/// Every rejection's reason, in the order Reject… offers them.
pub const REJECTIONS: [Rejection; 8] = [
    Rejection::FalsePremise,
    Rejection::VulnerableCodeNotInExecutePath,
    Rejection::VulnerableCodeCannotBeControlledByAdversary,
    Rejection::InlineMitigationsAlreadyExist,
    Rejection::VulnerableCodeNotPresent,
    Rejection::ComponentNotPresent,
    Rejection::Duplicate,
    Rejection::OutOfScope,
];

/// A rejection's reason as its pick says it.
pub const fn rejection_text(reason: Rejection) -> &'static str {
    match reason {
        Rejection::FalsePremise => "False premise",
        Rejection::VulnerableCodeNotInExecutePath => "Never run",
        Rejection::VulnerableCodeCannotBeControlledByAdversary => "Not attacker-controlled",
        Rejection::InlineMitigationsAlreadyExist => "Mitigated",
        Rejection::VulnerableCodeNotPresent => "Code not present",
        Rejection::ComponentNotPresent => "Component not present",
        Rejection::Duplicate => "Duplicate",
        Rejection::OutOfScope => "Out of scope",
    }
}

/// Every closing's reason, in the order Close… offers them.
pub const CLOSINGS: [Closing; 5] = [
    Closing::Fixed,
    Closing::Reported,
    Closing::Applied,
    Closing::WontFix,
    Closing::RiskAccepted,
];

/// A closing's reason as its pick says it.
pub const fn closing_text(reason: Closing) -> &'static str {
    match reason {
        Closing::Fixed => "Fixed",
        Closing::Reported => "Reported",
        Closing::Applied => "Applied",
        Closing::WontFix => "Won\u{2019}t fix",
        Closing::RiskAccepted => "Risk accepted",
    }
}

/// A kind as its tag says it.
pub const fn kind_text(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Claim => "Claim",
        FindingKind::Structure => "Structure",
        FindingKind::Vulnerability => "Vulnerability",
    }
}

/// Every kind, as the kind menus offer them.
pub const KINDS: [FindingKind; 3] = [
    FindingKind::Claim,
    FindingKind::Structure,
    FindingKind::Vulnerability,
];

/// Every severity, the worst first, as the severity menu offers them.
pub const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// A change of a finding's status, as its button offers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Move {
    /// Confirmed: shown to hold.
    Confirm,
    /// Rejected, with why.
    Reject,
    /// Closed (fixed, reported, applied...), with how.
    Close,
    /// Open again.
    Reopen,
}

impl Move {
    /// Its button's title (one asking a reason with an ellipsis).
    pub const fn title(self) -> &'static str {
        match self {
            Self::Confirm => "Confirm",
            Self::Reject => "Reject\u{2026}",
            Self::Close => "Close\u{2026}",
            Self::Reopen => "Reopen",
        }
    }

    /// Whether it asks a reason first.
    pub const fn asks(self) -> bool {
        match self {
            Self::Reject | Self::Close => true,
            Self::Confirm | Self::Reopen => false,
        }
    }

    /// The reasons it offers to pick from, as their picks say them: why
    /// (Reject), how (Close); none for the others.
    pub fn picks(self) -> Vec<&'static str> {
        match self {
            Self::Reject => REJECTIONS.map(rejection_text).to_vec(),
            Self::Close => CLOSINGS.map(closing_text).to_vec(),
            Self::Confirm | Self::Reopen => Vec::new(),
        }
    }

    /// The status it sets, with the reason picked (by its place among
    /// [`Move::picks`]) and `note` trimmed; none if it asks a reason and
    /// none is picked.
    pub fn status(self, pick: Option<usize>, note: &str) -> Option<FindingStatus> {
        let note = note.trim().to_owned();
        match self {
            Self::Confirm => Some(FindingStatus::Confirmed),
            Self::Reopen => Some(FindingStatus::Open),
            Self::Reject => {
                pick.and_then(|pick| REJECTIONS.get(pick))
                    .map(|reason| FindingStatus::Rejected {
                        reason: Some(*reason),
                        note,
                    })
            }
            Self::Close => {
                pick.and_then(|pick| CLOSINGS.get(pick))
                    .map(|reason| FindingStatus::Closed {
                        reason: Some(*reason),
                        note,
                    })
            }
        }
    }
}

/// The moves a finding of `status` offers: each that changes it, in the
/// order Confirm, Reject, Close, Reopen.
pub fn moves(status: &FindingStatus) -> Vec<Move> {
    let now = |status: &FindingStatus| match status {
        FindingStatus::Open => Move::Reopen,
        FindingStatus::Confirmed => Move::Confirm,
        FindingStatus::Rejected { .. } => Move::Reject,
        FindingStatus::Closed { .. } => Move::Close,
    };
    [Move::Confirm, Move::Reject, Move::Close, Move::Reopen]
        .into_iter()
        .filter(|m| *m != now(status))
        .collect()
}

/// `finding` as its line's hover card says it under its title: `Finding
/// · claim · Confirmed by You · Codex, 20:08` (a vulnerability with its
/// severity, a rejected or closed one with why); `name` names an
/// identity, `clock` says a time.
pub fn card_meta(
    finding: &Finding,
    name: impl Fn(PublicKey) -> String,
    clock: impl Fn(u64) -> String,
) -> String {
    let kind = kind_text(finding.kind).to_lowercase();
    let kind = match finding.severity {
        Some(severity) => format!("{kind}, {}", severity_text(severity).to_lowercase()),
        None => kind,
    };
    let shown = status_shown(&finding.status);
    let mut status = shown.text.to_owned();
    if finding.status != FindingStatus::Open
        && let Some(by) = &finding.status_by
    {
        status = format!("{status} by {}", name(by.key));
    }
    if let Some(reason) = shown.reason {
        status = format!("{status}: {reason}");
    }
    format!(
        "Finding \u{b7} {kind} \u{b7} {status} \u{b7} {}, {}",
        name(finding.author.key),
        clock(finding.time.millis())
    )
}

/// A severity as its tag says it.
pub const fn severity_text(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

/// What `activity` did, as the finding's timeline says it after who did
/// it; a title, kind or severity by anyone but the finding's author said
/// not to count.
pub fn activity_text(activity: &Activity) -> String {
    let did = match &activity.op {
        FindingOp::Open(_) => "filed it".to_owned(),
        FindingOp::Status(FindingStatus::Open) => "reopened it".to_owned(),
        FindingOp::Status(FindingStatus::Confirmed) => "confirmed it".to_owned(),
        FindingOp::Status(status @ FindingStatus::Rejected { .. }) => match reason_shown(status) {
            Some(reason) => format!("rejected it: {reason}"),
            None => "rejected it".to_owned(),
        },
        FindingOp::Status(status @ FindingStatus::Closed { .. }) => match reason_shown(status) {
            Some(reason) => format!("closed it: {reason}"),
            None => "closed it".to_owned(),
        },
        FindingOp::Title(title) => format!("retitled it \u{201c}{}\u{201d}", shown_name(title)),
        FindingOp::Kind(kind) => format!("made it a {}", kind_text(*kind).to_lowercase()),
        FindingOp::Severity(Some(severity)) => {
            format!("rated it {}", severity_text(*severity).to_lowercase())
        }
        FindingOp::Severity(None) => "cleared its severity".to_owned(),
        FindingOp::Evidence(evidence) => match evidence.items.len() {
            1 => "added evidence".to_owned(),
            n => format!("added {n} items of evidence"),
        },
    };
    if activity.counts {
        did
    } else {
        format!("{did} (not counted: only its author changes this)")
    }
}

/// What a step of a finding's timeline is marked with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Filed.
    Filed,
    /// Its status set, in that status's tone.
    Status(Tone),
    /// Retitled.
    Title,
    /// Its kind or severity changed.
    Kind,
    /// Evidence added.
    Evidence,
}

/// The mark of a step `op` on a finding's timeline.
pub fn activity_mark(op: &FindingOp) -> Mark {
    match op {
        FindingOp::Open(_) => Mark::Filed,
        FindingOp::Status(status) => Mark::Status(status_shown(status).tone),
        FindingOp::Title(_) => Mark::Title,
        FindingOp::Kind(_) | FindingOp::Severity(_) => Mark::Kind,
        FindingOp::Evidence(_) => Mark::Evidence,
    }
}

#[cfg(test)]
mod tests {
    use binbun_session::journal::{ChainId, ChangeId, Hlc, Origin};
    use binbun_session::talk::{Author, Evidence, EvidenceItem, EvidenceRef};

    use super::*;

    fn key(n: u8) -> PublicKey {
        PublicKey([n; 32])
    }

    fn id(n: u32) -> OpId {
        OpId {
            change: ChangeId {
                chain: ChainId([1; 16]),
                seq: u64::from(n),
            },
            index: 0,
        }
    }

    fn author(n: u8) -> Author {
        Author {
            key: key(n),
            origin: Origin::User,
        }
    }

    fn finding(n: u32, by: u8, kind: FindingKind, status: FindingStatus) -> Finding {
        Finding {
            id: id(n),
            thread: id(100 + n),
            author: author(by),
            time: Hlc::new(u64::from(n), 0),
            kind,
            title: format!("finding {n}"),
            severity: None,
            status,
            status_by: None,
            evidence: Evidence::default(),
            activity: Vec::new(),
        }
    }

    #[test]
    fn the_list_shows_open_mine_or_all_of_a_kind_in_a_function_newest_first() {
        let findings = [
            finding(1, 1, FindingKind::Claim, FindingStatus::Open),
            finding(2, 2, FindingKind::Vulnerability, FindingStatus::Open),
            finding(3, 1, FindingKind::Claim, FindingStatus::Confirmed),
            finding(
                4,
                2,
                FindingKind::Structure,
                FindingStatus::Closed {
                    reason: Some(Closing::Applied),
                    note: String::new(),
                },
            ),
        ];
        let ids = |list: Vec<&Finding>| list.iter().map(|f| f.id).collect::<Vec<_>>();
        let me = key(1);
        assert_eq!(
            ids(listed(&findings, Shown::Open, None, None, me)),
            [id(2), id(1)]
        );
        assert_eq!(
            ids(listed(&findings, Shown::Mine, None, None, me)),
            [id(3), id(1)]
        );
        assert_eq!(
            ids(listed(
                &findings,
                Shown::All,
                Some(FindingKind::Claim),
                None,
                me
            )),
            [id(3), id(1)]
        );
        let function = BTreeSet::from([id(102), id(104)]);
        assert_eq!(
            ids(listed(&findings, Shown::All, None, Some(&function), me)),
            [id(4), id(2)]
        );
        assert_eq!(
            tally(&findings, None, None, me),
            Tally {
                open: 2,
                mine: 2,
                all: 4
            }
        );
        let claims = tally(&findings, Some(FindingKind::Claim), None, me);
        assert_eq!((claims.open, claims.mine, claims.all), (1, 2, 2));
    }

    #[test]
    fn an_age_says_the_largest_unit_gone_by() {
        const MINUTE: u64 = 60_000;
        let now = 1_000 * 24 * 60 * MINUTE;
        let age = |minutes: u64| ago(now - minutes * MINUTE, now);
        assert_eq!(age(0), "now");
        assert_eq!(age(59), "59m ago");
        assert_eq!(age(60), "1h ago");
        assert_eq!(age(24 * 60 - 1), "23h ago");
        assert_eq!(age(24 * 60), "yesterday");
        assert_eq!(age(2 * 24 * 60), "2d ago");
        assert_eq!(age(14 * 24 * 60), "2w ago");
        assert_eq!(ago(now + MINUTE, now), "now", "a clock ahead");
    }

    #[test]
    fn a_step_moves_within_the_rows_and_starts_at_an_end() {
        let rows = [id(1), id(2), id(3)];
        assert_eq!(step(&rows, None, true), Some(id(1)));
        assert_eq!(step(&rows, None, false), Some(id(3)));
        assert_eq!(step(&rows, Some(id(1)), true), Some(id(2)));
        assert_eq!(step(&rows, Some(id(3)), true), Some(id(3)));
        assert_eq!(step(&rows, Some(id(1)), false), Some(id(1)));
        assert_eq!(
            step(&rows, Some(id(9)), true),
            Some(id(1)),
            "gone: from the top"
        );
        assert_eq!(step(&[], None, true), None);
    }

    #[test]
    fn a_status_says_its_reason_and_note_and_activity_says_what_did_not_count() {
        let rejected = status_shown(&FindingStatus::Rejected {
            reason: Some(Rejection::InlineMitigationsAlreadyExist),
            note: "masked\u{202e}".into(),
        });
        assert_eq!(
            (rejected.text, rejected.reason.as_deref(), rejected.tone),
            (
                "Rejected",
                Some("Mitigated \u{2014} masked\\u{202e}"),
                Tone::Rejected
            )
        );
        let closed = |reason, note: &str| FindingStatus::Closed {
            reason,
            note: note.to_owned(),
        };
        assert_eq!(
            status_shown(&closed(Some(Closing::WontFix), " "))
                .reason
                .as_deref(),
            Some("Won\u{2019}t fix"),
            "a blank note: the reason alone"
        );
        assert_eq!(
            status_shown(&closed(None, "shipped in 2.1"))
                .reason
                .as_deref(),
            Some("shipped in 2.1"),
            "set before reasons: its words alone"
        );
        assert_eq!(status_shown(&closed(None, " ")).reason, None);
        let activity = |op, counts| Activity {
            by: author(2),
            time: Hlc::new(1, 0),
            op,
            counts,
        };
        assert_eq!(
            activity_text(&activity(FindingOp::Status(FindingStatus::Confirmed), true)),
            "confirmed it"
        );
        assert_eq!(
            activity_text(&activity(
                FindingOp::Status(closed(Some(Closing::Reported), "to the vendor")),
                true
            )),
            "closed it: Reported \u{2014} to the vendor"
        );
        assert_eq!(
            activity_text(&activity(FindingOp::Status(closed(None, "")), true)),
            "closed it"
        );
        assert_eq!(
            activity_text(&activity(FindingOp::Title("Mine".into()), false)),
            "retitled it \u{201c}Mine\u{201d} (not counted: only its author changes this)"
        );
        let evidence = Evidence {
            items: vec![
                EvidenceItem {
                    reference: EvidenceRef::Text("a".into()),
                    quote: None,
                };
                2
            ],
        };
        assert_eq!(
            activity_text(&activity(FindingOp::Evidence(evidence), true)),
            "added 2 items of evidence"
        );
        assert_eq!(
            activity_mark(&FindingOp::Status(FindingStatus::Rejected {
                reason: Some(Rejection::Duplicate),
                note: String::new(),
            })),
            Mark::Status(Tone::Rejected)
        );
        assert_eq!(activity_mark(&FindingOp::Severity(None)), Mark::Kind);
    }

    #[test]
    fn the_moves_are_those_that_change_the_status_with_a_reason_picked_and_the_note_trimmed() {
        assert_eq!(
            moves(&FindingStatus::Open),
            [Move::Confirm, Move::Reject, Move::Close]
        );
        assert_eq!(
            moves(&FindingStatus::Rejected {
                reason: None,
                note: "no".into(),
            }),
            [Move::Confirm, Move::Close, Move::Reopen]
        );
        assert_eq!(
            moves(&FindingStatus::Confirmed),
            [Move::Reject, Move::Close, Move::Reopen]
        );
        // Each pick sets the reason it says.
        for (pick, text) in Move::Reject.picks().into_iter().enumerate() {
            let Some(FindingStatus::Rejected {
                reason: Some(reason),
                ..
            }) = Move::Reject.status(Some(pick), "")
            else {
                panic!("pick {pick} rejects nothing");
            };
            assert_eq!(rejection_text(reason), text);
        }
        assert_eq!(Move::Reject.picks().len(), REJECTIONS.len());
        assert_eq!(
            Move::Close.status(Some(1), " to the vendor "),
            Some(FindingStatus::Closed {
                reason: Some(Closing::Reported),
                note: "to the vendor".into(),
            })
        );
        assert_eq!(Move::Close.status(None, "fixed"), None, "no reason picked");
        assert_eq!(Move::Close.status(Some(CLOSINGS.len()), ""), None);
        assert_eq!(Move::Reopen.status(None, "x"), Some(FindingStatus::Open));
        assert_eq!(Move::Confirm.picks(), Vec::<&str>::new());
    }

    #[test]
    fn a_hover_cards_line_says_the_kind_the_status_by_whom_and_who_filed_it_when() {
        let name = |k: PublicKey| if k == key(1) { "You" } else { "Codex" }.to_owned();
        let clock = |ms: u64| format!("t{ms}");
        let mut f = finding(1, 2, FindingKind::Claim, FindingStatus::Open);
        assert_eq!(
            card_meta(&f, name, clock),
            "Finding \u{b7} claim \u{b7} Open \u{b7} Codex, t1"
        );
        f.status = FindingStatus::Confirmed;
        f.status_by = Some(author(1));
        assert_eq!(
            card_meta(&f, name, clock),
            "Finding \u{b7} claim \u{b7} Confirmed by You \u{b7} Codex, t1"
        );
        f.kind = FindingKind::Vulnerability;
        f.severity = Some(Severity::High);
        f.status = FindingStatus::Rejected {
            reason: Some(Rejection::VulnerableCodeNotInExecutePath),
            note: "not reachable".into(),
        };
        assert_eq!(
            card_meta(&f, name, clock),
            "Finding \u{b7} vulnerability, high \u{b7} Rejected by You: Never run \u{2014} not reachable \u{b7} Codex, t1"
        );
        // Reopened: open again, by no one in particular.
        f.status = FindingStatus::Open;
        assert!(card_meta(&f, name, clock).contains("\u{b7} Open \u{b7}"));
    }
}

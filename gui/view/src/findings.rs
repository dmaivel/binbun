//! Findings as the Review panel lists and shows them, without the
//! framework.
//!
//! - **The list** ([`listed`]): the open findings, this person's, or all,
//!   of a kind or any, in the function at the cursor or anywhere; newest
//!   first.
//! - **Moving** ([`step`]): the row J/K or the arrows select.
//! - **Tags** ([`status_shown`], [`kind_text`], [`severity_text`]): a
//!   status as its tag says it and is colored, with its reason.
//! - **Activity** ([`activity_line`]): who did what to a finding, a title,
//!   kind or severity from anyone but its author said not to count.
//! - **Marks** ([`marked`]): the finding a gutter mark of threads shows,
//!   colored by its status.

use std::collections::BTreeSet;

use binbun_session::journal::{OpId, PublicKey};
use binbun_session::talk::{Activity, Finding, FindingKind, FindingOp, FindingStatus, Severity};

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
    /// Why it was rejected or closed, as shown.
    pub reason: Option<String>,
    /// Its color.
    pub tone: Tone,
}

/// `status` as its tag shows it.
pub fn status_shown(status: &FindingStatus) -> StatusShown {
    let (text, reason, tone) = match status {
        FindingStatus::Open => ("Open", None, Tone::Open),
        FindingStatus::Confirmed => ("Confirmed", None, Tone::Confirmed),
        FindingStatus::Rejected(why) => ("Rejected", Some(why), Tone::Rejected),
        FindingStatus::Closed(why) => ("Closed", Some(why), Tone::Closed),
    };
    StatusShown {
        text,
        reason: reason
            .filter(|why| !why.trim().is_empty())
            .map(|why| shown_name(why)),
        tone,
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

/// The finding a gutter mark of `threads` (a line's) shows, if one of
/// them is a finding's: the first open one, else the first; its tag's
/// color is the mark's, and a click opens it.
pub fn marked<'a>(threads: &[OpId], findings: &'a [Finding]) -> Option<&'a Finding> {
    let of = |thread: &OpId| findings.iter().find(|finding| finding.thread == *thread);
    let mut first = None;
    for finding in threads.iter().filter_map(of) {
        if finding.status == FindingStatus::Open {
            return Some(finding);
        }
        first = first.or(Some(finding));
    }
    first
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

/// `activity` as the finding's activity lists it, `who` naming its
/// author as the conversation does; a title, kind or severity by anyone
/// but the finding's author said not to count.
pub fn activity_line(activity: &Activity, who: &str) -> String {
    let who = shown_name(who);
    let did = match &activity.op {
        FindingOp::Open(_) => "filed it".to_owned(),
        FindingOp::Status(FindingStatus::Open) => "reopened it".to_owned(),
        FindingOp::Status(FindingStatus::Confirmed) => "confirmed it".to_owned(),
        FindingOp::Status(FindingStatus::Rejected(why)) => {
            format!("rejected it: {}", shown_name(why))
        }
        FindingOp::Status(FindingStatus::Closed(why)) => {
            format!("closed it: {}", shown_name(why))
        }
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
        format!("{who} {did}")
    } else {
        format!("{who} {did} (not counted: only its author changes this)")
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
                FindingStatus::Closed("done".into()),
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
    fn a_mark_shows_its_lines_open_finding_first_and_none_for_plain_threads() {
        let findings = [
            finding(1, 1, FindingKind::Claim, FindingStatus::Confirmed),
            finding(2, 1, FindingKind::Claim, FindingStatus::Open),
        ];
        let shown = |threads: &[OpId]| marked(threads, &findings).map(|f| f.id);
        assert_eq!(shown(&[id(101), id(102)]), Some(id(2)));
        assert_eq!(shown(&[id(7), id(101)]), Some(id(1)));
        assert_eq!(shown(&[id(7)]), None);
    }

    #[test]
    fn a_status_says_its_reason_and_activity_says_what_did_not_count() {
        let rejected = status_shown(&FindingStatus::Rejected("masked\u{202e}".into()));
        assert_eq!(
            (rejected.text, rejected.reason.as_deref(), rejected.tone),
            ("Rejected", Some("masked\\u{202e}"), Tone::Rejected)
        );
        assert_eq!(
            status_shown(&FindingStatus::Closed(" ".into())).reason,
            None
        );
        let activity = |op, counts| Activity {
            by: author(2),
            time: Hlc::new(1, 0),
            op,
            counts,
        };
        assert_eq!(
            activity_line(
                &activity(FindingOp::Status(FindingStatus::Confirmed), true),
                "Bob"
            ),
            "Bob confirmed it"
        );
        assert_eq!(
            activity_line(&activity(FindingOp::Title("Mine".into()), false), "Bob"),
            "Bob retitled it \u{201c}Mine\u{201d} (not counted: only its author changes this)"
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
            activity_line(&activity(FindingOp::Evidence(evidence), true), "Bob"),
            "Bob added 2 items of evidence"
        );
    }
}

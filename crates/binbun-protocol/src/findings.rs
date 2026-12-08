//! Findings over the protocol (capability `findings`): their JSON form
//! and the methods `findings.*` ([`answer`]), answered alike by a server
//! for its connections and by a script in process, as threads are
//! ([`crate::talk`]). A finding's body and comments are the posts of its
//! thread: `threads.post` comments on it.
//!
//! Kinds are `claim`, `structure`, `vulnerability`; severities `info`,
//! `low`, `medium`, `high`, `critical`; statuses `open`, `confirmed`,
//! `rejected`, `closed`. A rejection's reason is `false_premise`,
//! `component_not_present`, `vulnerable_code_not_present`,
//! `vulnerable_code_not_in_execute_path`,
//! `vulnerable_code_cannot_be_controlled_by_adversary`,
//! `inline_mitigations_already_exist`, `duplicate` or `out_of_scope`; a
//! closing's `fixed`, `reported`, `applied`, `wont_fix` or
//! `risk_accepted`. Either may have a note, in words.

use std::collections::{HashMap, HashSet};

use binbun_session::journal::{OpId, Origin, PublicKey};
use binbun_session::talk::{
    Activity, Closing, Finding, FindingKind, FindingOp, FindingStatus, Rejection, Severity, Thread,
};
use binbun_session::{NewFinding, Session};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value as Json;

use crate::fault::{Fault, FaultKind};
use crate::host::{Host, Owner};
use crate::talk::{
    AnchorData, At, ById, EvidenceData, MentionData, Of, QUOTING, RecheckedData, evidence,
    evidence_data, id_text, json, millis, none_such, parse_id, read, refused,
};
use crate::types::AuthorData;

/// The methods, by name.
pub mod method {
    /// Every finding, or those of a status or kind ([`super::ListFindings`]
    /// → `Vec<FindingData>`).
    pub const LIST: &str = "findings.list";
    /// The findings whose thread is anchored at an address
    /// ([`crate::talk::At`] → `Vec<FindingData>`).
    pub const AT: &str = "findings.at";
    /// The findings whose thread is about a function ([`crate::talk::Of`]
    /// → `Vec<FindingData>`).
    pub const OF: &str = "findings.of";
    /// One finding ([`crate::talk::ById`] → `Option<FindingData>`).
    pub const GET: &str = "findings.get";
    /// Files a finding: its thread, body and the finding in one change
    /// ([`super::CreateFinding`] → `FindingData`).
    pub const CREATE: &str = "findings.create";
    /// Sets a finding's status ([`super::SetStatus`] → `FindingData`).
    pub const STATUS: &str = "findings.status";
    /// Changes a finding's title, kind or severity, or adds evidence
    /// ([`super::UpdateFinding`] → `FindingData`).
    pub const UPDATE: &str = "findings.update";
    /// Asks a finding's evidence again ([`crate::talk::ById`] →
    /// `Vec<RecheckedData>`).
    pub const RECHECK: &str = "findings.recheck";
}

/// `kind` as sent.
const fn kind_name(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Claim => "claim",
        FindingKind::Structure => "structure",
        FindingKind::Vulnerability => "vulnerability",
    }
}

/// The kind `text` names.
fn kind_of(text: &str) -> Result<FindingKind, Fault> {
    Ok(match text {
        "claim" => FindingKind::Claim,
        "structure" => FindingKind::Structure,
        "vulnerability" => FindingKind::Vulnerability,
        _ => return Err(bad("kind", text)),
    })
}

/// `severity` as sent.
const fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// The severity `text` names.
fn severity_of(text: &str) -> Result<Severity, Fault> {
    Ok(match text {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return Err(bad("severity", text)),
    })
}

/// `status` as sent.
const fn status_name(status: &FindingStatus) -> &'static str {
    match status {
        FindingStatus::Open => "open",
        FindingStatus::Confirmed => "confirmed",
        FindingStatus::Rejected { .. } => "rejected",
        FindingStatus::Closed { .. } => "closed",
    }
}

/// The status's name `text` names, as sent (`open`...).
fn status_named(text: &str) -> Result<&'static str, Fault> {
    match text {
        "open" => Ok("open"),
        "confirmed" => Ok("confirmed"),
        "rejected" => Ok("rejected"),
        "closed" => Ok("closed"),
        _ => Err(bad("status", text)),
    }
}

/// The status `text` names, with `reason` (a rejection's or closing's,
/// which it needs; no other status takes one) and `note`.
fn status_of(text: &str, reason: Option<&str>, note: String) -> Result<FindingStatus, Fault> {
    let needs = |what: &str, names: &[&str]| {
        Fault::new(
            FaultKind::Protocol,
            format!("a {what} needs its reason: one of {}", names.join(", ")),
        )
    };
    Ok(match (status_named(text)?, reason) {
        ("rejected", Some(reason)) => FindingStatus::Rejected {
            reason: Some(rejection_of(reason)?),
            note,
        },
        ("rejected", None) => return Err(needs("rejection", &REJECTIONS.map(rejection_name))),
        ("closed", Some(reason)) => FindingStatus::Closed {
            reason: Some(closing_of(reason)?),
            note,
        },
        ("closed", None) => return Err(needs("closing", &CLOSINGS.map(closing_name))),
        ("open", None) => FindingStatus::Open,
        ("confirmed", None) => FindingStatus::Confirmed,
        (named, _) => {
            return Err(Fault::new(
                FaultKind::Protocol,
                format!("a finding {named} takes no reason"),
            ));
        }
    })
}

/// Every rejection's reason.
const REJECTIONS: [Rejection; 8] = [
    Rejection::FalsePremise,
    Rejection::ComponentNotPresent,
    Rejection::VulnerableCodeNotPresent,
    Rejection::VulnerableCodeNotInExecutePath,
    Rejection::VulnerableCodeCannotBeControlledByAdversary,
    Rejection::InlineMitigationsAlreadyExist,
    Rejection::Duplicate,
    Rejection::OutOfScope,
];

/// Every closing's reason.
const CLOSINGS: [Closing; 5] = [
    Closing::Fixed,
    Closing::Reported,
    Closing::Applied,
    Closing::WontFix,
    Closing::RiskAccepted,
];

/// A rejection's reason as sent.
const fn rejection_name(reason: Rejection) -> &'static str {
    match reason {
        Rejection::FalsePremise => "false_premise",
        Rejection::ComponentNotPresent => "component_not_present",
        Rejection::VulnerableCodeNotPresent => "vulnerable_code_not_present",
        Rejection::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
        Rejection::VulnerableCodeCannotBeControlledByAdversary => {
            "vulnerable_code_cannot_be_controlled_by_adversary"
        }
        Rejection::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        Rejection::Duplicate => "duplicate",
        Rejection::OutOfScope => "out_of_scope",
    }
}

/// The rejection's reason `text` names.
fn rejection_of(text: &str) -> Result<Rejection, Fault> {
    REJECTIONS
        .into_iter()
        .find(|reason| rejection_name(*reason) == text)
        .ok_or_else(|| bad("rejection reason", text))
}

/// A closing's reason as sent.
const fn closing_name(reason: Closing) -> &'static str {
    match reason {
        Closing::Fixed => "fixed",
        Closing::Reported => "reported",
        Closing::Applied => "applied",
        Closing::WontFix => "wont_fix",
        Closing::RiskAccepted => "risk_accepted",
    }
}

/// The closing's reason `text` names.
fn closing_of(text: &str) -> Result<Closing, Fault> {
    CLOSINGS
        .into_iter()
        .find(|reason| closing_name(*reason) == text)
        .ok_or_else(|| bad("closing reason", text))
}

/// A rejection's or closing's reason as sent, if it has one (a status set
/// before statuses had reasons has none).
fn reason_name(status: &FindingStatus) -> Option<&'static str> {
    match status {
        FindingStatus::Rejected { reason, .. } => reason.map(rejection_name),
        FindingStatus::Closed { reason, .. } => reason.map(closing_name),
        FindingStatus::Open | FindingStatus::Confirmed => None,
    }
}

/// No finding's `what` is `text`.
fn bad(what: &str, text: &str) -> Fault {
    Fault::new(
        FaultKind::Protocol,
        format!("no finding {what} is named {text:?}"),
    )
}

/// What `op` did, in a few words (`status confirmed`, `rejected
/// false_premise`, `closed fixed: <note>`, `title`, `kind vulnerability`,
/// `severity high`, `evidence added`).
fn what(op: &FindingOp) -> String {
    match op {
        FindingOp::Open(_) => "filed".to_owned(),
        FindingOp::Status(
            status @ (FindingStatus::Rejected { .. } | FindingStatus::Closed { .. }),
        ) => {
            let mut done = status_name(status).to_owned();
            if let Some(reason) = reason_name(status) {
                done = format!("{done} {reason}");
            }
            match status.note() {
                Some(note) => format!("{done}: {note}"),
                None => done,
            }
        }
        FindingOp::Status(status @ (FindingStatus::Open | FindingStatus::Confirmed)) => {
            format!("status {}", status_name(status))
        }
        FindingOp::Title(_) => "title".to_owned(),
        FindingOp::Kind(kind) => format!("kind {}", kind_name(*kind)),
        FindingOp::Severity(Some(severity)) => format!("severity {}", severity_name(*severity)),
        FindingOp::Severity(None) => "severity none".to_owned(),
        FindingOp::Evidence(_) => "evidence added".to_owned(),
    }
}

/// An op on a finding since it was filed (`Activity`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityData {
    /// Who.
    pub by: AuthorData,
    /// When (milliseconds since the Unix epoch).
    pub millis: u64,
    /// What, in a few words (`status confirmed`, `rejected false_premise`,
    /// `closed fixed: <note>`, `title`, `kind vulnerability`, `severity
    /// high`, `evidence added`).
    pub what: String,
    /// Whether it counts (a title, kind or severity by anyone but its
    /// author does not).
    pub counts: bool,
}

impl ActivityData {
    fn of(activity: &Activity) -> Self {
        Self {
            by: AuthorData::of(&activity.by),
            millis: millis(activity.time),
            what: what(&activity.op),
            counts: activity.counts,
        }
    }
}

/// A finding (`Finding`), with what its thread says of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingData {
    /// Its id.
    pub id: String,
    /// Its thread's id.
    pub thread: String,
    /// Where it is: its thread's anchor.
    pub anchor: AnchorData,
    /// The anchor's text when filed.
    pub quote: String,
    /// Who filed it.
    pub author: AuthorData,
    /// When (milliseconds since the Unix epoch).
    pub millis: u64,
    /// What it claims: `claim`, `structure`, `vulnerability`.
    pub kind: String,
    /// Its title.
    pub title: String,
    /// How bad: `info`, `low`, `medium`, `high`, `critical`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Where it stands: `open`, `confirmed`, `rejected`, `closed`.
    pub status: String,
    /// Why it was rejected, or how it was closed (none for a status set
    /// before statuses had reasons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The rejection's or closing's note, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who set its status, if anyone did since it was filed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_by: Option<AuthorData>,
    /// What it rests on: as filed, then each addition.
    pub evidence: Vec<EvidenceData>,
    /// What it says: its thread's first post, made with it (none if it
    /// was filed without a body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// How many comments its thread has: its posts besides the body, not
    /// deleted.
    pub comments: usize,
    /// Every op since it was filed, in order.
    pub activity: Vec<ActivityData>,
}

impl FindingData {
    /// `finding` as sent, with its thread `thread`.
    pub fn of(finding: &Finding, thread: &Thread) -> Self {
        let body = thread
            .posts
            .first()
            .filter(|post| post.id.change == thread.id.change);
        let comments = thread
            .posts
            .iter()
            .skip(usize::from(body.is_some()))
            .filter(|post| post.deleted.is_none())
            .count();
        Self {
            id: id_text(finding.id),
            thread: id_text(finding.thread),
            anchor: AnchorData::of(&thread.anchor),
            quote: thread.quote.clone(),
            author: AuthorData::of(&finding.author),
            millis: millis(finding.time),
            kind: kind_name(finding.kind).to_owned(),
            title: finding.title.clone(),
            severity: finding.severity.map(|s| severity_name(s).to_owned()),
            status: status_name(&finding.status).to_owned(),
            reason: reason_name(&finding.status).map(str::to_owned),
            note: finding.status.note().map(str::to_owned),
            status_by: finding.status_by.as_ref().map(AuthorData::of),
            evidence: evidence_data(&finding.evidence),
            body: body.map(|post| post.body.clone()),
            comments,
            activity: finding.activity.iter().map(ActivityData::of).collect(),
        }
    }
}

/// `findings.list`'s parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListFindings {
    /// Only those of this status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Only those of this kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// `findings.create`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFinding {
    /// Where it is (not a suggestion).
    pub anchor: AnchorData,
    /// The anchor's text now.
    #[serde(default)]
    pub quote: String,
    /// What it claims.
    pub kind: String,
    /// Its title.
    pub title: String,
    /// How bad, if a vulnerability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// What it says (Markdown): its thread's first post, if not empty.
    #[serde(default)]
    pub body: String,
    /// Who the body mentions.
    #[serde(default)]
    pub mentions: Vec<MentionData>,
    /// What it rests on (quoted by the server where not quoted).
    #[serde(default)]
    pub evidence: Vec<EvidenceData>,
}

/// `findings.status`'s parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetStatus {
    /// The finding.
    pub id: String,
    /// Its status now.
    pub status: String,
    /// Why it is rejected, or how it is closed (given with those alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A rejection's or closing's note, in words.
    #[serde(default)]
    pub note: String,
}

/// `findings.update`'s parameters: what is given changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFinding {
    /// The finding.
    pub id: String,
    /// Its title now (its author's only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Its kind now (its author's only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Its severity now (its author's only); given as `null`, none.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub severity: Option<Option<String>>,
    /// Evidence added (quoted by the server where not quoted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceData>,
}

/// A field given, `null` included.
fn given<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// The change label of `op` written alone (as the session labels it).
const fn op_label(op: &FindingOp) -> &'static str {
    match op {
        FindingOp::Title(_) => "Retitle finding",
        FindingOp::Kind(_) => "Change finding's kind",
        FindingOp::Severity(_) => "Change finding's severity",
        FindingOp::Evidence(_) => "Add evidence to finding",
        FindingOp::Status(status) => status_label(status),
        FindingOp::Open(_) => "File finding",
    }
}

/// The change label of setting `status` (as the session labels it).
const fn status_label(status: &FindingStatus) -> &'static str {
    match status {
        FindingStatus::Open => "Reopen finding",
        FindingStatus::Confirmed => "Confirm finding",
        FindingStatus::Rejected { .. } => "Reject finding",
        FindingStatus::Closed { .. } => "Close finding",
    }
}

/// The answer to `findings.*` method `method` with `params`, for `owner`
/// (a connection, a thread in process) writing as `origin` (signed by
/// agent `by` if given).
///
/// # Errors
///
/// Bad parameters, no such method; the session refuses (as its fault).
pub fn answer(
    host: &Host,
    owner: Owner,
    origin: &Origin,
    by: Option<PublicKey>,
    method: &str,
    params: Json,
) -> Result<Json, Fault> {
    let session = host.session();
    match method {
        method::LIST => {
            let list: ListFindings = read(params)?;
            let status = list.status.as_deref().map(status_named).transpose()?;
            let kind = list.kind.as_deref().map(kind_of).transpose()?;
            listed(&session, |finding| {
                status.is_none_or(|status| status == status_name(&finding.status))
                    && kind.is_none_or(|kind| kind == finding.kind)
            })
        }
        method::AT => {
            let at = read::<At>(params)?.address;
            let threads: HashSet<OpId> = session.threads_at(at).iter().map(|t| t.id).collect();
            listed(&session, |finding| threads.contains(&finding.thread))
        }
        method::OF => {
            let entry = read::<Of>(params)?.entry;
            let threads: HashSet<OpId> = session.threads_of(entry).iter().map(|t| t.id).collect();
            listed(&session, |finding| threads.contains(&finding.thread))
        }
        method::GET => {
            let id = parse_id(&read::<ById>(params)?.id)?;
            let found = session.finding(id).and_then(|finding| {
                session
                    .thread(finding.thread)
                    .map(|thread| FindingData::of(&finding, &thread))
            });
            json(&found)
        }
        method::CREATE => create(host, owner, origin, by, read(params)?),
        method::STATUS => {
            let set: SetStatus = read(params)?;
            let id = parse_id(&set.id)?;
            let status = status_of(&set.status, set.reason.as_deref(), set.note)?;
            host.converse(owner, origin, by, status_label(&status), |session| {
                session
                    .set_finding_status(id, status)
                    .map_err(|e| refused(&e))
            })?;
            found(host, id)
        }
        method::UPDATE => update(host, owner, origin, by, read(params)?),
        method::RECHECK => {
            let id = parse_id(&read::<ById>(params)?.id)?;
            let finding = session.finding(id).ok_or_else(|| none_such("finding"))?;
            let rechecked: Vec<RecheckedData> = session
                .recheck(&finding.evidence, Some(QUOTING))
                .iter()
                .map(RecheckedData::of)
                .collect();
            json(&rechecked)
        }
        _ => Err(Fault::new(
            FaultKind::Protocol,
            format!("no method {method:?}"),
        )),
    }
}

/// Files `create` for `owner` as `origin` (signed by agent `by` if
/// given), its evidence quoted; the finding as sent.
fn create(
    host: &Host,
    owner: Owner,
    origin: &Origin,
    by: Option<PublicKey>,
    create: CreateFinding,
) -> Result<Json, Fault> {
    let session = host.session();
    let me = session.identity();
    let mut evidence = evidence(&create.evidence);
    session.quote_evidence(&mut evidence, Some(QUOTING));
    let new = NewFinding {
        anchor: create.anchor.anchor(&session)?,
        quote: create.quote,
        kind: kind_of(&create.kind)?,
        title: create.title,
        severity: create.severity.as_deref().map(severity_of).transpose()?,
        body: create.body,
        mentions: create
            .mentions
            .iter()
            .map(|mention| mention.mention(me))
            .collect::<Result<_, _>>()?,
        evidence,
    };
    let id = host.converse(owner, origin, by, "File finding", |session| {
        session.file_finding(new).map_err(|e| refused(&e))
    })?;
    found(host, id)
}

/// Writes what `update` changes of its finding, in one change, for
/// `owner` as `origin` (signed by agent `by` if given); the finding as
/// sent.
fn update(
    host: &Host,
    owner: Owner,
    origin: &Origin,
    by: Option<PublicKey>,
    update: UpdateFinding,
) -> Result<Json, Fault> {
    let id = parse_id(&update.id)?;
    let mut ops = Vec::new();
    if let Some(title) = update.title {
        ops.push(FindingOp::Title(title));
    }
    if let Some(kind) = update.kind.as_deref() {
        ops.push(FindingOp::Kind(kind_of(kind)?));
    }
    if let Some(severity) = update.severity {
        ops.push(FindingOp::Severity(
            severity.as_deref().map(severity_of).transpose()?,
        ));
    }
    if !update.evidence.is_empty() {
        let mut evidence = evidence(&update.evidence);
        host.session().quote_evidence(&mut evidence, Some(QUOTING));
        ops.push(FindingOp::Evidence(evidence));
    }
    let label = match ops.as_slice() {
        [] => return found(host, id),
        [only] => op_label(only),
        _ => "Change finding",
    };
    host.converse(owner, origin, by, label, |session| {
        ops.into_iter()
            .try_for_each(|op| session.change_finding(id, op).map_err(|e| refused(&e)))
    })?;
    found(host, id)
}

/// The findings of `session` that `keep` keeps, in the order filed, as
/// sent.
fn listed(session: &Session, keep: impl Fn(&Finding) -> bool) -> Result<Json, Fault> {
    let threads: HashMap<OpId, Thread> = session
        .threads()
        .into_iter()
        .map(|thread| (thread.id, thread))
        .collect();
    let found: Vec<FindingData> = session
        .findings()
        .iter()
        .filter(|finding| keep(finding))
        .filter_map(|finding| {
            threads
                .get(&finding.thread)
                .map(|thread| FindingData::of(finding, thread))
        })
        .collect();
    json(&found)
}

/// Finding `id` as sent.
fn found(host: &Host, id: OpId) -> Result<Json, Fault> {
    let session = host.session();
    let finding = session.finding(id).ok_or_else(|| none_such("finding"))?;
    let thread = session
        .thread(finding.thread)
        .ok_or_else(|| none_such("finding's thread"))?;
    json(&FindingData::of(&finding, &thread))
}

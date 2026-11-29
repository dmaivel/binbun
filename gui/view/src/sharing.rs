//! A shared project's own work as the window shows it
//! (`collab-sync-v2.md` §4.5, §5.1, §14.6), without the network:
//!
//! - **Edits off** ([`EditsOff`]): while the window joins a share (until
//!   the share's own project is open and its journal is the share's), and
//!   while view-only in the session, every edit command is off and the
//!   window says why ([`EditsOff::text`]).
//! - **Not yet shared** ([`pending_text`]): this install's changes on the
//!   share's chains made while no link was a reader's, shown on top of the
//!   admitted state until the share judges them.
//! - **Not in this project** ([`local_rows`]): what the share refused and
//!   what was kept apart, with its values: copied out as text
//!   ([`copy_text`]), or brought in again where the role allows
//!   ([`may_bring`], [`brought`]).
//! - **Bring** ([`bring_rows`], [`bring_text`]): values of a private
//!   project of the same binary, chosen, brought into the share as one new
//!   change of this install's; only this author's chosen at first, others'
//!   and agents' named as such.
//! - **Flush** ([`Flushed`], [`flush_text`]): on leaving or stopping, who
//!   said they hold this window's changes, who had not after the wait, who
//!   went first.
//! - **The history a share lists** ([`Listed`], [`listed_text`],
//!   [`listing_text`]): sharing a project anew, each chain of its history
//!   share's first record would list, whose and how long; only those
//!   left chosen are listed.
//! - **The slice joined** ([`reopen_as`]): a file open as another slice
//!   than the one the owner's signed chain names is opened again as that
//!   one; the slice a ticket names, unsigned, decides nothing.
//! - **The share's popover**: its people, the owner's own row first, then
//!   the people by name, then the agents by name, in the session or away
//!   ([`people_list`], each one's line [`person_meta`]); who can join
//!   beside the members ([`Admission`], [`admission_answer`]); what its
//!   fold of settings is called and says ([`more_title`],
//!   [`sends_summary`], [`history_label`]); a request to join's toast
//!   ([`request_title`], [`request_meta`], [`compare_text`]).

use binbun_session::journal::{Bringable, ChainId, LocalEdit, PublicKey, Refused};

use crate::collab::{
    Role, Trust, admits_unasked, key_text, shown_name, shown_value, subject, value_is_code,
    value_text,
};
use crate::talk::Names;

/// Why the window takes no edits now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditsOff {
    /// It is joining a share: there is no share's project to edit yet.
    Joining,
    /// It is view-only in the session, and why.
    ViewOnly(String),
}

impl EditsOff {
    /// Why edits are off, if they are: joining first (nothing typed then
    /// may land in another project), else view-only.
    pub fn of(joining: bool, view_only: Option<String>) -> Option<Self> {
        if joining {
            Some(Self::Joining)
        } else {
            view_only.map(Self::ViewOnly)
        }
    }

    /// What an edit tried meanwhile is told.
    pub fn text(&self) -> String {
        match self {
            Self::Joining => {
                "Joining the share: edits are off until its project is open".to_owned()
            }
            Self::ViewOnly(why) => format!("View-only in this session ({why}): edits are refused"),
        }
    }
}

/// The status line of `count` changes not yet shared ("3 edits not yet
/// shared"), none for none.
pub fn pending_text(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 edit not yet shared".to_owned()),
        n => Some(format!("{n} edits not yet shared")),
    }
}

/// One value of a local edit as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueRow {
    /// What it is about.
    pub what: String,
    /// Its address, if it has one (a click goes there).
    pub address: Option<u64>,
    /// The value, on one line ([`shown_value`]).
    pub value: String,
    /// Whether the value is code ([`value_is_code`]).
    pub code: bool,
}

/// A local edit as listed: what it is about, its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRow {
    /// What it is about by name (its one value's subject), else what it
    /// did (its label).
    pub title: String,
    /// Where it goes, if at an address.
    pub address: Option<u64>,
    /// Its values.
    pub values: Vec<ValueRow>,
}

/// `edits` as listed, in order, `names` naming what they are about
/// ([`subject`]): `Comment at checked_add` and its text; an edit of
/// several values by its label.
pub fn local_rows(edits: &[LocalEdit], names: &Names<'_>) -> Vec<LocalRow> {
    edits
        .iter()
        .map(|edit| {
            let values: Vec<ValueRow> = edit
                .values
                .iter()
                .map(|(key, value)| {
                    let subject = subject(key, None, names);
                    ValueRow {
                        what: subject.title,
                        address: subject.address,
                        value: shown_value(value),
                        code: value_is_code(value),
                    }
                })
                .collect();
            let title = match values.as_slice() {
                [one] => one.what.clone(),
                _ => shown_name(&edit.label),
            };
            LocalRow {
                title,
                address: values.iter().find_map(|v| v.address),
                values,
            }
        })
        .collect()
}

/// `edit` as text to copy out: what it did, then each value on a line,
/// by what it is about and its address.
pub fn copy_text(edit: &LocalEdit) -> String {
    let mut text = edit.label.clone();
    for (key, value) in &edit.values {
        text.push('\n');
        text.push_str(&key_text(key).0);
        text.push_str(": ");
        text.push_str(&value_text(value));
    }
    text
}

/// A change refused, as its row says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedRow {
    /// Why, as a sentence starts.
    pub title: String,
    /// Its meta line's parts: whose (`who` naming them, else `Someone`),
    /// which change (its chain's first eight digits and its number).
    pub meta: Vec<String>,
}

/// `refused` as its row says it, `who` naming its author, and anyone its
/// reason names by their key (the checks write an author's key whole);
/// a change of this person's (`me`) refused for their role said as a
/// sentence about them.
pub fn refused_row(
    refused: &Refused,
    who: &dyn Fn(PublicKey) -> String,
    me: Option<PublicKey>,
) -> RefusedRow {
    let why =
        own_role(&refused.why, me).unwrap_or_else(|| shown_name(&named_keys(&refused.why, who)));
    let mut chars = why.chars();
    let title = chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default();
    let by = refused.author.map_or_else(|| "Someone".to_owned(), who);
    let change = refused.change.map(|id| {
        let chain = id.chain.to_string();
        format!("Change {}:{}", chain.get(..8).unwrap_or(&chain), id.seq)
    });
    RefusedRow {
        title,
        meta: [by].into_iter().chain(change).collect(),
    }
}

/// What a refusal of `me`'s change for their role says to them: "You
/// wrote this as a viewer; a viewer's changes are not taken", if `why` is
/// one (the checks write "its author KEY writes it as a ROLE").
fn own_role(why: &str, me: Option<PublicKey>) -> Option<String> {
    let me = me?;
    let (_, rest) = why.split_once(&format!("its author {me} writes it as a "))?;
    let role: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
    (!role.is_empty())
        .then(|| format!("You wrote this as a {role}; a {role}'s changes are not taken"))
}

/// `text` with each key written in it (64 hexadecimal digits) named by
/// `who`; other digits left as they are.
fn named_keys(text: &str, who: &dyn Fn(PublicKey) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_hexdigit()) {
        let (before, from) = rest.split_at(start);
        out.push_str(before);
        let len = from
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(from.len());
        let (run, after) = from.split_at(len);
        match key_of(run) {
            Some(key) => out.push_str(&who(key)),
            None => out.push_str(run),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The key `hex` writes, if it is one: 64 hexadecimal digits.
fn key_of(hex: &str) -> Option<PublicKey> {
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(PublicKey(bytes))
}

/// Whether a share's project may bring values in, with role `role` in the
/// session (`live`: in one now). Not in one, it may: what it brings is
/// pending, judged when it next links. In one, only a role that edits may.
pub fn may_bring(role: Option<Role>, live: bool) -> bool {
    if !live {
        return true;
    }
    matches!(role, Some(Role::Owner | Role::Editor | Role::Agent))
}

/// The values of `edits` (kept apart) to bring into the share again, as
/// [`binbun_session::Session::bring`] takes them, each by its author.
pub fn brought(edits: &[LocalEdit]) -> Vec<Bringable> {
    edits
        .iter()
        .flat_map(|edit| {
            edit.values.iter().map(|(key, value)| Bringable {
                key: key.clone(),
                value: value.clone(),
                writer: edit.author,
                origin: edit.origin.clone(),
            })
        })
        .collect()
}

/// A value of a private project offered to bring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BringRow {
    /// The value as listed.
    pub row: ValueRow,
    /// Whether this install's key wrote it (else another author's or an
    /// agent's, named as such).
    pub mine: bool,
    /// Whether it is chosen at first: only this author's.
    pub chosen: bool,
}

/// `values` (a private project's, [`binbun_session::project::Project::bringable`])
/// as offered to bring, `me` this install's key.
pub fn bring_rows(values: &[Bringable], me: PublicKey) -> Vec<BringRow> {
    values
        .iter()
        .map(|brought| {
            let (what, address) = key_text(&brought.key);
            let mine = brought.writer == me;
            BringRow {
                row: ValueRow {
                    what,
                    address,
                    value: shown_value(&brought.value),
                    code: value_is_code(&brought.value),
                },
                mine,
                chosen: mine,
            }
        })
        .collect()
}

/// What Bring says before it is made: how much, and where it goes.
pub fn bring_text(count: usize, into: &str) -> String {
    let values = if count == 1 { "value" } else { "values" };
    format!("Bring {count} {values} into {into} as one change of yours")
}

/// A chain of the project's own history that sharing it anew could list
/// in the share's first record (`collab-sync-v2.md` §14.6): the owner
/// sees each and lists only those left chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The chain.
    pub chain: ChainId,
    /// Its author.
    pub author: PublicKey,
    /// The name of this install's agent that wrote it, if one did.
    pub agent: Option<String>,
    /// Whether this install (itself, or an agent of it) wrote it.
    pub mine: bool,
    /// How many of its changes would be listed.
    pub changes: u64,
    /// Whether it is listed unless the owner leaves it out: this install's
    /// own chains and its agents', the longest few.
    pub chosen: bool,
}

/// What Share says of `listed`: whose it is (`name`: another author's
/// name as known) and how many changes would go: "Yours, 12 changes",
/// "Your agent Claude's, 3 changes", "Ann's, 1 change"; each name
/// escaped ([`shown_name`]).
pub fn listed_text(listed: &Listed, name: &str) -> String {
    let whose = match (&listed.agent, listed.mine) {
        (Some(agent), _) => format!("Your agent {}'s", shown_name(agent)),
        (None, true) => "Yours".to_owned(),
        (None, false) => format!("{}'s", shown_name(name)),
    };
    let changes = if listed.changes == 1 {
        "change"
    } else {
        "changes"
    };
    format!("{whose}, {} {changes}", listed.changes)
}

/// What Share says of the history it lists: `chosen` of `chains` go to
/// those who join; the others stay in this project only, kept apart.
pub fn listing_text(chosen: usize, chains: usize) -> String {
    let left = chains.saturating_sub(chosen);
    let go = match (chosen, chains) {
        (0, _) => "None of this project's history goes to those who join".to_owned(),
        (c, n) if c == n => "All of this project's history goes to those who join".to_owned(),
        (c, n) => format!("{c} of the {n} chains of this project's history go to those who join"),
    };
    if left == 0 {
        format!("{go}.")
    } else {
        format!("{go}; what is left out stays in this project only, kept apart.")
    }
}

/// What a flush on leaving came to, each member by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flushed {
    /// Those who said they hold this window's changes.
    pub acknowledged: Vec<String>,
    /// Those still linked who had not said so when the wait ran out.
    pub unacknowledged: Vec<String>,
    /// Those whose link went before they said so.
    pub disconnected: Vec<String>,
}

/// What the status bar says of `flushed` after the window stopped sharing
/// (`hosting`) or left, the wait `seconds` long.
pub fn flush_text(flushed: &Flushed, hosting: bool, seconds: u64) -> String {
    let done = if hosting {
        "Stopped sharing"
    } else {
        "Left the share"
    };
    let Flushed {
        acknowledged,
        unacknowledged,
        disconnected,
    } = flushed;
    if acknowledged.is_empty() && unacknowledged.is_empty() && disconnected.is_empty() {
        return format!("{done}: no one was linked to take your changes");
    }
    let mut parts = Vec::new();
    if !acknowledged.is_empty() {
        parts.push(format!(
            "{} said they hold your changes",
            acknowledged.join(", ")
        ));
    }
    if !unacknowledged.is_empty() {
        parts.push(format!(
            "{} had not said so after {seconds} s",
            unacknowledged.join(", ")
        ));
    }
    if !disconnected.is_empty() {
        parts.push(format!(
            "{} disconnected before saying so",
            disconnected.join(", ")
        ));
    }
    format!("{done}: {}", parts.join("; "))
}

/// Whether a join opens the file open again, and as which slice:
/// decided by the slice the owner's signed membership chain names
/// (`signed`: once a visit verified it, `None` before; within it, `None`
/// for a file of no slice), never by the slice a ticket names, which is
/// unsigned and not asked for here. `None`: it joins as it is open (open
/// as the signed slice, `open`, in the share's own project, `in_share`),
/// or nothing is verified yet; `Some(arch)`: opened again as `arch` in the
/// share's project.
pub fn reopen_as(
    open: Option<&str>,
    in_share: bool,
    signed: Option<Option<&str>>,
) -> Option<Option<String>> {
    let signed = signed?;
    (!in_share || open != signed).then(|| signed.map(str::to_owned))
}

/// Who may join a share beside its members (who join with the ticket,
/// asked about by no one).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Admission {
    /// The members alone: anyone else asking is turned away unasked.
    Members,
    /// Anyone holding the ticket asks, and the owner admits each one.
    #[default]
    Asks,
}

impl Admission {
    /// The choices, as the popover lists them.
    pub const ALL: [Self; 2] = [Self::Members, Self::Asks];

    /// Its row's title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Members => "Members only",
            Self::Asks => "Anyone with the ticket asks",
        }
    }

    /// Its row's description.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Members => "Added by card; nobody else is asked about",
            Self::Asks => "You admit each one",
        }
    }
}

/// What becomes of a request to join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Admitted at once, as an editor (one admitted before).
    Admit,
    /// Its toast asks the owner.
    Ask,
    /// Turned away unasked.
    Deny,
}

/// What becomes of a request from one judged `trust` under `admission`,
/// `known` whether those admitted before come in without asking: members
/// only, every request is turned away (members never ask); else one
/// admitted before under the same name comes in if `known`, and every
/// other is asked about, an impostor always.
pub fn admission_answer(admission: Admission, trust: &Trust, known: bool) -> Answer {
    match admission {
        Admission::Members => Answer::Deny,
        Admission::Asks if admits_unasked(trust, known) => Answer::Admit,
        Admission::Asks => Answer::Ask,
    }
}

/// What the owner is told of `name` turned away unasked (members only).
pub fn turned_away_text(name: &str) -> String {
    format!(
        "{} asked to join and was turned away: members only",
        shown_name(name)
    )
}

/// One of the people the share's popover lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeopleEntry {
    /// Their key.
    pub key: PublicKey,
    /// Their role (none while joining).
    pub role: Option<Role>,
    /// In the session now.
    pub online: bool,
    /// This window's own row.
    pub me: bool,
}

/// The share's people as its popover lists them, each once: this
/// window's own row first (`me`, its key and role), then the people, then
/// the agents (an agent's role, or `whom` says so), each group by name
/// (`whom`: a key's name and whether it is an agent's), in the session
/// or not: those in it (`online`, each with its role, a member's if the
/// session has none yet) and the members not in it (`members`).
pub fn people_list(
    me: Option<(PublicKey, Option<Role>)>,
    online: &[(PublicKey, Option<Role>)],
    members: &[(PublicKey, Role)],
    whom: impl Fn(PublicKey) -> (String, bool),
) -> Vec<PeopleEntry> {
    let member_role = |key: PublicKey| {
        members
            .iter()
            .find(|&&(k, _)| k == key)
            .map(|&(_, role)| role)
    };
    let mine = me.map(|(key, _)| key);
    let mut list: Vec<PeopleEntry> = Vec::new();
    for &(key, role) in online {
        if Some(key) != mine && list.iter().all(|e| e.key != key) {
            list.push(PeopleEntry {
                key,
                role: role.or_else(|| member_role(key)),
                online: true,
                me: false,
            });
        }
    }
    for &(key, role) in members {
        if Some(key) != mine && list.iter().all(|e| e.key != key) {
            list.push(PeopleEntry {
                key,
                role: Some(role),
                online: false,
                me: false,
            });
        }
    }
    list.sort_by_cached_key(|entry| {
        let (name, agent) = whom(entry.key);
        (
            agent || entry.role == Some(Role::Agent),
            name.to_lowercase(),
            entry.key.0,
        )
    });
    me.map(|(key, role)| PeopleEntry {
        key,
        role: role.or_else(|| member_role(key)),
        online: true,
        me: true,
    })
    .into_iter()
    .chain(list)
    .collect()
}

/// Where one of the share's people is, for their row's second line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence<'a> {
    /// In the session: the function (or address) their cursor is in, and
    /// whether they follow this window.
    Here {
        /// Their place, if their cursor is known.
        place: Option<&'a str>,
        /// They follow this window.
        follows_me: bool,
    },
    /// Asking to join, not admitted yet.
    Joining,
    /// A member not in the session.
    Away,
    /// Before sharing: a card to add once it starts.
    Queued,
}

/// A person's row's second line, its parts apart by `·`: `checked_add ·
/// following you`, `agent · loop_sum`, `agent · offline`, `joining`.
pub fn person_meta(agent: bool, presence: Presence<'_>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if agent {
        parts.push("agent");
    }
    match presence {
        Presence::Here { place, follows_me } => {
            parts.extend(place);
            if follows_me {
                parts.push("following you");
            }
            if parts.is_empty() {
                parts.push("in the session");
            }
        }
        Presence::Joining => parts.push("joining"),
        Presence::Away => parts.push("offline"),
        Presence::Queued => parts.push("added when sharing starts"),
    }
    parts.join(" \u{b7} ")
}

/// The title of the popover's fold of settings: before sharing the name,
/// the reach, the files sent and (sharing a project anew, `history`) the
/// history; while sharing, only the files sent can change.
pub const fn more_title(sharing: bool, history: bool) -> &'static str {
    match (sharing, history) {
        (true, _) => "Files sent",
        (false, true) => "Name, reach, files sent, history",
        (false, false) => "Name, reach, files sent",
    }
}

/// What the fold says while folded: the reach (before sharing) and the
/// files sent: `LAN only · no files`, `the binary and debug file`.
pub fn sends_summary(reach: Option<&str>, binary: bool, debug: bool) -> String {
    let files = match (binary, debug) {
        (false, false) => "no files",
        (true, false) => "the binary",
        (false, true) => "the debug file",
        (true, true) => "the binary and debug file",
    };
    reach
        .into_iter()
        .chain([files])
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

/// The history dropdown's label: how many of the changes of `chains`
/// (each chosen or not) go: `All 67 changes`, `12 of 67 changes`, `None`.
pub fn history_label(chains: &[(Listed, bool)]) -> String {
    let total: u64 = chains.iter().map(|(chain, _)| chain.changes).sum();
    let chosen: u64 = chains
        .iter()
        .filter(|(_, on)| *on)
        .map(|(chain, _)| chain.changes)
        .sum();
    let changes = if total == 1 { "change" } else { "changes" };
    if chains.iter().all(|(_, on)| !*on) {
        "None".to_owned()
    } else if chains.iter().all(|(_, on)| *on) {
        format!("All {total} {changes}")
    } else {
        format!("{chosen} of {total} {changes}")
    }
}

/// A request to join's toast's title: `bob asks to join`.
pub fn request_title(name: &str) -> String {
    format!("{} asks to join", shown_name(name))
}

/// A request to join's toast's meta line, its parts apart by `·`: how far
/// the joiner is trusted, their link (`link`, as [`crate::collab::link_text`]
/// says it) and their binbun (`version`): `New key · via loopback 2.9 ms ·
/// binbun 0.1.0`; and whether it warns (one who may be an impostor).
pub fn request_meta(trust: &Trust, link: &str, version: &str) -> (String, bool) {
    let (said, warns) = match trust {
        Trust::Known { was: None } => ("Admitted before".to_owned(), false),
        Trust::Known { was: Some(was) } => {
            (format!("Admitted before as {}", shown_name(was)), false)
        }
        Trust::New => ("New key".to_owned(), false),
        Trust::Impostor { like } => (
            format!("Not the {} you know: a new key", shown_name(like)),
            true,
        ),
    };
    (format!("{said} \u{b7} via {link} \u{b7} {version}"), warns)
}

/// What the toast asks of the fingerprint beside it: `compare it with
/// bob`.
pub fn compare_text(name: &str) -> String {
    format!("compare it with {}", shown_name(name))
}

#[cfg(test)]
mod tests {
    use binbun_session::journal::{
        ChainId, ChangeId, Key, LocalEdit, Origin, PublicKey, Refused, Value,
    };

    use super::{
        Admission, Answer, EditsOff, Flushed, Listed, PeopleEntry, Presence, admission_answer,
        brought, compare_text, copy_text, flush_text, history_label, listed_text, listing_text,
        local_rows, may_bring, more_title, pending_text, people_list, person_meta, refused_row,
        reopen_as, request_meta, request_title, sends_summary, turned_away_text,
    };
    use crate::collab::{Role, Trust};
    use crate::commands::{self, Command, Facts};
    use crate::talk::Names;

    /// A ticket naming `arm64` while `x86_64` is open in the share's
    /// project: its word alone (nothing verified yet) opens nothing again;
    /// a signed `x86_64` joins as open; a signed `arm64` opens it again.
    #[test]
    fn only_a_signed_slice_opens_the_file_again_never_a_tickets() {
        assert_eq!(reopen_as(Some("x86_64"), true, None), None);
        assert_eq!(reopen_as(Some("x86_64"), true, Some(Some("x86_64"))), None);
        assert_eq!(
            reopen_as(Some("x86_64"), true, Some(Some("arm64"))),
            Some(Some("arm64".to_owned()))
        );
        // Open in another project: opened again in the share's, as the
        // signed slice.
        assert_eq!(
            reopen_as(Some("x86_64"), false, Some(Some("x86_64"))),
            Some(Some("x86_64".to_owned()))
        );
        // A file of no slice, in the share's project: joins.
        assert_eq!(reopen_as(None, true, Some(None)), None);
    }

    /// Share names whose each chain is and how much of it goes, a peer's
    /// or agent's name escaped, and says what is left out stays here.
    #[test]
    fn the_history_a_share_lists_is_named_by_author_and_length() {
        let chain = |agent: Option<&str>, mine: bool, changes: u64| Listed {
            chain: ChainId([1; 16]),
            author: PublicKey([2; 32]),
            agent: agent.map(str::to_owned),
            mine,
            changes,
            chosen: mine,
        };
        assert_eq!(
            listed_text(&chain(None, true, 12), "You"),
            "Yours, 12 changes"
        );
        assert_eq!(
            listed_text(&chain(Some("Claude\u{202e}"), true, 1), "x"),
            "Your agent Claude\\u{202e}'s, 1 change"
        );
        assert_eq!(
            listed_text(&chain(None, false, 3), "Ann\n"),
            "Ann\\u{a}'s, 3 changes"
        );
        assert_eq!(
            listing_text(2, 2),
            "All of this project's history goes to those who join."
        );
        assert!(listing_text(1, 3).starts_with("1 of the 3 chains"));
        assert!(listing_text(0, 3).ends_with("stays in this project only, kept apart."));
    }

    fn edit(author: PublicKey, values: Vec<(Key, Value)>) -> LocalEdit {
        LocalEdit {
            change: ChangeId {
                chain: ChainId([1; 16]),
                seq: 3,
            },
            author,
            label: "Rename".to_owned(),
            origin: Origin::User,
            values,
        }
    }

    /// While joining, every edit is off whatever the role, and the window
    /// says it is joining (not view-only); once joined, a view-only
    /// session says why; else edits are on.
    #[test]
    fn the_joining_window_takes_no_edits() {
        let off = EditsOff::of(true, Some("another build".to_owned()));
        assert_eq!(off, Some(EditsOff::Joining));
        let facts = Facts {
            open: true,
            view_only: off.is_some(),
            ..Facts::default()
        };
        for command in [Command::Rename, Command::Comment, Command::Undo] {
            assert!(commands::edits(command));
            assert!(!commands::state(command, &facts).enabled, "{command:?}");
        }
        assert!(off.unwrap().text().starts_with("Joining the share"));
        let view_only = EditsOff::of(false, Some("another build".to_owned())).unwrap();
        assert_eq!(view_only, EditsOff::ViewOnly("another build".to_owned()));
        assert!(view_only.text().contains("another build"));
        assert_eq!(EditsOff::of(false, None), None);
    }

    /// The list of what is not in this project shows each refused edit by
    /// what it is about, by name, and its values unquoted (a comment's
    /// line break shown as its code point); copying one gives its values
    /// as text; bringing them again takes each value by its author, and
    /// only a role that edits may while in the session.
    #[test]
    fn what_is_not_in_this_project_is_listed_with_its_values() {
        let me = PublicKey([5; 32]);
        let refused = edit(
            me,
            vec![
                (
                    Key::FunctionName(0x1000),
                    Value::Text(Some("parse".to_owned())),
                ),
                (Key::Comment(0x1004), Value::Text(None)),
            ],
        );
        let engine = |key: &Key| matches!(key, Key::FunctionName(_)).then(|| "sub_1000".to_owned());
        let place = |address: u64| match address - 0x1000 {
            0 => "sub_1000".to_owned(),
            offset => format!("sub_1000+{offset:X}"),
        };
        let names = Names {
            engine: &engine,
            place: &place,
        };
        let rows = local_rows(std::slice::from_ref(&refused), &names);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].title, "Rename");
        assert_eq!(rows[0].address, Some(0x1000));
        let values: Vec<(&str, Option<u64>, &str, bool)> = rows[0]
            .values
            .iter()
            .map(|v| (v.what.as_str(), v.address, v.value.as_str(), v.code))
            .collect();
        assert_eq!(
            values,
            [
                ("Name of sub_1000", Some(0x1000), "parse", true),
                (
                    "Comment at sub_1000+4",
                    Some(0x1004),
                    "nothing (removed)",
                    false
                ),
            ]
        );
        // One value: the row is named by it.
        let comment = edit(
            me,
            vec![(
                Key::Comment(0x1000),
                Value::Text(Some("one caller:\nmain".to_owned())),
            )],
        );
        let rows = local_rows(std::slice::from_ref(&comment), &names);
        assert_eq!(rows[0].title, "Comment at sub_1000");
        assert_eq!(rows[0].values[0].value, "one caller:\\u{a}main");
        assert_eq!(
            copy_text(&refused),
            "Rename\nFunction name at 1000: parse\nComment at 1004: nothing (removed)"
        );
        let again = brought(std::slice::from_ref(&refused));
        assert_eq!(again.len(), 2);
        assert!(
            again
                .iter()
                .all(|b| b.writer == me && b.origin == Origin::User)
        );
        assert_eq!(again[0].value, Value::Text(Some("parse".to_owned())));
        assert!(may_bring(Some(Role::Editor), true));
        assert!(!may_bring(Some(Role::Viewer), true));
        assert!(!may_bring(None, true));
        assert!(may_bring(None, false));
        assert_eq!(pending_text(0), None);
        assert_eq!(pending_text(2).as_deref(), Some("2 edits not yet shared"));
    }

    /// A refused change's row says why as a sentence, whose it is by
    /// name (else someone's) and which change, its reason escaped.
    #[test]
    fn a_refused_change_says_why_whose_and_which() {
        let ann = PublicKey([7; 32]);
        let who = |key: PublicKey| if key == ann { "Ann" } else { "?" }.to_owned();
        let row = refused_row(
            &Refused {
                change: Some(ChangeId {
                    chain: ChainId([0xab; 16]),
                    seq: 12,
                }),
                author: Some(ann),
                why: "signature does not verify\u{202e}".to_owned(),
            },
            &who,
            None,
        );
        assert_eq!(row.title, "Signature does not verify\\u{202e}");
        assert_eq!(row.meta, ["Ann", "Change abababab:12"]);
        let unknown = refused_row(
            &Refused {
                change: None,
                author: None,
                why: String::new(),
            },
            &who,
            None,
        );
        assert_eq!(unknown.title, "");
        assert_eq!(unknown.meta, ["Someone"]);
        // A key in the reason is named, never shown as its digits.
        let as_viewer = Refused {
            change: None,
            author: Some(ann),
            why: format!(
                "Not taken in the share: its author {ann} writes it as a viewer: edits refused"
            ),
        };
        let named = refused_row(&as_viewer, &who, Some(PublicKey([9; 32])));
        assert_eq!(
            named.title,
            "Not taken in the share: its author Ann writes it as a viewer: edits refused"
        );
        // One's own: a sentence about oneself.
        assert_eq!(
            refused_row(&as_viewer, &who, Some(ann)).title,
            "You wrote this as a viewer; a viewer's changes are not taken"
        );
        // Hexadecimal that is no key stays.
        let other = refused_row(
            &Refused {
                change: None,
                author: None,
                why: "bad hash abcdef12".to_owned(),
            },
            &who,
            Some(ann),
        );
        assert_eq!(other.title, "Bad hash abcdef12");
    }

    /// Leaving says who holds this window's changes, who had not said so,
    /// who went first; with no one linked, that no one took them.
    #[test]
    fn the_flush_on_leaving_is_said() {
        let flushed = Flushed {
            acknowledged: vec!["Ann".to_owned(), "Bob".to_owned()],
            unacknowledged: vec!["Cy".to_owned()],
            disconnected: vec!["Dee".to_owned()],
        };
        assert_eq!(
            flush_text(&flushed, false, 5),
            "Left the share: Ann, Bob said they hold your changes; Cy had not said so after \
             5 s; Dee disconnected before saying so"
        );
        let only = Flushed {
            disconnected: vec!["Dee".to_owned()],
            ..Flushed::default()
        };
        assert_eq!(
            flush_text(&only, true, 5),
            "Stopped sharing: Dee disconnected before saying so"
        );
        assert_eq!(
            flush_text(&Flushed::default(), true, 5),
            "Stopped sharing: no one was linked to take your changes"
        );
    }

    /// The owner's own row first, then the people by name (case ignored),
    /// in the session or away, then the agents by name (an agent's role or
    /// an agent connected); a member's role while the session has none for
    /// them; no one twice.
    #[test]
    fn the_people_list_the_owner_first_then_people_then_agents_by_name() {
        let key = |n: u8| PublicKey([n; 32]);
        let (me, alice, bob, codex, claude, cy) = (key(1), key(2), key(3), key(4), key(5), key(6));
        let whom = |k: PublicKey| match k.0[0] {
            1 => ("ketchup".to_owned(), false),
            2 => ("Alice".to_owned(), false),
            3 => ("bob".to_owned(), false),
            4 => ("Codex".to_owned(), false),
            5 => ("Claude".to_owned(), false),
            _ => ("Aardvark".to_owned(), true),
        };
        let members = [
            (me, Role::Owner),
            (claude, Role::Agent),
            (bob, Role::Viewer),
            (alice, Role::Editor),
            (codex, Role::Agent),
        ];
        // Codex came first, bob before Alice; Cy is an agent connected,
        // not a member.
        let online = [
            (codex, Some(Role::Agent)),
            (cy, None),
            (bob, None),
            (alice, Some(Role::Editor)),
        ];
        let list = people_list(Some((me, Some(Role::Owner))), &online, &members, whom);
        let entry = |key, role, online, me| PeopleEntry {
            key,
            role,
            online,
            me,
        };
        assert_eq!(
            list,
            [
                entry(me, Some(Role::Owner), true, true),
                entry(alice, Some(Role::Editor), true, false),
                entry(bob, Some(Role::Viewer), true, false),
                entry(cy, None, true, false),
                entry(claude, Some(Role::Agent), false, false),
                entry(codex, Some(Role::Agent), true, false),
            ]
        );
        // Before sharing: no own key known, the cards to add, away.
        let queued = people_list(None, &[], &[(bob, Role::Viewer)], whom);
        assert_eq!(queued, [entry(bob, Some(Role::Viewer), false, false)]);
        // One asking to join has no role yet.
        let joining = people_list(Some((me, None)), &[(alice, None)], &[], whom);
        assert_eq!(joining.get(1).map(|e| e.role), Some(None));
    }

    /// A person's line says where they are and whether they follow this
    /// window, an agent's starts with `agent`, one away is offline.
    #[test]
    fn a_persons_line_says_where_they_are() {
        let here = |place, follows_me| Presence::Here { place, follows_me };
        assert_eq!(
            person_meta(false, here(Some("checked_add+1B"), true)),
            "checked_add+1B \u{b7} following you"
        );
        assert_eq!(
            person_meta(true, here(Some("loop_sum"), false)),
            "agent \u{b7} loop_sum"
        );
        assert_eq!(person_meta(true, Presence::Away), "agent \u{b7} offline");
        assert_eq!(person_meta(false, here(None, false)), "in the session");
        assert_eq!(person_meta(false, Presence::Joining), "joining");
        assert_eq!(
            person_meta(false, Presence::Queued),
            "added when sharing starts"
        );
    }

    /// Members only turns every request away unasked, one admitted before
    /// too; else one admitted before under the same name comes in when
    /// the owner said so, and everyone else is asked about.
    #[test]
    fn who_can_join_decides_each_request() {
        let known = Trust::Known { was: None };
        let renamed = Trust::Known {
            was: Some("Bobby".to_owned()),
        };
        let impostor = Trust::Impostor {
            like: "Bob".to_owned(),
        };
        for trust in [&known, &renamed, &Trust::New, &impostor] {
            for admit_known in [false, true] {
                assert_eq!(
                    admission_answer(Admission::Members, trust, admit_known),
                    Answer::Deny
                );
            }
        }
        assert_eq!(
            admission_answer(Admission::Asks, &known, true),
            Answer::Admit
        );
        assert_eq!(
            admission_answer(Admission::Asks, &known, false),
            Answer::Ask
        );
        assert_eq!(
            admission_answer(Admission::Asks, &renamed, true),
            Answer::Ask
        );
        assert_eq!(
            admission_answer(Admission::Asks, &Trust::New, true),
            Answer::Ask
        );
        assert_eq!(
            admission_answer(Admission::Asks, &impostor, true),
            Answer::Ask
        );
        assert_eq!(
            turned_away_text("bob\u{202e}"),
            "bob\\u{202e} asked to join and was turned away: members only"
        );
    }

    /// The fold of settings is named by what it holds and says the reach
    /// and the files sent; the history dropdown how many changes go.
    #[test]
    fn the_settings_fold_and_the_history_say_what_goes() {
        assert_eq!(more_title(false, true), "Name, reach, files sent, history");
        assert_eq!(more_title(false, false), "Name, reach, files sent");
        assert_eq!(more_title(true, true), "Files sent");
        assert_eq!(
            sends_summary(Some("LAN only"), false, false),
            "LAN only \u{b7} no files"
        );
        assert_eq!(sends_summary(None, true, true), "the binary and debug file");
        assert_eq!(sends_summary(None, false, true), "the debug file");
        let chain = |changes, on| {
            (
                Listed {
                    chain: ChainId([1; 16]),
                    author: PublicKey([2; 32]),
                    agent: None,
                    mine: true,
                    changes,
                    chosen: on,
                },
                on,
            )
        };
        assert_eq!(
            history_label(&[chain(60, true), chain(7, true)]),
            "All 67 changes"
        );
        assert_eq!(
            history_label(&[chain(60, false), chain(7, true)]),
            "7 of 67 changes"
        );
        assert_eq!(history_label(&[chain(60, false)]), "None");
        assert_eq!(history_label(&[chain(1, true)]), "All 1 change");
    }

    /// A request's toast: who asks, how far they are trusted, their link
    /// and binbun on one line (warning of one who may be an impostor), and
    /// whom to compare the fingerprint with; names escaped.
    #[test]
    fn a_join_requests_toast_says_who_how_and_whom_to_ask() {
        assert_eq!(request_title("bob"), "bob asks to join");
        assert_eq!(
            request_meta(&Trust::New, "loopback 2.9 ms", "binbun 0.1.0"),
            (
                "New key \u{b7} via loopback 2.9 ms \u{b7} binbun 0.1.0".to_owned(),
                false
            )
        );
        assert_eq!(
            request_meta(
                &Trust::Known {
                    was: Some("Bobby".to_owned())
                },
                "relay 31 ms",
                "binbun 0.1.0"
            )
            .0,
            "Admitted before as Bobby \u{b7} via relay 31 ms \u{b7} binbun 0.1.0"
        );
        let (said, warns) = request_meta(
            &Trust::Impostor {
                like: "Bob".to_owned(),
            },
            "direct 0.5 ms",
            "binbun 0.1.0",
        );
        assert!(warns);
        assert!(said.starts_with("Not the Bob you know: a new key"));
        assert_eq!(compare_text("bob\n"), "compare it with bob\\u{a}");
    }
}

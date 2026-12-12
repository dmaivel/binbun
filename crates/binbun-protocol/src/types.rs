//! Values the protocol carries besides writes: the assumptions, the
//! revision, a history entry, a change's edits.

use std::time::{SystemTime, UNIX_EPOCH};

use binbun_session::journal::{ChangeId, HistoryEntry, PublicKey, Skipped};
use binbun_session::{Assumptions, Revision, Session, Stage};
use serde::{Deserialize, Serialize};

use crate::hex;
use crate::talk::{kind_of, value_text};

/// `stage` as `binbun.Stage`'s value (as the wire and Python number the
/// stages).
pub const fn stage_number(stage: Stage) -> u8 {
    match stage {
        Stage::Opening => 0,
        Stage::Image => 1,
        Stage::Analysed => 2,
        Stage::Referenced => 3,
        Stage::Signatures => 4,
        Stage::Callers => 5,
        Stage::Warmed => 6,
    }
}

/// The assumptions a document is decompiled under
/// (`binbun_session::Assumptions`), sent as text: `"all"` (the default),
/// `"none"`, or their names parted by commas (`"canonical,futex"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AssumeData(pub Assumptions);

impl Default for AssumeData {
    fn default() -> Self {
        Self(Assumptions::ALL)
    }
}

impl Serialize for AssumeData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AssumeData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Assumptions::parse(&String::deserialize(deserializer)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// How far a database's state has come (`binbun_session::Revision`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RevisionData {
    /// Analyses before this one.
    pub analysis: u64,
    /// Changes made or taken.
    pub edits: u64,
}

impl From<Revision> for RevisionData {
    fn from(revision: Revision) -> Self {
        Self {
            analysis: revision.analysis,
            edits: revision.edits,
        }
    }
}

/// A change in the history (`binbun_session::HistoryEntry`), as a client
/// shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    /// The change: its chain (hexadecimal) and number there; empty for a
    /// private bookmark's edit undone or made again alone (local: no
    /// change, [`Self::private`]).
    pub id: String,
    /// What it did.
    pub label: String,
    /// Who or what made it: `user`, `script:<name>`, `plugin:<id>`,
    /// `agent`, `undo`, `redo`, `import:<what>`, `accept`.
    pub author: String,
    /// Its author's identity key, hexadecimal.
    pub key: String,
    /// When, in milliseconds since the Unix epoch.
    pub millis: u64,
    /// How many edits it made.
    pub edits: usize,
    /// Of those, the edits of the program (not of conversation nor of
    /// review marks): what a review of changes lists.
    #[serde(default)]
    pub program: usize,
    /// Whether who asks made it: on an agent's connection the agent (its
    /// own key), else this install ([`Self::seen_by`]).
    pub mine: bool,
    /// The keys an undo or redo left alone (changed by someone since),
    /// each as text; empty otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Who made the suggestion it accepted, if it accepted one (`author`
    /// is then `accept`, `key` the person who accepted it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_by: Option<AuthorData>,
    /// Who marked it reviewed, by identity key (hexadecimal).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewed_by: Vec<String>,
}

/// Who made something: an identity key and as whom.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorData {
    /// The identity key, hexadecimal.
    pub key: String,
    /// As whom: `user`, `script:<name>`, `plugin:<id>`, `agent`, ...
    pub author: String,
}

impl HistoryItem {
    /// `entry` as a client shows it, with what an undo or redo skipped.
    pub fn of(entry: &HistoryEntry, skipped: &[Skipped]) -> Self {
        Self {
            id: format!("{}:{}", entry.id.chain, entry.id.seq),
            label: entry.label.clone(),
            author: entry.origin.to_string(),
            key: entry.author.to_string(),
            millis: entry.time.millis(),
            edits: entry.edits,
            program: entry.program,
            mine: entry.mine,
            skipped: skipped
                .iter()
                .map(|skipped| format!("{:?}", skipped.key))
                .collect(),
            suggested_by: entry.suggested_by.as_ref().map(AuthorData::of),
            reviewed_by: Vec::new(),
        }
    }

    /// It, marked reviewed by `by`.
    #[must_use]
    pub fn reviewed(mut self, by: &[PublicKey]) -> Self {
        self.reviewed_by = by.iter().map(ToString::to_string).collect();
        self
    }

    /// It as agent `agent` sees it, if an agent asks: its own when the
    /// agent signed it, never the install's (else as made: the install's
    /// own).
    #[must_use]
    pub fn seen_by(mut self, agent: Option<PublicKey>) -> Self {
        if let Some(agent) = agent {
            self.mine = self.key == agent.to_string();
        }
        self
    }

    /// A private bookmark's edit alone (the GUI's, never sent) undone, or
    /// made again if `redo`, by `key`'s install now: no change, so no id
    /// and no edits; labelled `label`.
    pub fn private(label: &str, redo: bool, key: PublicKey) -> Self {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        Self {
            id: String::new(),
            label: label.to_owned(),
            author: if redo { "redo" } else { "undo" }.to_owned(),
            key: key.to_string(),
            millis,
            edits: 0,
            program: 0,
            mine: true,
            skipped: Vec::new(),
            suggested_by: None,
            reviewed_by: Vec::new(),
        }
    }
}

/// An edit a change made (`edits.change`): its key, the value it showed
/// before for the change's author and the value written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditData {
    /// What it changes (`function_name`, `comment`, `variable_name`,
    /// `type`…).
    pub kind: String,
    /// Its address, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex::option")]
    pub address: Option<u64>,
    /// The key, in full (as the log names it).
    pub key: String,
    /// The value before, as text (none: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// The value written, as text (none: removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// `edits.change`'s result: a change's edits, in order (numbered as
/// `edits.revert` chooses them), and the functions they are in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeData {
    /// Its edits.
    pub edits: Vec<EditData>,
    /// The functions its edits are in, by entry.
    #[serde(with = "hex::list")]
    pub functions: Vec<u64>,
}

impl ChangeData {
    /// Change `id` of `session` (empty if no such change is known).
    pub fn of(session: &Session, id: ChangeId) -> Self {
        let edits = session
            .edits_of(id)
            .iter()
            .map(|(key, written, prior)| {
                let (kind, address) = kind_of(key);
                EditData {
                    kind: kind.to_owned(),
                    address,
                    key: format!("{key:?}"),
                    before: value_text(prior),
                    after: value_text(written),
                }
            })
            .collect();
        Self {
            edits,
            functions: session.functions_of(id),
        }
    }
}

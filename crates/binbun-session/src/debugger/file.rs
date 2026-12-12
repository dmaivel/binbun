//! The debugger's own file in a project (`debugger.toml`,
//! [`crate::Project::debugger`]): the run configurations, the breakpoints
//! by module identity and static address, the watches. Local only, as
//! `private.toml` is (never in the log, never exported), but a file of its
//! own: `private.toml`'s readers deny unknown fields, and this one grows
//! with the debugger (an older binbun reads a newer file's fields it
//! knows, and keeps the rest out).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use binbun::decompile::Assumptions;
use binbun_debuginfo::symbols::Identity;

use crate::{Session, project};

/// The version of the file's format, the one read and written.
const FORMAT: u32 = 1;

/// What `debugger.toml` holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebuggerFile {
    /// The run configurations, in the order the person made them.
    pub configs: Vec<RunConfig>,
    /// The name of the configuration run last (what F9 runs with no
    /// session).
    pub last: Option<String>,
    /// The breakpoints, in the order they were set.
    pub breakpoints: Vec<SavedBreakpoint>,
    /// The watches' expressions, in order.
    pub watches: Vec<String>,
}

/// How a program is run: Run…'s rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunConfig {
    /// Its name, unique among the project's configurations.
    pub name: String,
    /// The program: the project's binary, or for a library the program
    /// that loads it.
    pub program: PathBuf,
    /// Its arguments after the program (`argv[1..]`), as given: they never
    /// pass through a shell.
    #[serde(default)]
    pub args: Vec<String>,
    /// Where its input comes from.
    #[serde(default)]
    pub input: Input,
    /// Changes to its environment (binbun's, inherited), in order.
    #[serde(default)]
    pub env: Vec<EnvChange>,
    /// Its working directory, if not binbun's.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Whether it runs with address space randomization (off by default,
    /// as gdbserver and Python's `launch` run it).
    #[serde(default)]
    pub aslr: bool,
    /// Whether it stops at its first instruction (else it runs to the
    /// first breakpoint).
    #[serde(default)]
    pub stop_at_entry: bool,
}

impl RunConfig {
    /// A configuration named `name` running `program` without arguments:
    /// input from the terminal, no environment changes, ASLR off, not
    /// stopping at the entry.
    pub fn new(name: impl Into<String>, program: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            program: program.into(),
            args: Vec::new(),
            input: Input::Terminal,
            env: Vec::new(),
            cwd: None,
            aslr: false,
            stop_at_entry: false,
        }
    }
}

/// Where a program's input comes from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Input {
    /// The terminal its output goes to (the launch's, else none: its input
    /// is then empty).
    #[default]
    Terminal,
    /// This file, read from its start.
    File(PathBuf),
}

/// A change to a program's environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvChange {
    /// The variable.
    pub name: String,
    /// Its value; `None` removes it.
    #[serde(default)]
    pub value: Option<String>,
}

/// A module as breakpoints are kept by: its build-id where it has one,
/// its file name always.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModuleId {
    /// Its file name (`debuggee-O0-x86_64.elf`).
    pub name: String,
    /// Its build-id (`NT_GNU_BUILD_ID`) in lower-case hexadecimal, if it
    /// has one.
    #[serde(default)]
    pub build_id: Option<String>,
}

/// The project's binary as breakpoints are kept by (and as a stop is told
/// to peers by): its file name and build-id.
pub fn identity(session: &Session) -> ModuleId {
    ModuleId {
        name: project::file_name(session.path()),
        build_id: build_id(session).map(|id| hex(&id)),
    }
}

/// The binary's build-id, if it has one.
pub(super) fn build_id(session: &Session) -> Option<Vec<u8>> {
    match Identity::of(session.bytes()?)? {
        Identity::BuildId(id) => Some(id),
        Identity::Pdb(_) => None,
    }
}

/// `id` in lower-case hexadecimal.
pub(super) fn hex(id: &[u8]) -> String {
    id.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// A C line a breakpoint was set on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineRef {
    /// Its function's entry (static).
    #[serde(with = "hex")]
    pub function: u64,
    /// The assumptions of the function's document the line is in
    /// (`"all"`, `"none"`, or their names parted by commas; a file without
    /// them, every one; an older file's `view`: `"exact"` none,
    /// `"reading"` every one).
    #[serde(with = "assumptions", default = "every", alias = "view")]
    pub assume: Assumptions,
    /// The line in the function's document under [`Self::assume`], from 0
    /// (`Document::lines`).
    pub line: usize,
}

const fn every() -> Assumptions {
    Assumptions::ALL
}

/// A breakpoint as kept: its module, its static addresses (a C line's
/// entry instructions, or the one instruction), whether it is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedBreakpoint {
    /// The module its addresses are in.
    pub module: ModuleId,
    /// Its static addresses, each bound to a breakpoint of its own in the
    /// program.
    #[serde(with = "hexes")]
    pub addresses: Vec<u64>,
    /// The C line it was set on, if it was.
    #[serde(default)]
    pub line: Option<LineRef>,
    /// Whether it is enabled.
    #[serde(default = "enabled")]
    pub enabled: bool,
}

fn enabled() -> bool {
    true
}

/// The file as TOML: a format, then each table array.
#[derive(Serialize, Deserialize)]
struct Wire {
    format: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<String>,
    #[serde(default, rename = "run", skip_serializing_if = "Vec::is_empty")]
    configs: Vec<RunConfig>,
    #[serde(default, rename = "breakpoint", skip_serializing_if = "Vec::is_empty")]
    breakpoints: Vec<SavedBreakpoint>,
    #[serde(default, rename = "watch", skip_serializing_if = "Vec::is_empty")]
    watches: Vec<Watch>,
}

/// A watch as written.
#[derive(Serialize, Deserialize)]
struct Watch {
    expression: String,
}

impl DebuggerFile {
    /// The file at `path`; empty if there is none.
    ///
    /// # Errors
    ///
    /// It cannot be read, is not TOML of this shape, or is of another
    /// format.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Self::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// The file whose text is `text`.
    ///
    /// # Errors
    ///
    /// It is not TOML of this shape, or is of another format.
    pub fn parse(text: &str) -> Result<Self, String> {
        let wire: Wire = toml::from_str(text).map_err(|error| error.to_string())?;
        project::check_format(wire.format, FORMAT)?;
        Ok(Self {
            configs: wire.configs,
            last: wire.last,
            breakpoints: wire.breakpoints,
            watches: wire
                .watches
                .into_iter()
                .map(|watch| watch.expression)
                .collect(),
        })
    }

    /// The file as TOML.
    ///
    /// # Errors
    ///
    /// A path is not UTF-8 (TOML holds text only).
    pub fn to_toml(&self) -> Result<String, String> {
        let wire = Wire {
            format: i64::from(FORMAT),
            last: self.last.clone(),
            configs: self.configs.clone(),
            breakpoints: self.breakpoints.clone(),
            watches: self
                .watches
                .iter()
                .map(|expression| Watch {
                    expression: expression.clone(),
                })
                .collect(),
        };
        toml::to_string(&wire).map_err(|error| error.to_string())
    }

    /// Writes it to `path` crash-safely.
    ///
    /// # Errors
    ///
    /// As [`Self::to_toml`]; the file cannot be written.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        project::write_safely(path, &self.to_toml()?)
    }

    /// The configuration named `name`.
    pub fn config(&self, name: &str) -> Option<&RunConfig> {
        self.configs.iter().find(|config| config.name == name)
    }

    /// Keeps `config` (in place of one of its name) as the one run last.
    pub fn remember(&mut self, config: &RunConfig) {
        match self
            .configs
            .iter_mut()
            .find(|kept| kept.name == config.name)
        {
            Some(kept) => kept.clone_from(config),
            None => self.configs.push(config.clone()),
        }
        self.last = Some(config.name.clone());
    }
}

/// An address as hexadecimal text (`"0x14ed"`): TOML's integers are
/// signed 64-bit.
mod hex {
    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "the signature serde's `with` calls"
    )]
    pub(super) fn serialize<S: Serializer>(
        address: &u64,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{address:#x}"))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text).map_err(serde::de::Error::custom)
    }

    /// `text` as an address: `0x` and hexadecimal digits.
    pub(super) fn parse(text: &str) -> Result<u64, String> {
        text.strip_prefix("0x")
            .and_then(|digits| u64::from_str_radix(digits, 16).ok())
            .ok_or_else(|| format!("{text:?} is not an address (0x and hexadecimal digits)"))
    }
}

/// Addresses as hexadecimal text ([`hex`]).
mod hexes {
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        addresses: &[u64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(addresses.len()))?;
        for address in addresses {
            seq.serialize_element(&format!("{address:#x}"))?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u64>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| super::hex::parse(text).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// Assumptions as text: `"all"`, `"none"`, or their names parted by
/// commas ([`Assumptions::parse`]); an older file's `"exact"` (none) and
/// `"reading"` (every one) read too.
mod assumptions {
    use binbun::decompile::Assumptions;
    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "the signature serde's `with` calls"
    )]
    pub(super) fn serialize<S: Serializer>(
        assume: &Assumptions,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(assume)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Assumptions, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "exact" => Ok(Assumptions::NONE),
            "reading" => Ok(Assumptions::ALL),
            other => Assumptions::parse(other).map_err(serde::de::Error::custom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_kept_out_not_refused() {
        let file = DebuggerFile::parse(
            "format = 1\nlater = 2\n[[breakpoint]]\nmodule = { name = \"a\" }\n\
             addresses = [\"0x10\"]\nhits = 3\n",
        )
        .unwrap();
        assert_eq!(file.breakpoints[0].addresses, [0x10]);
        assert!(file.breakpoints[0].enabled);
    }

    #[test]
    fn another_format_is_refused() {
        assert!(DebuggerFile::parse("format = 2\n").is_err());
        assert!(DebuggerFile::parse("").is_err());
    }

    #[test]
    fn a_lines_assumptions_are_kept_and_default_to_every_one() {
        let file = DebuggerFile::parse(
            "format = 1\n[[breakpoint]]\nmodule = { name = \"a\" }\naddresses = [\"0x10\"]\n\
             line = { function = \"0x8\", line = 3 }\n",
        )
        .unwrap();
        let line = LineRef {
            function: 8,
            assume: Assumptions::ALL,
            line: 3,
        };
        assert_eq!(file.breakpoints[0].line, Some(line));
        let mut none = file;
        none.breakpoints[0].line = Some(LineRef {
            assume: Assumptions::NONE,
            ..line
        });
        let text = none.to_toml().unwrap();
        assert!(text.contains("assume = \"none\""), "{text}");
        assert_eq!(DebuggerFile::parse(&text).unwrap(), none);
        // An older file's view.
        let older = DebuggerFile::parse(
            "format = 1\n[[breakpoint]]\nmodule = { name = \"a\" }\naddresses = []\n\
             line = { function = \"0x8\", view = \"exact\", line = 3 }\n",
        )
        .unwrap();
        assert_eq!(
            older.breakpoints[0].line.map(|line| line.assume),
            Some(Assumptions::NONE)
        );
        assert!(
            DebuggerFile::parse(
                "format = 1\n[[breakpoint]]\nmodule = { name = \"a\" }\naddresses = []\n\
                 line = { function = \"0x8\", view = \"vague\", line = 3 }\n"
            )
            .is_err()
        );
    }
}

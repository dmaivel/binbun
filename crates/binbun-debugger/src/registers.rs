//! Registers: the target description read through the stub (its includes
//! followed, capped), laid out as a `g` reply holds them; values read once
//! per generation (`g`, seeded by a stop's expedited registers, `p` where
//! the stub answers it) and written with `P`, else `G`.

use std::collections::BTreeMap;

use gdb_remote::Request;
use gdb_remote::hex;
use gdb_remote::reply::Status;
use gdb_remote::target::{self, Description};

use crate::Error;
use crate::target::{Target, data, ok, refused};

type Result<T, E = Error> = std::result::Result<T, E>;

/// The most bytes of target description read, its includes with it.
pub const DESCRIPTION_LIMIT: usize = 1 << 20;
/// How deep includes may nest.
pub const INCLUDE_DEPTH: usize = 8;

/// A register as the target description gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterInfo {
    /// Its name (`rip`, `eflags`, `fs_base`).
    pub name: String,
    /// Its number, as `p`, `P` and stop replies give it.
    pub number: u64,
    /// Its size in bits.
    pub bits: u32,
    /// The feature it is in (`org.gnu.gdb.i386.core`).
    pub feature: String,
    /// Its group, if the description gives one.
    pub group: Option<String>,
    /// Its first byte's offset in a `g` reply.
    offset: usize,
    /// Its size in bytes.
    size: usize,
}

impl RegisterInfo {
    /// Its size in bytes.
    pub fn size(&self) -> usize {
        self.size
    }
}

/// A register, by the stub's name or number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterId<'a> {
    /// By name (`rax`).
    Name(&'a str),
    /// By number.
    Number(u64),
}

impl<'a> From<&'a str> for RegisterId<'a> {
    fn from(name: &'a str) -> Self {
        Self::Name(name)
    }
}

impl From<u64> for RegisterId<'_> {
    fn from(number: u64) -> Self {
        Self::Number(number)
    }
}

/// A register's value: its bytes in the target's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterValue {
    /// The bytes, little-endian on x86.
    pub bytes: Vec<u8>,
}

impl RegisterValue {
    /// The value as a number, if it fits in 64 bits (little-endian).
    pub fn to_u64(&self) -> Option<u64> {
        if self.bytes.len() > 8 {
            return None;
        }
        Some(
            self.bytes
                .iter()
                .rev()
                .fold(0, |value, &byte| (value << 8) | u64::from(byte)),
        )
    }
}

/// The registers, laid out.
#[derive(Clone, Debug, Default)]
pub(crate) struct Layout {
    registers: Vec<RegisterInfo>,
    /// The program counter's index.
    pc: Option<usize>,
    architecture: Option<String>,
}

impl Layout {
    /// The layout of `description`, its includes resolved.
    pub fn of(description: &Description) -> Result<Self> {
        let numbered = description.registers().ok_or_else(|| {
            Error::Protocol("the target description still has includes".to_owned())
        })?;
        let registers: Vec<RegisterInfo> = target::g_layout(&numbered)
            .into_iter()
            .map(|slot| RegisterInfo {
                name: slot.register.register.name.clone(),
                number: slot.register.number,
                bits: slot.register.register.bitsize,
                feature: slot.register.feature.to_owned(),
                group: slot.register.register.group.clone(),
                offset: slot.offset,
                size: slot.size,
            })
            .collect();
        let pc_name = match description.architecture.as_deref() {
            Some("i386:x86-64" | "i386:x64-32") => "rip",
            Some("i386") => "eip",
            Some(_) | None => "pc",
        };
        let pc = registers
            .iter()
            .position(|register| register.name == pc_name);
        Ok(Self {
            registers,
            pc,
            architecture: description.architecture.clone(),
        })
    }

    /// The bytes of an address on the target (its auxiliary vector's
    /// words).
    pub fn word_size(&self) -> usize {
        match self.architecture.as_deref() {
            Some("i386" | "i386:x64-32") => 4,
            Some(_) | None => 8,
        }
    }

    fn find(&self, id: RegisterId<'_>) -> Option<usize> {
        self.registers.iter().position(|register| match id {
            RegisterId::Name(name) => register.name == name,
            RegisterId::Number(number) => register.number == number,
        })
    }
}

/// The registers read in one generation.
#[derive(Clone, Debug, Default)]
pub(crate) struct RegisterCache {
    /// The `g` reply.
    g: Option<Vec<Option<u8>>>,
    /// Registers given one at a time: a stop's expedited ones, `p`.
    single: BTreeMap<u64, Vec<Option<u8>>>,
}

impl RegisterCache {
    /// Takes a stop's expedited registers.
    pub fn seed(&mut self, registers: &[(u64, Vec<Option<u8>>)]) {
        for (number, value) in registers {
            self.single.insert(*number, value.clone());
        }
    }
}

/// The target description: `target.xml` and every document it includes,
/// read through the stub.
pub(crate) fn fetch_description(target: &mut Target) -> Result<Description> {
    resolve(&mut |annex, limit| target.read_xfer("features", annex, limit))
}

/// The target description `fetch` gives (an annex, and the most bytes
/// left to read): `target.xml`, then its includes in order, theirs within
/// them, [`INCLUDE_DEPTH`] deep and [`DESCRIPTION_LIMIT`] bytes in all; a
/// document including itself, directly or not, is refused.
fn resolve(fetch: &mut dyn FnMut(&str, usize) -> Result<Vec<u8>>) -> Result<Description> {
    let mut left = DESCRIPTION_LIMIT;
    let root = document(fetch, "target.xml", &mut left)?;
    let mut ancestors = vec!["target.xml".to_owned()];
    expand(root, fetch, &mut ancestors, &mut left)
}

fn document(
    fetch: &mut dyn FnMut(&str, usize) -> Result<Vec<u8>>,
    annex: &str,
    left: &mut usize,
) -> Result<Description> {
    let bytes = fetch(annex, *left)?;
    *left = left.checked_sub(bytes.len()).ok_or_else(|| {
        Error::Protocol(format!(
            "the target description is longer than {DESCRIPTION_LIMIT} bytes"
        ))
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Protocol(format!("{annex} is not UTF-8")))?;
    Description::parse(text).map_err(|error| Error::Protocol(format!("{annex}: {error}")))
}

fn expand(
    mut description: Description,
    fetch: &mut dyn FnMut(&str, usize) -> Result<Vec<u8>>,
    ancestors: &mut Vec<String>,
    left: &mut usize,
) -> Result<Description> {
    let hrefs: Vec<String> = description.includes().map(str::to_owned).collect();
    for href in hrefs {
        if ancestors.contains(&href) {
            return Err(Error::Protocol(format!(
                "the target description includes {href} within itself"
            )));
        }
        if ancestors.len() > INCLUDE_DEPTH {
            return Err(Error::Protocol(format!(
                "the target description's includes nest deeper than {INCLUDE_DEPTH}"
            )));
        }
        let included = document(fetch, &href, left)?;
        ancestors.push(href.clone());
        let included = expand(included, fetch, ancestors, left)?;
        ancestors.pop();
        description.include(&href, included);
    }
    Ok(description)
}

/// All of `value`, if every byte is available.
fn available(value: &[Option<u8>]) -> Option<RegisterValue> {
    value
        .iter()
        .copied()
        .collect::<Option<Vec<u8>>>()
        .map(|bytes| RegisterValue { bytes })
}

impl Target {
    /// The registers the target description gives, in `g` order.
    pub fn register_infos(&self) -> &[RegisterInfo] {
        &self.layout.registers
    }

    /// A register's value at the current stop; `None` if the stub has it
    /// unavailable.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] for a register the description does not have;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn register<'a>(&mut self, id: impl Into<RegisterId<'a>>) -> Result<Option<RegisterValue>> {
        self.stopped()?;
        let index = self.index(id.into())?;
        self.read_register(index)
    }

    /// Writes a register (`P`, else `G` with the others as read, those the
    /// stub has unavailable as zeros, as GDB sends them: gdbserver leaves
    /// a register set it cannot read alone), and drops the registers read.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] for a register the description does not have, or
    /// `bytes` not its size; [`Error::Refused`] if the stub refuses;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn set_register<'a>(&mut self, id: impl Into<RegisterId<'a>>, bytes: &[u8]) -> Result<()> {
        self.stopped()?;
        let index = self.index(id.into())?;
        let (number, offset, size) = self
            .layout
            .registers
            .get(index)
            .map(|register| (register.number, register.offset, register.size))
            .ok_or(Error::Misuse("no such register"))?;
        if bytes.len() != size {
            return Err(Error::Misuse("a register's value must be its size"));
        }
        if self.write_single != Some(false) {
            let reply = self.exchange(&Request::WriteRegister {
                number,
                value: bytes.to_vec(),
            })?;
            if Status::parse(&reply) == Some(Status::Unsupported) {
                self.write_single = Some(false);
            } else {
                ok("P", &reply)?;
                self.write_single = Some(true);
                self.registers = RegisterCache::default();
                return Ok(());
            }
        }
        let mut all = self.read_g()?;
        let end = offset + size;
        if all.len() < end {
            all.resize(end, None);
        }
        if let Some(slot) = all.get_mut(offset..end) {
            for (byte, &value) in slot.iter_mut().zip(bytes) {
                *byte = Some(value);
            }
        }
        let all = all.into_iter().map(Option::unwrap_or_default).collect();
        let reply = self.exchange(&Request::WriteRegisters(all))?;
        ok("G", &reply)?;
        self.registers = RegisterCache::default();
        Ok(())
    }

    /// The program counter at the current stop, by the description's
    /// architecture (`rip` on x86-64).
    pub(crate) fn read_pc(&mut self) -> Result<Option<u64>> {
        let Some(index) = self.layout.pc else {
            return Ok(None);
        };
        Ok(self
            .read_register(index)?
            .as_ref()
            .and_then(RegisterValue::to_u64))
    }

    fn index(&self, id: RegisterId<'_>) -> Result<usize> {
        self.layout
            .find(id)
            .ok_or(Error::Misuse("no such register in the target description"))
    }

    /// The register at `index`: expedited or read by `p`, else from `g`,
    /// else by `p` if the stub answers it.
    fn read_register(&mut self, index: usize) -> Result<Option<RegisterValue>> {
        let Some(register) = self.layout.registers.get(index) else {
            return Ok(None);
        };
        let (number, offset, size) = (register.number, register.offset, register.size);
        if let Some(value) = self.registers.single.get(&number) {
            return Ok(available(value));
        }
        let g = self.read_g()?;
        if let Some(value) = g.get(offset..offset + size) {
            return Ok(available(value));
        }
        if self.read_single == Some(false) {
            return Ok(None);
        }
        let reply = self.exchange(&Request::ReadRegister(number))?;
        let value = match Status::parse(&reply) {
            None => {
                let mut value = Vec::new();
                hex::read_register(&mut value, &reply)
                    .map_err(|error| Error::Protocol(format!("p reply: {error}")))?;
                value
            }
            Some(Status::Unsupported) => {
                self.read_single = Some(false);
                return Ok(None);
            }
            Some(Status::Error(code)) => return Err(refused("p", code)),
            Some(Status::Ok) => return Err(Error::Protocol("p: `OK` for a value".to_owned())),
        };
        self.read_single = Some(true);
        let result = available(&value);
        self.registers.single.insert(number, value);
        Ok(result)
    }

    /// The `g` reply, read once per generation.
    fn read_g(&mut self) -> Result<Vec<Option<u8>>> {
        if let Some(g) = &self.registers.g {
            return Ok(g.clone());
        }
        let reply = self.exchange(&Request::ReadRegisters)?;
        let mut g = Vec::new();
        hex::read_register(&mut g, data("g", &reply)?)
            .map_err(|error| Error::Protocol(format!("g reply: {error}")))?;
        self.registers.g = Some(g.clone());
        Ok(g)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const ROOT: &str = r#"<target><architecture>i386:x86-64</architecture>
        <xi:include href="core.xml"/><xi:include href="extra.xml"/></target>"#;
    const CORE: &str = r#"<feature name="core"><reg name="rax" bitsize="64"/>
        <reg name="rip" bitsize="64" regnum="16"/><reg name="eflags" bitsize="32"/></feature>"#;
    const EXTRA: &str = r#"<target><xi:include href="nested.xml"/></target>"#;
    const NESTED: &str = r#"<feature name="nested"><reg name="fs_base" bitsize="64"/></feature>"#;

    fn fetching(documents: &[(&str, &str)]) -> impl FnMut(&str, usize) -> Result<Vec<u8>> + use<> {
        let documents: HashMap<String, Vec<u8>> = documents
            .iter()
            .map(|(name, text)| ((*name).to_owned(), text.as_bytes().to_vec()))
            .collect();
        move |annex, limit| {
            let bytes = documents
                .get(annex)
                .cloned()
                .ok_or_else(|| Error::Protocol(format!("no {annex}")))?;
            if bytes.len() > limit {
                return Err(Error::Protocol("past the limit".to_owned()));
            }
            Ok(bytes)
        }
    }

    #[test]
    fn includes_are_followed_in_order_and_laid_out_by_number() {
        let mut fetch = fetching(&[
            ("target.xml", ROOT),
            ("core.xml", CORE),
            ("extra.xml", EXTRA),
            ("nested.xml", NESTED),
        ]);
        let description = resolve(&mut fetch).unwrap();
        let layout = Layout::of(&description).unwrap();
        let laid: Vec<(&str, u64, usize, usize)> = layout
            .registers
            .iter()
            .map(|register| {
                (
                    register.name.as_str(),
                    register.number,
                    register.offset,
                    register.size,
                )
            })
            .collect();
        assert_eq!(
            laid,
            [
                ("rax", 0, 0, 8),
                ("rip", 16, 8, 8),
                ("eflags", 17, 16, 4),
                ("fs_base", 18, 20, 8)
            ]
        );
        assert_eq!(layout.pc, Some(1));
        assert_eq!(layout.find(RegisterId::Name("eflags")), Some(2));
        assert_eq!(layout.find(RegisterId::Number(18)), Some(3));
        assert_eq!(layout.find(RegisterId::Number(1)), None);
        assert_eq!(layout.word_size(), 8);
    }

    #[test]
    fn a_cycle_a_depth_past_the_cap_and_too_many_bytes_are_refused() {
        let cycle = r#"<target><xi:include href="a.xml"/></target>"#;
        let back = r#"<target><xi:include href="target.xml"/></target>"#;
        let mut fetch = fetching(&[("target.xml", cycle), ("a.xml", back)]);
        assert!(
            matches!(resolve(&mut fetch), Err(Error::Protocol(why)) if why.contains("within itself"))
        );

        let chain: Vec<(String, String)> = (0..=INCLUDE_DEPTH + 1)
            .map(|depth| {
                let name = if depth == 0 {
                    "target.xml".to_owned()
                } else {
                    format!("{depth}.xml")
                };
                let next = format!("{}.xml", depth + 1);
                (
                    name,
                    format!(r#"<target><xi:include href="{next}"/></target>"#),
                )
            })
            .collect();
        let documents: Vec<(&str, &str)> = chain
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        let mut fetch = fetching(&documents);
        assert!(matches!(resolve(&mut fetch), Err(Error::Protocol(why)) if why.contains("deeper")));

        // Each document within the limit, together past it.
        let big = format!(
            r#"<feature name="big"><!--{}--></feature>"#,
            "x".repeat(DESCRIPTION_LIMIT / 2)
        );
        let two = r#"<target><xi:include href="big.xml"/><xi:include href="big2.xml"/></target>"#;
        let mut fetch = fetching(&[("target.xml", two), ("big.xml", &big), ("big2.xml", &big)]);
        assert!(resolve(&mut fetch).is_err());
        let one = r#"<target><xi:include href="big.xml"/></target>"#;
        let mut fetch = fetching(&[("target.xml", one), ("big.xml", &big)]);
        assert!(resolve(&mut fetch).is_ok());
    }

    #[test]
    fn values_read_as_numbers_where_they_fit_and_not_where_unavailable() {
        let value = RegisterValue {
            bytes: vec![0x10, 0x32, 0, 0, 0, 0, 0, 0x80],
        };
        assert_eq!(value.to_u64(), Some(0x8000_0000_0000_3210));
        assert_eq!(RegisterValue { bytes: vec![0; 16] }.to_u64(), None);
        assert_eq!(available(&[Some(1), None]), None);
        assert_eq!(
            available(&[Some(1), Some(2)]).and_then(|value| value.to_u64()),
            Some(0x201)
        );
    }
}

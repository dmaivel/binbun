//! Registers: the target description read through the stub (its includes
//! followed, capped), laid out as a `g` reply holds them; values read once
//! per generation (`g`, seeded by a stop's expedited registers, `p` where
//! the stub answers it) and written with `P`, else `G`.

use std::collections::BTreeMap;

use gdb_remote::Request;
use gdb_remote::hex;
use gdb_remote::reply::Probe;
use gdb_remote::target::{self, Caps, Description, LoadError, Loader, RegisterSlot};

use crate::Error;
use crate::target::{Target, check};

type Result<T, E = Error> = std::result::Result<T, E>;

/// The most bytes of target description read, its includes with it.
pub const DESCRIPTION_LIMIT: usize = 1 << 20;
/// How deep includes may nest.
pub const INCLUDE_DEPTH: usize = 8;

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
    slots: target::Layout,
    /// The program counter's index.
    pc: Option<usize>,
    architecture: Option<String>,
}

impl Layout {
    /// The layout of `description`, its includes resolved.
    pub fn of(description: &Description) -> Result<Self> {
        let slots = target::Layout::of(description).ok_or_else(|| {
            Error::Protocol("the target description still has includes".to_owned())
        })?;
        let pc_name = match description.architecture.as_deref() {
            Some("i386:x86-64" | "i386:x64-32") => "rip",
            Some("i386") => "eip",
            Some(_) | None => "pc",
        };
        let pc = slots.index_by_name(pc_name);
        Ok(Self {
            slots,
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

    /// The index of the register `id` names.
    fn find(&self, id: RegisterId<'_>) -> Option<usize> {
        match id {
            RegisterId::Name(name) => self.slots.index_by_name(name),
            RegisterId::Number(number) => self.slots.index_by_number(number),
        }
    }

    /// The register at `index`: its number, offset and size.
    fn place(&self, index: usize) -> Option<(u64, usize, usize)> {
        let register = self.slots.registers.get(index)?;
        Some((register.number, register.offset, register.size))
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
    let mut loader = Loader::new(Caps {
        depth: INCLUDE_DEPTH,
        total_bytes: DESCRIPTION_LIMIT,
    });
    while let Some((annex, left)) = loader.next() {
        let document = fetch(annex, left)?;
        let whole = loader
            .feed(&document)
            .map_err(|error| Error::Protocol(load_error(&error)))?;
        if let Some(description) = whole {
            return Ok(description);
        }
    }
    Err(Error::Protocol(
        "the target description did not load".to_owned(),
    ))
}

/// Why the target description did not load.
fn load_error(error: &LoadError) -> String {
    match error {
        LoadError::Malformed { annex, error } => format!("{annex}: {error}"),
        LoadError::NotUtf8(annex) => format!("{annex} is not UTF-8"),
        LoadError::Cycle(href) => {
            format!("the target description includes {href} within itself")
        }
        LoadError::TooDeep(depth) => {
            format!("the target description's includes nest deeper than {depth}")
        }
        LoadError::TooLong(bytes) => {
            format!("the target description is longer than {bytes} bytes")
        }
        LoadError::NotAsked | _ => format!("the target description: {error}"),
    }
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
    pub fn register_infos(&self) -> &[RegisterSlot] {
        &self.layout.slots.registers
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
            .place(index)
            .ok_or(Error::Misuse("no such register"))?;
        if bytes.len() != size {
            return Err(Error::Misuse("a register's value must be its size"));
        }
        if self.write_single != Probe::No {
            let request = Request::WriteRegister {
                number,
                value: bytes.to_vec(),
            };
            let reply = self.exchange(&request)?;
            if self.write_single.note(&reply) == Probe::Yes {
                check(request.name(), request.expects(), &reply)?;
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
        self.ask(&Request::WriteRegisters(all))?;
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
        let Some((number, offset, size)) = self.layout.place(index) else {
            return Ok(None);
        };
        if let Some(value) = self.registers.single.get(&number) {
            return Ok(available(value));
        }
        let g = self.read_g()?;
        if let Some(value) = g.get(offset..offset + size) {
            return Ok(available(value));
        }
        if self.read_single == Probe::No {
            return Ok(None);
        }
        let request = Request::ReadRegister(number);
        let reply = self.exchange(&request)?;
        if self.read_single.note(&reply) == Probe::No {
            return Ok(None);
        }
        let mut value = Vec::new();
        hex::read_register(
            &mut value,
            check(request.name(), request.expects(), &reply)?,
        )
        .map_err(|error| Error::Protocol(format!("p reply: {error}")))?;
        let result = available(&value);
        self.registers.single.insert(number, value);
        Ok(result)
    }

    /// The `g` reply, read once per generation.
    fn read_g(&mut self) -> Result<Vec<Option<u8>>> {
        if let Some(g) = &self.registers.g {
            return Ok(g.clone());
        }
        let reply = self.ask(&Request::ReadRegisters)?;
        let mut g = Vec::new();
        hex::read_register(&mut g, &reply)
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
            .slots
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
        assert_eq!(layout.place(2), Some((17, 16, 4)));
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

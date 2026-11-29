//! Pointer chains (pwndbg's `telescope`, IDA's stack view): from a value,
//! the words its dereferences read while each is a readable address, at
//! most a depth of them, a cycle stopping it; each pointer with its
//! mapping's kind and the symbol of the file mapped there, and what it
//! points to: code (the instruction there), a C string, or the next word.
//! Raw facts only: what the database says of an address (its function, C
//! line, variable) is the session's.

use binbun_disasm::x86::Mode;
use binbun_disasm::{Arch, decode};

use crate::Error;
use crate::memory::{Kind, Placement};
use crate::steps::LONGEST_INSTRUCTION;
use crate::symbols::FileSymbol;
use crate::target::Target;

type Result<T, E = Error> = std::result::Result<T, E>;

/// The most pointers a chain follows by default.
pub const DEPTH: usize = 4;
/// The most bytes of a string a link keeps.
pub const STRING: usize = 48;
/// The fewest characters a string has.
const STRING_MIN: usize = 4;
/// The bytes of a word.
const WORD: usize = 8;

/// A value's chain of dereferences ([`Target::chain`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    /// The value's pointers: the value first, then each word read while it
    /// is a readable address.
    pub links: Vec<Link>,
    /// Whether a word read was a value seen before in the chain (the last
    /// link's word).
    pub cycle: bool,
}

impl Chain {
    /// The values: `value` first, then each word read.
    pub fn values(&self, value: u64) -> Vec<u64> {
        std::iter::once(value)
            .chain(self.links.iter().filter_map(|link| match link.content {
                Content::Word(word) => word,
                Content::Code(_) | Content::String { .. } => None,
            }))
            .collect()
    }
}

/// A readable address in a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The address.
    pub address: u64,
    /// Its mapping's kind (none: the mappings are unknown).
    pub kind: Option<Kind>,
    /// The symbol of the file mapped there, if one names it
    /// ([`Target::file_symbol`]).
    pub symbol: Option<FileSymbol>,
    /// What it points to.
    pub content: Content,
}

/// What a link points to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// Code (its mapping is executable): the bytes of the instruction
    /// there, if one decodes. The chain ends.
    Code(Option<Vec<u8>>),
    /// A C string: at least four printable characters (tabs and newlines
    /// too) before its NUL, the first [`STRING`] of them; `more` if it is
    /// longer. The chain ends.
    String {
        /// Its first bytes.
        text: Vec<u8>,
        /// Whether more follow.
        more: bool,
    },
    /// The word there (none: it does not read, and the chain ends).
    Word(Option<u64>),
}

impl Target {
    /// The chain of dereferences from `value`: while the address reads (its
    /// mapping says so, else a byte there reads), at most `depth` links
    /// ([`DEPTH`] as pwndbg's), ended by code, a string, a word that does
    /// not read, or a cycle.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], [`Error::Exited`]; else as [`Self::regions`]
    /// and [`Self::read_memory`].
    pub fn chain(&mut self, value: u64, depth: usize) -> Result<Chain> {
        self.stopped()?;
        let mut links = Vec::new();
        let mut seen = vec![value];
        let mut current = value;
        for _ in 0..depth {
            let (readable, kind, code) = match self.placement(current)? {
                Placement::Mapped { permissions, kind } => {
                    (permissions.read, Some(kind), permissions.execute)
                }
                Placement::Unmapped => (false, None, false),
                Placement::Unknown => (self.read_cached(current, &mut [0])? == 1, None, false),
            };
            if !readable {
                break;
            }
            let symbol = self.file_symbol(current)?;
            let content = if code {
                Content::Code(self.instruction_at(current)?)
            } else if let Some((text, more)) = self.string_at(current)? {
                Content::String { text, more }
            } else {
                Content::Word(self.word_at(current)?)
            };
            let next = match content {
                Content::Word(word) => word,
                Content::Code(_) | Content::String { .. } => None,
            };
            links.push(Link {
                address: current,
                kind,
                symbol,
                content,
            });
            let Some(next) = next else {
                break;
            };
            if seen.contains(&next) {
                return Ok(Chain { links, cycle: true });
            }
            seen.push(next);
            current = next;
        }
        Ok(Chain {
            links,
            cycle: false,
        })
    }

    /// The bytes of the x86-64 instruction at `address`, if one decodes
    /// there.
    fn instruction_at(&mut self, address: u64) -> Result<Option<Vec<u8>>> {
        let mut bytes = [0; LONGEST_INSTRUCTION];
        let read = self.read_cached(address, &mut bytes)?;
        let bytes = bytes.get(..read).unwrap_or_default();
        Ok(decode(Arch::X86(Mode::Bits64), bytes, address)
            .ok()
            .and_then(|instruction| bytes.get(..instruction.len()))
            .map(<[u8]>::to_vec))
    }

    /// The C string at `address` (its first [`STRING`] bytes, and whether
    /// more follow), if at least four printable characters start there.
    fn string_at(&mut self, address: u64) -> Result<Option<(Vec<u8>, bool)>> {
        let mut bytes = [0; STRING + 1];
        let read = self.read_cached(address, &mut bytes)?;
        let bytes = bytes.get(..read).unwrap_or_default();
        let text = bytes.split(|&byte| byte == 0).next().unwrap_or_default();
        let printable = |byte: &u8| (32..127).contains(byte) || matches!(byte, b'\t' | b'\n');
        if text.len() < STRING_MIN || !text.iter().all(printable) {
            return Ok(None);
        }
        let shown = text.get(..STRING).unwrap_or(text);
        Ok(Some((shown.to_vec(), text.len() > STRING)))
    }

    /// The little-endian word at `address`, if it reads whole.
    fn word_at(&mut self, address: u64) -> Result<Option<u64>> {
        let mut bytes = [0; WORD];
        Ok((self.read_cached(address, &mut bytes)? == WORD).then(|| u64::from_le_bytes(bytes)))
    }
}

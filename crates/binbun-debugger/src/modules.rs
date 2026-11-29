//! Modules and slides: the main image's slide from the auxiliary vector
//! (`AT_ENTRY` less the entry its file gives), the libraries from the
//! dynamic linker's list (`qXfer:libraries-svr4:read`) once it has run.

use gdb_remote::xfer::{Auxv, Svr4Libraries};

use crate::Error;
use crate::target::Target;

type Result<T, E = Error> = std::result::Result<T, E>;

/// The most bytes of library list read.
pub const LIBRARIES_LIMIT: usize = 16 << 20;

/// A module loaded in the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Its path, as the dynamic linker has it (the launch's `argv[0]` for
    /// the main image).
    pub name: String,
    /// What is added to its file's addresses: the dynamic linker's
    /// `l_addr` for a library, the slide for the main image.
    pub base: u64,
    /// Its dynamic section's live address (`l_ld`), if known.
    pub dynamic: Option<u64>,
}

/// Whether the dynamic linker's list of libraries can be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linked {
    /// It was read.
    Listed,
    /// Not yet: the dynamic linker has not run (at the entry stop), or
    /// the program has none (a static one).
    NotYet,
    /// The stub does not give it.
    Unknown,
}

/// The program's modules at a stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Modules {
    /// The main image, if its slide is known (the launch's options gave
    /// its static entry, and the stub the auxiliary vector).
    pub main: Option<Module>,
    /// The libraries, the dynamic linker's among them (and the vDSO).
    pub libraries: Vec<Module>,
    /// Whether the libraries could be listed.
    pub linked: Linked,
}

/// The main image's slide: `AT_ENTRY` less `static_entry`.
pub(crate) fn slide(auxv: &Auxv, static_entry: u64) -> Option<u64> {
    auxv.get(Auxv::ENTRY)
        .map(|entry| entry.wrapping_sub(static_entry))
}

impl Target {
    /// The main image's slide, if known: a static address plus it is
    /// where the program has it.
    pub fn slide(&self) -> Option<u64> {
        self.slide
    }

    /// The live address of the main image's static `address`.
    pub fn to_live(&self, address: u64) -> Option<u64> {
        self.slide.map(|slide| address.wrapping_add(slide))
    }

    /// The main image's static address of the live `address` (none below
    /// the slide).
    pub fn to_static(&self, address: u64) -> Option<u64> {
        self.slide.and_then(|slide| address.checked_sub(slide))
    }

    /// The program's modules at the current stop.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the library list does not read;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn modules(&mut self) -> Result<Modules> {
        self.stopped()?;
        let read = if self.supports("qXfer:libraries-svr4:read") {
            match self.read_xfer("libraries-svr4", "", LIBRARIES_LIMIT) {
                Ok(xml) => Some(Some(xml)),
                // No dynamic linker's list to read (a static program):
                // gdbserver answers with an error.
                Err(Error::Protocol(_) | Error::Refused(_)) => Some(None),
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let (list, linked) = if let Some(Some(xml)) = read {
            let xml = std::str::from_utf8(&xml)
                .map_err(|_| Error::Protocol("the library list is not UTF-8".to_owned()))?;
            let list = Svr4Libraries::parse(xml)
                .map_err(|error| Error::Protocol(format!("the library list: {error}")))?;
            let linked = if list.main_lm.is_some() || !list.libraries.is_empty() {
                Linked::Listed
            } else {
                Linked::NotYet
            };
            (Some(list), linked)
        } else if read.is_some() {
            (None, Linked::NotYet)
        } else {
            (None, Linked::Unknown)
        };
        let main = match self.slide {
            Some(slide) => Some(Module {
                name: self.program.clone(),
                base: slide,
                dynamic: match list.as_ref().and_then(|list| list.main_lm) {
                    Some(lm) => self.link_map_ld(lm)?,
                    None => None,
                },
            }),
            None => None,
        };
        let libraries = list
            .map(|list| {
                list.libraries
                    .into_iter()
                    .map(|library| Module {
                        name: library.name,
                        base: library.l_addr,
                        dynamic: Some(library.l_ld),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Modules {
            main,
            libraries,
            linked,
        })
    }

    /// The `l_ld` of the `struct link_map` at `lm` (its third word, after
    /// `l_addr` and `l_name`), if it reads.
    fn link_map_ld(&mut self, lm: u64) -> Result<Option<u64>> {
        let width = self.layout.word_size();
        let mut word = [0u8; 8];
        let Some(word) = word.get_mut(..width) else {
            return Ok(None);
        };
        let at = lm.wrapping_add(2 * width as u64);
        if self.read_cached(at, word)? < width {
            return Ok(None);
        }
        Ok(Some(
            word.iter()
                .rev()
                .fold(0, |value, &byte| (value << 8) | u64::from(byte)),
        ))
    }
}

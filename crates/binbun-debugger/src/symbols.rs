//! The symbols of a module's file, at the file's addresses: its dynamic
//! symbols (those it exports) and, where the file keeps one, its `.symtab`.
//! What names an address in a library ([`SymbolTable::nearest`]) and finds
//! a function there by name ([`SymbolTable::named`], [`SymbolTable::defined`]:
//! the allocators traced, at the module's base plus their address).
//! [`Target::file_symbol`] names a live address by the file mapped there.

use std::path::Path;
use std::sync::Arc;

use object::elf;
use object::read::elf::{ElfFile, FileHeader, Sym};
use object::{Endianness, FileKind};

use crate::Error;
use crate::memory::{mapping_at, real_path};
use crate::target::Target;

/// What a symbol names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// A function (`STT_FUNC`).
    Function,
    /// A function chosen at load time (`STT_GNU_IFUNC`): its address is
    /// the resolver's, not the implementation's.
    Indirect,
    /// Data (`STT_OBJECT`, `STT_TLS`, `STT_COMMON`).
    Object,
}

/// A defined symbol of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// Its name, without its version.
    pub name: String,
    /// Its address in the file (a library's base added gives the live
    /// one).
    pub address: u64,
    /// Its size in bytes (0: unknown).
    pub size: u64,
    /// What it names.
    pub kind: SymbolKind,
    /// Whether the file exports it (`.dynsym`), else `.symtab`'s alone.
    pub exported: bool,
    /// Whether it is the default version of its name (`@@`, or
    /// unversioned), which a lookup by name binds to.
    pub default_version: bool,
    /// Whether it binds weakly (`STB_WEAK`).
    pub weak: bool,
}

impl Symbol {
    /// Whether `address` is inside it (its size known), or at it.
    pub fn holds(&self, address: u64) -> bool {
        address == self.address
            || address
                .checked_sub(self.address)
                .is_some_and(|offset| offset < self.size)
    }

    /// The order among symbols at one address, the one to name it first:
    /// exported, strong, the fewest leading underscores, the shortest.
    fn rank(&self) -> (bool, bool, usize, usize) {
        let underscores = self.name.bytes().take_while(|&byte| byte == b'_').count();
        (!self.exported, self.weak, underscores, self.name.len())
    }
}

/// A file's symbols, by address.
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    /// By address, the best name of each address first.
    symbols: Vec<Symbol>,
}

impl SymbolTable {
    /// The symbols of the ELF file at `path`.
    ///
    /// # Errors
    ///
    /// Why the file does not read, or is no ELF file whose symbols parse.
    pub fn read(path: &Path) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        Self::parse(&data).map_err(|why| format!("{}: {why}", path.display()))
    }

    /// The symbols of the ELF file `data`.
    ///
    /// # Errors
    ///
    /// Why it is no ELF file whose symbols parse.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let kind = FileKind::parse(data).map_err(|error| error.to_string())?;
        let mut symbols = if kind == FileKind::Elf32 {
            elf_symbols::<elf::FileHeader32<Endianness>>(data)?
        } else if kind == FileKind::Elf64 {
            elf_symbols::<elf::FileHeader64<Endianness>>(data)?
        } else {
            return Err(format!("a {kind:?} file: symbols are read from ELF files"));
        };
        symbols.sort_by(|a, b| {
            a.address
                .cmp(&b.address)
                .then_with(|| a.rank().cmp(&b.rank()))
        });
        symbols.dedup_by(|later, kept| later.address == kept.address && later.name == kept.name);
        Ok(Self { symbols })
    }

    /// How many symbols.
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// The symbols, by address.
    pub fn iter(&self) -> impl Iterator<Item = &Symbol> {
        self.symbols.iter()
    }

    /// The symbol at the greatest address at or below `address` (of those
    /// there, the best name: exported, strong, plainest). It may end
    /// before `address` ([`Symbol::holds`] says).
    pub fn nearest(&self, address: u64) -> Option<&Symbol> {
        let after = self
            .symbols
            .partition_point(|symbol| symbol.address <= address);
        let at = self.symbols.get(after.checked_sub(1)?)?.address;
        let first = self.symbols.partition_point(|symbol| symbol.address < at);
        self.symbols.get(first)
    }

    /// The exported symbol `name` a lookup binds to: its default version,
    /// strong before weak.
    pub fn named(&self, name: &str) -> Option<&Symbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.exported && symbol.name == name)
            .min_by_key(|symbol| (!symbol.default_version, symbol.weak))
    }

    /// The symbol `name` the file defines, exported or in its `.symtab`
    /// alone (a static program's `malloc`): [`Self::named`]'s, else the
    /// first `.symtab` one.
    pub fn defined(&self, name: &str) -> Option<&Symbol> {
        self.named(name).or_else(|| {
            self.symbols
                .iter()
                .find(|symbol| !symbol.exported && symbol.name == name)
        })
    }
}

/// The defined symbols of an ELF file of class `Elf`: `.dynsym`'s, then
/// `.symtab`'s.
fn elf_symbols<Elf: FileHeader<Endian = Endianness>>(data: &[u8]) -> Result<Vec<Symbol>, String> {
    let file = ElfFile::<Elf>::parse(data).map_err(|error| error.to_string())?;
    let endian = file.endian();
    let sections = file.elf_section_table();
    let versions = sections
        .versions(endian, data)
        .map_err(|error| error.to_string())?;
    let mut symbols = Vec::new();
    for (table, exported) in [
        (file.elf_dynamic_symbol_table(), true),
        (file.elf_symbol_table(), false),
    ] {
        let strings = table.strings();
        for (index, symbol) in table.enumerate() {
            let kind = match symbol.st_type() {
                elf::STT_FUNC => SymbolKind::Function,
                elf::STT_GNU_IFUNC => SymbolKind::Indirect,
                elf::STT_OBJECT | elf::STT_TLS | elf::STT_COMMON => SymbolKind::Object,
                _ => continue,
            };
            if symbol.st_shndx(endian).is_special() {
                continue;
            }
            let Ok(name) = symbol.name(endian, strings) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let default_version = !exported
                || versions
                    .as_ref()
                    .is_none_or(|versions| !versions.version_index(endian, index).is_hidden());
            symbols.push(Symbol {
                name: String::from_utf8_lossy(name).into_owned(),
                address: symbol.st_value(endian).into(),
                size: symbol.st_size(endian).into(),
                kind,
                exported,
                default_version,
                weak: symbol.st_bind() == elf::STB_WEAK,
            });
        }
    }
    Ok(symbols)
}

/// A live address named by the symbols of the file mapped there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSymbol {
    /// The file's path, as the mapping has it.
    pub path: String,
    /// The nearest symbol at or below the address ([`SymbolTable::nearest`]).
    pub name: String,
    /// The address's offset from the symbol.
    pub offset: u64,
    /// Whether the symbol holds it: its size known and the address inside,
    /// or at it ([`Symbol::holds`]).
    pub holds: bool,
}

impl Target {
    /// The live `address` named by the symbols of the file mapped there
    /// (read here, once): the file's base is the module's the dynamic
    /// linker gives, else the start of its first mapping less that
    /// mapping's offset (as the linker lays a shared object out). `None`
    /// if the mappings are unknown, the address maps no file, the file does
    /// not read, or no symbol is at or below it.
    ///
    /// # Errors
    ///
    /// As [`Self::regions`].
    pub fn file_symbol(&mut self, address: u64) -> Result<Option<FileSymbol>, Error> {
        self.stopped()?;
        if self.cached_mappings()?.is_none() {
            return Ok(None);
        }
        let places = self.places()?;
        let Some(mappings) = self.cached_mappings()? else {
            return Ok(None);
        };
        let Some(path) = mapping_at(mappings, address).and_then(|mapping| mapping.file()) else {
            return Ok(None);
        };
        let real = real_path(path);
        let base = places
            .bases
            .iter()
            .find(|(module, _)| *module == real)
            .map(|&(_, base)| base)
            .or_else(|| {
                mappings
                    .iter()
                    .filter(|mapping| mapping.path.as_deref() == Some(path))
                    .map(|mapping| mapping.start.wrapping_sub(mapping.offset))
                    .min()
            });
        let (Some(base), path) = (base, path.to_owned()) else {
            return Ok(None);
        };
        let Some(table) = self.symbol_table(&path) else {
            return Ok(None);
        };
        let in_file = address.wrapping_sub(base);
        Ok(table.nearest(in_file).map(|symbol| FileSymbol {
            name: symbol.name.clone(),
            offset: in_file.wrapping_sub(symbol.address),
            holds: symbol.holds(in_file),
            path,
        }))
    }

    /// The symbols of the file at `path` here, read once; `None` if it
    /// does not read.
    fn symbol_table(&mut self, path: &str) -> Option<Arc<SymbolTable>> {
        self.symbol_tables
            .entry(path.to_owned())
            .or_insert_with(|| SymbolTable::read(Path::new(path)).ok().map(Arc::new))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(name: &str, address: u64, size: u64, exported: bool) -> Symbol {
        Symbol {
            name: name.to_owned(),
            address,
            size,
            kind: SymbolKind::Function,
            exported,
            default_version: true,
            weak: false,
        }
    }

    #[test]
    fn the_nearest_symbol_is_the_best_name_at_the_greatest_address_below() {
        let mut symbols = vec![
            symbol("__libc_malloc", 0x100, 0x40, true),
            symbol("malloc", 0x100, 0x40, true),
            symbol("free", 0x200, 0x10, true),
            symbol("local_helper", 0x180, 0, false),
        ];
        symbols.sort_by(|a, b| {
            a.address
                .cmp(&b.address)
                .then_with(|| a.rank().cmp(&b.rank()))
        });
        let table = SymbolTable { symbols };
        let found = table.nearest(0x120).map(|symbol| symbol.name.as_str());
        assert_eq!(found, Some("malloc"));
        assert_eq!(
            table.nearest(0x100).map(|symbol| symbol.address),
            Some(0x100)
        );
        assert_eq!(table.nearest(0xff), None);
        let past = table.nearest(0x250);
        assert!(past.is_some_and(|symbol| symbol.name == "free" && !symbol.holds(0x250)));
        assert!(
            table
                .nearest(0x120)
                .is_some_and(|symbol| symbol.holds(0x13f))
        );
        assert_eq!(
            table.named("free").map(|symbol| symbol.address),
            Some(0x200)
        );
        assert_eq!(table.named("local_helper"), None);
    }

    #[test]
    fn the_fixture_names_its_functions_and_exports_its_imports_none() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/debuggee-x86_64.elf");
        let table = SymbolTable::read(&path).expect("the fixture reads");
        let parse_header = table
            .iter()
            .find(|symbol| symbol.name == "parse_header")
            .expect("parse_header in .symtab");
        assert!(!parse_header.exported && parse_header.kind == SymbolKind::Function);
        let inside = parse_header.address + parse_header.size - 1;
        let found = table.nearest(inside).expect("a symbol below");
        assert_eq!(found.name, "parse_header");
        assert!(found.holds(inside) && !found.holds(inside + 1));
        // A PIE exports none of its functions; its imports are undefined.
        assert_eq!(table.named("parse_header"), None);
        assert_eq!(table.named("memchr"), None);
        // Defined in .symtab alone, it is found by `defined`.
        assert_eq!(
            table.defined("parse_header").map(|symbol| symbol.address),
            Some(parse_header.address)
        );
        assert_eq!(table.defined("memchr"), None);
    }
}

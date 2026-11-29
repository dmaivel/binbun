//! What a binary's file says of its hardening (pwndbg's and checksec.sh's
//! `checksec`), each fact with where it was read: an ELF file's
//! non-executable stack, position independence, RELRO, stack protector,
//! FORTIFY, RPATH and RUNPATH, symbols, and CET; a PE file's NX
//! compatibility, ASLR, high-entropy addresses, Control Flow Guard and
//! `SafeSEH`. Nothing is inferred from the code.

use object::elf;
use object::pe;
use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader, SectionHeader, Sym};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};
use object::{Endianness, FileKind, LittleEndian as LE};

/// A fact's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// On or off.
    Flag(bool),
    /// A word or a path (`partial`, `$ORIGIN/lib`).
    Text(String),
    /// Names (the `*_chk` functions imported).
    Names(Vec<String>),
    /// Not there, or not applicable (no RPATH; `SafeSEH` in a PE32+).
    Absent,
}

/// A fact of the file: its name (`nx`, `relro`), its value, and where it
/// was read (`PT_GNU_STACK flags RW`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    /// What it is about.
    pub name: &'static str,
    /// What the file says.
    pub value: Value,
    /// Where the file says it.
    pub source: String,
}

fn fact(name: &'static str, value: Value, source: impl Into<String>) -> Fact {
    Fact {
        name,
        value,
        source: source.into(),
    }
}

/// The hardening facts of the binary `data`.
///
/// # Errors
///
/// What is not read yet (a Mach-O or COFF object file), or why the file
/// does not parse.
pub fn checksec(data: &[u8]) -> Result<Vec<Fact>, String> {
    let kind = FileKind::parse(data).map_err(|error| error.to_string())?;
    if kind == FileKind::Elf32 {
        elf_facts::<elf::FileHeader32<Endianness>>(data)
    } else if kind == FileKind::Elf64 {
        elf_facts::<elf::FileHeader64<Endianness>>(data)
    } else if kind == FileKind::Pe32 {
        pe_facts::<pe::ImageNtHeaders32>(data, false)
    } else if kind == FileKind::Pe64 {
        pe_facts::<pe::ImageNtHeaders64>(data, true)
    } else {
        Err(format!(
            "a {kind:?} file: checksec reads ELF and PE files, not this kind yet"
        ))
    }
}

/// What the dynamic section says: its flags, RPATH and RUNPATH.
#[derive(Default)]
struct Dynamic {
    bind_now: Vec<&'static str>,
    pie_flag: bool,
    rpath: Option<String>,
    runpath: Option<String>,
}

fn elf_facts<Elf: FileHeader<Endian = Endianness>>(data: &[u8]) -> Result<Vec<Fact>, String> {
    let file = ElfFile::<Elf>::parse(data).map_err(|error| error.to_string())?;
    let dynamic = elf_dynamic(&file, data)?;
    let mut facts = elf_layout_facts(&file, &dynamic);
    elf_symbol_facts(&file, dynamic, &mut facts);
    let features = elf_x86_features(&file, data);
    for (name, bit, what) in [
        ("ibt", elf::GNU_PROPERTY_X86_FEATURE_1_IBT, "IBT"),
        ("shstk", elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK, "SHSTK"),
    ] {
        facts.push(match features {
            Some(bits) => fact(
                name,
                Value::Flag(bits & bit != 0),
                format!("GNU property X86_FEATURE_1_AND {bits:#x} ({what} is bit {bit:#x})"),
            ),
            None => fact(
                name,
                Value::Flag(false),
                "no GNU property X86_FEATURE_1_AND (.note.gnu.property)",
            ),
        });
    }
    Ok(facts)
}

/// What the headers say: NX, PIE, RELRO.
fn elf_layout_facts<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
    dynamic: &Dynamic,
) -> Vec<Fact> {
    let endian = file.endian();
    let header = file.elf_header();
    let segments = file.elf_program_headers();
    let mut facts = Vec::new();
    let stack = segments
        .iter()
        .find(|segment| segment.p_type(endian) == elf::PT_GNU_STACK);
    facts.push(match stack {
        Some(segment) => {
            let executable = segment.p_flags(endian).contains(elf::PF_X);
            let flags = if executable { "RWX" } else { "RW" };
            fact(
                "nx",
                Value::Flag(!executable),
                format!("PT_GNU_STACK flags {flags}"),
            )
        }
        None => fact(
            "nx",
            Value::Flag(false),
            "no PT_GNU_STACK: the kernel makes the stack executable",
        ),
    });

    let kind = header.e_type(endian);
    let entry: u64 = header.e_entry(endian).into();
    let pie = kind == elf::ET_DYN && entry != 0;
    let mut source = if kind == elf::ET_DYN {
        format!("e_type ET_DYN, e_entry {entry:#x}")
    } else if kind == elf::ET_EXEC {
        "e_type ET_EXEC: loaded at its link address".to_owned()
    } else {
        format!("e_type {:#x}", kind.0)
    };
    if dynamic.pie_flag {
        source.push_str(", DT_FLAGS_1 PIE");
    }
    facts.push(fact("pie", Value::Flag(pie), source));

    let relro = segments
        .iter()
        .any(|segment| segment.p_type(endian) == elf::PT_GNU_RELRO);
    let (value, source) = match (relro, dynamic.bind_now.is_empty()) {
        (false, _) => ("none", "no PT_GNU_RELRO".to_owned()),
        (true, true) => (
            "partial",
            "PT_GNU_RELRO; no BIND_NOW (DT_BIND_NOW, DT_FLAGS BIND_NOW, DT_FLAGS_1 NOW)".to_owned(),
        ),
        (true, false) => (
            "full",
            format!("PT_GNU_RELRO and {}", dynamic.bind_now.join(", ")),
        ),
    };
    facts.push(fact("relro", Value::Text(value.to_owned()), source));
    facts
}

/// What the symbols and the dynamic section say: the stack protector,
/// FORTIFY, RPATH and RUNPATH, stripped.
fn elf_symbol_facts<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
    dynamic: Dynamic,
    facts: &mut Vec<Fact>,
) {
    let (imports, defined, symtab) = elf_symbol_names(file);
    let canary = if imports.iter().any(|name| name == "__stack_chk_fail") {
        fact(
            "canary",
            Value::Flag(true),
            "__stack_chk_fail imported (.dynsym)",
        )
    } else if defined.iter().any(|name| name == "__stack_chk_fail") {
        fact(
            "canary",
            Value::Flag(true),
            "__stack_chk_fail linked in (.symtab)",
        )
    } else {
        fact(
            "canary",
            Value::Flag(false),
            "no __stack_chk_fail in .dynsym or .symtab",
        )
    };
    facts.push(canary);

    let mut fortified: Vec<String> = imports
        .iter()
        .chain(&defined)
        .filter(|name| name.ends_with("_chk") && name.as_str() != "__stack_chk_fail")
        .cloned()
        .collect();
    fortified.sort();
    fortified.dedup();
    let source = if fortified.is_empty() {
        "no *_chk function in .dynsym or .symtab"
    } else {
        "*_chk functions in .dynsym or .symtab"
    };
    facts.push(fact("fortify", Value::Names(fortified), source));

    for (name, tag, found) in [
        ("rpath", "DT_RPATH", dynamic.rpath),
        ("runpath", "DT_RUNPATH", dynamic.runpath),
    ] {
        facts.push(match found {
            Some(path) => fact(name, Value::Text(path), tag),
            None => fact(name, Value::Absent, format!("no {tag}")),
        });
    }

    facts.push(match symtab {
        Some(count) => fact(
            "stripped",
            Value::Flag(false),
            format!(".symtab with {count} symbols"),
        ),
        None => fact("stripped", Value::Flag(true), "no .symtab"),
    });
}

/// The dynamic section's flags and search paths.
fn elf_dynamic<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
    data: &[u8],
) -> Result<Dynamic, String> {
    let endian = file.endian();
    let sections = file.elf_section_table();
    let mut found = Dynamic::default();
    let Some((entries, link)) = sections
        .dynamic(endian, data)
        .map_err(|error| error.to_string())?
    else {
        return Ok(found);
    };
    let strings = sections.strings(endian, data, link).ok();
    let text = |value: u64| -> Option<String> {
        let offset = u32::try_from(value).ok()?;
        let bytes = strings.as_ref()?.get(offset).ok()?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    };
    for entry in entries {
        let tag = entry.d_tag(endian);
        let value: u64 = entry.d_val(endian).into();
        if tag == elf::DT_BIND_NOW {
            found.bind_now.push("DT_BIND_NOW");
        } else if tag == elf::DT_FLAGS {
            if elf::DynamicFlags(value).contains(elf::DF_BIND_NOW) {
                found.bind_now.push("DT_FLAGS BIND_NOW");
            }
        } else if tag == elf::DT_FLAGS_1 {
            let flags = elf::DynamicFlags1(value);
            if flags.contains(elf::DF_1_NOW) {
                found.bind_now.push("DT_FLAGS_1 NOW");
            }
            found.pie_flag = flags.contains(elf::DF_1_PIE);
        } else if tag == elf::DT_RPATH {
            found.rpath = text(value);
        } else if tag == elf::DT_RUNPATH {
            found.runpath = text(value);
        }
    }
    Ok(found)
}

/// The names `.dynsym` imports, those `.symtab` defines, and how many
/// symbols `.symtab` has (`None`: none, the file stripped).
fn elf_symbol_names<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
) -> (Vec<String>, Vec<String>, Option<usize>) {
    let endian = file.endian();
    let names = |table: &object::read::elf::SymbolTable<'_, Elf>, undefined: bool| -> Vec<String> {
        let strings = table.strings();
        table
            .iter()
            .filter(|symbol| symbol.is_undefined(endian) == undefined)
            .filter_map(|symbol| symbol.name(endian, strings).ok())
            .filter(|name| !name.is_empty())
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect()
    };
    let dynamic = file.elf_dynamic_symbol_table();
    let table = file.elf_symbol_table();
    let symtab = (!table.is_empty()).then(|| table.len());
    (names(dynamic, true), names(table, false), symtab)
}

/// The x86 feature bits of the GNU property note
/// (`GNU_PROPERTY_X86_FEATURE_1_AND`), if the file has one.
fn elf_x86_features<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'_, Elf>,
    data: &[u8],
) -> Option<u32> {
    let endian = file.endian();
    for section in file.elf_section_table().iter() {
        let Ok(Some(mut notes)) = section.notes(endian, data) else {
            continue;
        };
        while let Ok(Some(note)) = notes.next() {
            let Some(mut properties) = note.gnu_properties(endian) else {
                continue;
            };
            while let Ok(Some(property)) = properties.next() {
                if property.pr_type() == elf::GNU_PROPERTY_X86_FEATURE_1_AND {
                    return property.data_u32(endian).ok();
                }
            }
        }
    }
    None
}

fn pe_facts<Pe: ImageNtHeaders>(data: &[u8], wide: bool) -> Result<Vec<Fact>, String> {
    let file = PeFile::<Pe>::parse(data).map_err(|error| error.to_string())?;
    let headers = file.nt_headers();
    let flags = headers.optional_header().dll_characteristics();
    let characteristics = headers.file_header().characteristics.get(LE);
    let has = |flag: pe::DllFlags| flags.contains(flag);
    let source = |name: &str, set: bool| {
        format!(
            "DllCharacteristics {name} {}",
            if set { "set" } else { "clear" }
        )
    };
    let mut facts = Vec::new();
    let nx = has(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT);
    facts.push(fact("nx", Value::Flag(nx), source("NX_COMPAT", nx)));
    let dynamic = has(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE);
    let stripped = characteristics.contains(pe::IMAGE_FILE_RELOCS_STRIPPED);
    let mut aslr_source = source("DYNAMIC_BASE", dynamic);
    if stripped {
        aslr_source.push_str("; IMAGE_FILE_RELOCS_STRIPPED: no relocations to move it by");
    }
    facts.push(fact("aslr", Value::Flag(dynamic && !stripped), aslr_source));
    let high = has(pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA);
    facts.push(if wide {
        fact(
            "high_entropy_va",
            Value::Flag(high),
            source("HIGH_ENTROPY_VA", high),
        )
    } else {
        fact(
            "high_entropy_va",
            Value::Absent,
            "PE32: a 32-bit address space has no high-entropy addresses",
        )
    });
    let cfg = has(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF);
    facts.push(fact("cfg", Value::Flag(cfg), source("GUARD_CF", cfg)));
    facts.push(if wide {
        fact(
            "safeseh",
            Value::Absent,
            "PE32+: exceptions are table-based (.pdata), SafeSEH does not apply",
        )
    } else if has(pe::IMAGE_DLLCHARACTERISTICS_NO_SEH) {
        fact(
            "safeseh",
            Value::Absent,
            "DllCharacteristics NO_SEH set: the image has no exception handlers",
        )
    } else {
        safe_seh(&file, data)
    });
    Ok(facts)
}

/// A PE32's `SafeSEH`: whether its load configuration lists its exception
/// handlers (`SEHandlerTable`, `SEHandlerCount`).
fn safe_seh<Pe: ImageNtHeaders>(file: &PeFile<'_, Pe>, data: &[u8]) -> Fact {
    // `SEHandlerTable` and `SEHandlerCount` in IMAGE_LOAD_CONFIG_DIRECTORY32.
    const TABLE: usize = 0x40;
    const COUNT: usize = 0x44;
    let config = file
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        .filter(|directory| directory.virtual_address.get(LE) != 0)
        .and_then(|directory| directory.data(data, &file.section_table()).ok());
    let Some(config) = config else {
        return fact(
            "safeseh",
            Value::Flag(false),
            "no load configuration directory: no handler table",
        );
    };
    let word = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = config.get(at..at + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    };
    match (word(TABLE), word(COUNT)) {
        (Some(table), Some(count)) if table != 0 && count != 0 => fact(
            "safeseh",
            Value::Flag(true),
            format!("load configuration SEHandlerTable {table:#x}, SEHandlerCount {count}"),
        ),
        (Some(_), Some(count)) => fact(
            "safeseh",
            Value::Flag(false),
            format!("load configuration SEHandlerCount {count}, no handler table"),
        ),
        _ => fact(
            "safeseh",
            Value::Flag(false),
            "load configuration too short for SEHandlerTable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        std::fs::read(path).expect("the fixture reads")
    }

    fn value<'a>(facts: &'a [Fact], name: &str) -> &'a Value {
        &facts
            .iter()
            .find(|fact| fact.name == name)
            .expect("the fact is there")
            .value
    }

    #[test]
    fn the_debuggee_reads_as_readelf_shows_it() {
        // readelf -lWd: GNU_STACK RW, GNU_RELRO without BIND_NOW, ET_DYN
        // with FLAGS_1 PIE; __stack_chk_fail imported; .symtab kept; no
        // *_chk, no RPATH or RUNPATH, no X86_FEATURE_1_AND.
        let facts = checksec(&fixture("debuggee-x86_64.elf")).expect("an ELF file");
        assert_eq!(value(&facts, "nx"), &Value::Flag(true));
        assert_eq!(value(&facts, "pie"), &Value::Flag(true));
        assert_eq!(value(&facts, "relro"), &Value::Text("partial".to_owned()));
        assert_eq!(value(&facts, "canary"), &Value::Flag(true));
        assert_eq!(value(&facts, "fortify"), &Value::Names(Vec::new()));
        assert_eq!(value(&facts, "rpath"), &Value::Absent);
        assert_eq!(value(&facts, "stripped"), &Value::Flag(false));
        assert_eq!(value(&facts, "ibt"), &Value::Flag(false));
    }

    #[test]
    fn pe_files_read_their_dll_characteristics() {
        let wide = checksec(&fixture("program-x86_64.exe")).expect("a PE32+ file");
        assert_eq!(value(&wide, "safeseh"), &Value::Absent);
        let narrow = checksec(&fixture("program-i686.exe")).expect("a PE32 file");
        assert_eq!(value(&narrow, "high_entropy_va"), &Value::Absent);
        // MinGW-w64's ld sets NX_COMPAT and DYNAMIC_BASE by default.
        for facts in [&wide, &narrow] {
            assert_eq!(value(facts, "nx"), &Value::Flag(true));
            assert_eq!(value(facts, "aslr"), &Value::Flag(true));
        }
    }
}

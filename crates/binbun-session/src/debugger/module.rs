//! The module check: whether the module the program has where the
//! project's binary should be is the binary's build, before the first
//! breakpoint is written into it. Its build-id (`NT_GNU_BUILD_ID`, from
//! the ELF header and note segments it has in memory) against the
//! binary's; where either has none, the bytes at each breakpoint's address
//! against the file's.

use binbun_debugger::Error;
use binbun_debugger::target::Target;

use super::file::build_id;
use crate::{Session, project};

/// How many bytes at an address are compared with the file's.
const COMPARED: usize = 16;

/// The most bytes of note segments read.
const NOTES_LIMIT: u64 = 4096;

/// The most program headers read.
const PROGRAM_HEADERS: u16 = 128;

/// A loadable segment's program header type.
const PT_LOAD: u32 = 1;

/// An ELF image in the program: its slide and build-id, if it has one.
pub(super) type LiveImage = (u64, Option<Vec<u8>>);

/// What the build-ids say of a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The same build-id.
    Same,
    /// Another build-id.
    Other,
    /// The module or the binary has none (or the module's headers do not
    /// read): the bytes at each address decide.
    Unknown,
}

/// Why a module is not the binary.
pub(super) fn another_build(session: &Session) -> String {
    format!(
        "this process runs another build of {}",
        project::file_name(session.path())
    )
}

/// Whether the module the program has at `slide` (live less static) is
/// the binary's build, by build-id.
///
/// # Errors
///
/// The target's, reading its memory.
pub(super) fn verdict(
    session: &Session,
    target: &mut Target,
    slide: u64,
) -> Result<Verdict, Error> {
    let (Some(ours), Some(image)) = (build_id(session), session.image()) else {
        return Ok(Verdict::Unknown);
    };
    let header = image.base.wrapping_add(slide);
    Ok(match live_build_id(target, header, slide)? {
        Some(theirs) if theirs == ours => Verdict::Same,
        Some(_) => Verdict::Other,
        None => Verdict::Unknown,
    })
}

/// Whether the program's bytes at the binary's static `address` (live at
/// `slide` more) are the file's; `None` if the file has none there.
///
/// # Errors
///
/// The target's, reading its memory.
pub(super) fn same_bytes(
    session: &Session,
    target: &mut Target,
    slide: u64,
    address: u64,
) -> Result<Option<bool>, Error> {
    let Some(image) = session.image() else {
        return Ok(None);
    };
    let Some(segment) = image.segment(address) else {
        return Ok(None);
    };
    let at = usize::try_from(address - segment.start).unwrap_or(usize::MAX);
    let Some(file) = segment.bytes.get(at..) else {
        return Ok(None);
    };
    let file = file.get(..COMPARED).unwrap_or(file);
    if file.is_empty() {
        return Ok(None);
    }
    let mut live = vec![0; file.len()];
    let read = target.read_memory(address.wrapping_add(slide), &mut live)?;
    Ok(Some(live.get(..read) == Some(file)))
}

/// The build-id of the ELF image whose header the program has at
/// `header`, its addresses `slide` more than its file's: from its
/// `PT_NOTE` segments; `None` if it has none, or the header is not a
/// 64-bit little-endian ELF one.
pub(super) fn live_build_id(
    target: &mut Target,
    header: u64,
    slide: u64,
) -> Result<Option<Vec<u8>>, Error> {
    live_image(target, header, Some(slide)).map(|image| image.and_then(|(_, id)| id))
}

/// The slide (live less static) and build-id of the ELF image whose
/// header the program has at `header`: `slide` if given, else from the
/// headers (the header less the address its file's first segment, which
/// holds it, has); `None` if the header is not a 64-bit little-endian ELF
/// one, or does not read.
pub(super) fn live_image(
    target: &mut Target,
    header: u64,
    slide: Option<u64>,
) -> Result<Option<LiveImage>, Error> {
    let mut ehdr = [0; 64];
    if target.read_memory(header, &mut ehdr)? < ehdr.len()
        || ehdr.get(..6) != Some(b"\x7fELF\x02\x01".as_slice())
    {
        return Ok(None);
    }
    let (Some(phoff), Some(entsize), Some(count)) = (
        u64_at(&ehdr, 0x20),
        u16_at(&ehdr, 0x36),
        u16_at(&ehdr, 0x38),
    ) else {
        return Ok(None);
    };
    if entsize != 56 || count > PROGRAM_HEADERS {
        return Ok(None);
    }
    let mut phdrs = vec![0; usize::from(count) * 56];
    if target.read_memory(header.wrapping_add(phoff), &mut phdrs)? < phdrs.len() {
        return Ok(None);
    }
    let phdrs = phdrs.as_chunks::<56>().0;
    let slide = slide.or_else(|| {
        phdrs
            .iter()
            .find(|phdr| {
                u32_at(phdr.as_slice(), 0) == Some(PT_LOAD) && u64_at(phdr.as_slice(), 8) == Some(0)
            })
            .and_then(|phdr| u64_at(phdr.as_slice(), 0x10))
            .map(|vaddr| header.wrapping_sub(vaddr))
    });
    let Some(slide) = slide else {
        return Ok(None);
    };
    for phdr in phdrs {
        const PT_NOTE: u32 = 4;
        if u32_at(phdr, 0) != Some(PT_NOTE) {
            continue;
        }
        let (Some(vaddr), Some(size)) = (u64_at(phdr, 0x10), u64_at(phdr, 0x20)) else {
            continue;
        };
        let mut notes = vec![0; usize::try_from(size.min(NOTES_LIMIT)).unwrap_or(0)];
        let read = target.read_memory(vaddr.wrapping_add(slide), &mut notes)?;
        notes.truncate(read);
        if let Some(id) = gnu_build_id(&notes) {
            return Ok(Some((slide, Some(id))));
        }
    }
    Ok(Some((slide, None)))
}

/// The `NT_GNU_BUILD_ID` note's descriptor in `notes`, if one is there.
fn gnu_build_id(mut notes: &[u8]) -> Option<Vec<u8>> {
    const NT_GNU_BUILD_ID: u32 = 3;
    let padded = |size: u32| usize::try_from(size).ok()?.checked_next_multiple_of(4);
    while notes.len() >= 12 {
        let (name_size, desc_size, kind) =
            (u32_at(notes, 0)?, u32_at(notes, 4)?, u32_at(notes, 8)?);
        let name_end = 12usize.checked_add(padded(name_size)?)?;
        let desc_end = name_end.checked_add(padded(desc_size)?)?;
        let name = notes.get(12..12 + usize::try_from(name_size).ok()?)?;
        if kind == NT_GNU_BUILD_ID && name == b"GNU\0" {
            let desc = notes.get(name_end..name_end + usize::try_from(desc_size).ok()?)?;
            return Some(desc.to_vec());
        }
        notes = notes.get(desc_end..)?;
    }
    None
}

/// The little-endian `u64` at `at`.
fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// The little-endian `u32` at `at`.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The little-endian `u16` at `at`.
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::gnu_build_id;

    #[test]
    fn the_build_id_note_is_found_past_others() {
        let mut notes = Vec::new();
        // An ABI tag first (type 1, name "GNU", 16 bytes of descriptor).
        notes.extend_from_slice(&[4, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0]);
        notes.extend_from_slice(b"GNU\0");
        notes.extend_from_slice(&[0; 16]);
        // Then the build-id: 3 bytes, padded to 4.
        notes.extend_from_slice(&[4, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0]);
        notes.extend_from_slice(b"GNU\0");
        notes.extend_from_slice(&[0xab, 0xcd, 0xef, 0]);
        assert_eq!(gnu_build_id(&notes), Some(vec![0xab, 0xcd, 0xef]));
        // Cut short, none.
        assert_eq!(gnu_build_id(&notes[..notes.len() - 6]), None);
    }
}

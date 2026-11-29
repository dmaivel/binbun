//! Memory, in live addresses: read by 4 KiB page into a cache per
//! generation (`x` when the stub offers `binary-upload+`, else `m`), a page
//! that does not read whole split into the parts that do; written with
//! `X`, else `M`, dropping the cache. [`LiveMemory`] is a stopped
//! program's address space as binbun's analyses read one; its regions come
//! from `/proc/<pid>/maps`, read through the stub's host I/O (`vFile`),
//! since gdbserver has no memory map for Linux processes.

use std::cell::RefCell;
use std::collections::BTreeMap;

use binbun_semantics::core::memory::{Memory, Permissions, ReadError, Region};
use gdb_remote::Request;
use gdb_remote::hex;
use gdb_remote::reply::{
    self, BinaryUpload, FileReply, Probe, Status, Unexpected, binary_capacity, hex_capacity,
};
use gdb_remote::request::{FileRequest, open_flags};

use crate::Error;
use crate::target::{Target, check, refused, unexpected_reply};

type Result<T, E = Error> = std::result::Result<T, E>;

/// The bytes read at a time, and cached together.
pub const PAGE: u64 = 4096;
/// The most bytes of `/proc/<pid>/maps` read.
pub const MAPS_LIMIT: usize = 4 << 20;
/// What a request writing memory (`X`, `M`) or a `vFile:pread` reply
/// carries besides its data, at most.
const HEADER: usize = 64;

/// A page as far as it reads.
#[derive(Clone, Debug)]
enum Page {
    Whole(Vec<u8>),
    Partial(Vec<Option<u8>>),
    Unreadable,
}

impl Page {
    /// The byte at `offset`, if it reads.
    fn byte(&self, offset: usize) -> Option<u8> {
        match self {
            Self::Whole(bytes) => bytes.get(offset).copied(),
            Self::Partial(bytes) => bytes.get(offset).copied().flatten(),
            Self::Unreadable => None,
        }
    }

    /// Copies into `buffer` from `offset` up to the first byte that does
    /// not read: how many.
    fn copy(&self, offset: usize, buffer: &mut [u8]) -> usize {
        let mut count = 0;
        for (at, slot) in buffer.iter_mut().enumerate() {
            match self.byte(offset + at) {
                Some(byte) => *slot = byte,
                None => break,
            }
            count += 1;
        }
        count
    }

    /// The offsets around `offset` that read, if it does.
    fn run(&self, offset: usize) -> Option<(usize, usize)> {
        self.byte(offset)?;
        let start = (0..offset)
            .rev()
            .take_while(|&at| self.byte(at).is_some())
            .last()
            .unwrap_or(offset);
        let end = (offset..page_size())
            .take_while(|&at| self.byte(at).is_some())
            .last()
            .map_or(offset, |last| last + 1);
        Some((start, end))
    }
}

fn page_size() -> usize {
    usize::try_from(PAGE).unwrap_or(usize::MAX)
}

/// A mapping of the program's address space, as `/proc/<pid>/maps` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// Its first address.
    pub start: u64,
    /// The address after its last.
    pub end: u64,
    /// Its permissions.
    pub permissions: Permissions,
    /// Its offset in the file mapped.
    pub offset: u64,
    /// The file mapped, or what it is (`[stack]`, `[heap]`), if anything.
    pub path: Option<String>,
}

/// The mappings in the text of `/proc/<pid>/maps`; lines that do not read
/// are skipped.
pub fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines().filter_map(parse_mapping).collect()
}

/// `start-end perms offset dev inode [path]`.
fn parse_mapping(line: &str) -> Option<Mapping> {
    let mut fields = line.splitn(6, ' ');
    let (start, end) = fields.next()?.split_once('-')?;
    let perms = fields.next()?.as_bytes();
    let offset = u64::from_str_radix(fields.next()?, 16).ok()?;
    let _device = fields.next()?;
    let _inode = fields.next()?;
    let path = fields
        .next()
        .map(str::trim_start)
        .filter(|path| !path.is_empty())
        .map(str::to_owned);
    Some(Mapping {
        start: u64::from_str_radix(start, 16).ok()?,
        end: u64::from_str_radix(end, 16).ok()?,
        permissions: Permissions {
            read: perms.first() == Some(&b'r'),
            write: perms.get(1) == Some(&b'w'),
            execute: perms.get(2) == Some(&b'x'),
        },
        offset,
        path,
    })
}

/// What was read of memory in one generation.
#[derive(Clone, Debug, Default)]
pub(crate) struct MemoryCache {
    pages: BTreeMap<u64, Page>,
    mappings: Mappings,
}

/// The mappings, as far as asked.
#[derive(Clone, Debug, Default)]
enum Mappings {
    #[default]
    Unread,
    /// The stub cannot say.
    Unknown,
    Read(Vec<Mapping>),
}

/// A stopped program's memory as binbun's analyses read it, through the
/// target's cache; live addresses.
#[derive(Debug)]
pub struct LiveMemory<'a> {
    target: RefCell<&'a mut Target>,
}

impl Memory for LiveMemory<'_> {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<usize, ReadError> {
        self.target
            .borrow_mut()
            .read_cached(address, buffer)
            .map_err(|_| ReadError)
    }

    /// The mapping `address` is in; without the mappings (a stub without
    /// host I/O), the bytes around it that read in its page, said readable
    /// only.
    fn region(&self, address: u64) -> Option<Region> {
        self.target.borrow_mut().region(address).ok().flatten()
    }
}

impl Target {
    /// The program's memory at the current stop, for binbun's analyses.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], or [`Error::Exited`].
    pub fn memory(&mut self) -> Result<LiveMemory<'_>> {
        self.stopped()?;
        Ok(LiveMemory {
            target: RefCell::new(self),
        })
    }

    /// Reads into `buffer` from `address`, up to the first byte that does
    /// not read: how many did.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], [`Error::Exited`]; else the connection's (an
    /// address the stub cannot read is not an error).
    pub fn read_memory(&mut self, address: u64, buffer: &mut [u8]) -> Result<usize> {
        self.stopped()?;
        self.read_cached(address, buffer)
    }

    /// Writes `data` at `address` (`X`, else `M`), and drops the memory
    /// read.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] if the stub cannot write there;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn write_memory(&mut self, address: u64, data: &[u8]) -> Result<()> {
        self.stopped()?;
        self.memory.pages.clear();
        // Escaped binary data may double; hexadecimal doubles.
        let chunk = binary_capacity(self.packet_limit(), HEADER).max(1);
        let mut at = address;
        for part in data.chunks(chunk) {
            self.write_part(at, part)?;
            at = at.wrapping_add(part.len() as u64);
        }
        Ok(())
    }

    fn write_part(&mut self, address: u64, data: &[u8]) -> Result<()> {
        if self.write_binary != Probe::No {
            let request = Request::WriteMemoryBinary {
                address,
                data: data.to_vec(),
            };
            let reply = self.exchange(&request)?;
            if self.write_binary.note(&reply) == Probe::Yes {
                return check(request.name(), request.expects(), &reply).map(drop);
            }
        }
        self.ask(&Request::WriteMemory {
            address,
            data: data.to_vec(),
        })
        .map(drop)
    }

    /// The program's mappings at the current stop, from `/proc/<pid>/maps`
    /// through the stub's host I/O; `None` if the stub cannot say (no
    /// process id, or no `vFile`).
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] if the stub cannot open or read the file;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn mappings(&mut self) -> Result<Option<Vec<Mapping>>> {
        self.stopped()?;
        self.cached_mappings()
            .map(|mappings| mappings.map(<[Mapping]>::to_vec))
    }

    fn cached_mappings(&mut self) -> Result<Option<&[Mapping]>> {
        if matches!(self.memory.mappings, Mappings::Unread) {
            self.memory.mappings = match self.read_maps()? {
                Some(mappings) => Mappings::Read(mappings),
                None => Mappings::Unknown,
            };
        }
        Ok(match &self.memory.mappings {
            Mappings::Read(mappings) => Some(mappings),
            Mappings::Unread | Mappings::Unknown => None,
        })
    }

    fn read_maps(&mut self) -> Result<Option<Vec<Mapping>>> {
        let Some(pid) = self.pid else {
            return Ok(None);
        };
        let text = self.read_target_file(&format!("/proc/{pid}/maps"), MAPS_LIMIT)?;
        Ok(text.map(|text| parse_maps(&String::from_utf8_lossy(&text))))
    }

    /// The file at `path` on the stub's machine (`/proc/<pid>/personality`),
    /// read whole through its host I/O (`vFile`); `None` if the stub has no
    /// host I/O.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] if the stub cannot open or read the file;
    /// [`Error::Protocol`] if it is longer than `limit` bytes;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn read_target_file(&mut self, path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        self.stopped()?;
        let reply = self.exchange(&Request::File(FileRequest::Open {
            path: path.as_bytes().to_vec(),
            flags: open_flags::O_RDONLY,
            mode: 0,
        }))?;
        if reply.is_empty() {
            return Ok(None);
        }
        let fd = file_result(path, &reply)?;
        let text = self.read_open(fd, path, limit);
        let closed = self
            .exchange(&Request::File(FileRequest::Close { fd }))
            .and_then(|reply| file_result(path, &reply));
        let text = text?;
        closed?;
        Ok(Some(text))
    }

    /// The open file `fd` (`path`) read to its end (`vFile:pread`), up to
    /// `limit` bytes.
    fn read_open(&mut self, fd: u64, path: &str, limit: usize) -> Result<Vec<u8>> {
        let count = binary_capacity(self.packet_limit(), HEADER).max(1) as u64;
        let mut data = Vec::new();
        loop {
            let reply = self.exchange(&Request::File(FileRequest::Pread {
                fd,
                count,
                offset: data.len() as u64,
            }))?;
            let reply = FileReply::parse(&reply)
                .map_err(|error| Error::Protocol(format!("vFile:pread reply: {error}")))?;
            reply
                .result()
                .map_err(|errno| Error::Refused(format!("vFile:pread: errno {errno}")))?;
            let part = reply.attachment.unwrap_or_default();
            if part.is_empty() {
                return Ok(data);
            }
            data.extend_from_slice(&part);
            if data.len() > limit {
                return Err(Error::Protocol(format!(
                    "{path} is longer than {limit} bytes"
                )));
            }
        }
    }

    /// The region `address` is in: its mapping, else the bytes around it
    /// that read in its page (readable only, as far as known).
    fn region(&mut self, address: u64) -> Result<Option<Region>> {
        if let Some(mappings) = self.cached_mappings()? {
            return Ok(mappings
                .iter()
                .find(|mapping| mapping.start <= address && address < mapping.end)
                .map(|mapping| Region {
                    start: mapping.start,
                    end: mapping.end,
                    permissions: mapping.permissions,
                }));
        }
        let base = address & !(PAGE - 1);
        let offset = usize::try_from(address - base).unwrap_or_default();
        let run = self.page(base)?.run(offset);
        Ok(run.map(|(start, end)| Region {
            start: base + start as u64,
            end: base + end as u64,
            permissions: Permissions {
                read: true,
                write: false,
                execute: false,
            },
        }))
    }

    /// Reads into `buffer` from `address` through the cache, up to the
    /// first byte that does not read.
    pub(crate) fn read_cached(&mut self, address: u64, buffer: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < buffer.len() {
            let Some(at) = address.checked_add(done as u64) else {
                break;
            };
            let base = at & !(PAGE - 1);
            let offset = usize::try_from(at - base).unwrap_or_default();
            let wanted = (buffer.len() - done).min(page_size() - offset);
            let page = self.page(base)?;
            let Some(into) = buffer.get_mut(done..done + wanted) else {
                break;
            };
            let count = page.copy(offset, into);
            done += count;
            if count < wanted {
                break;
            }
        }
        Ok(done)
    }

    /// The page at `base`, read if not yet in this generation.
    fn page(&mut self, base: u64) -> Result<&Page> {
        if !self.memory.pages.contains_key(&base) {
            let page = self.read_page(base)?;
            self.memory.pages.insert(base, page);
        }
        self.memory
            .pages
            .get(&base)
            .ok_or_else(|| Error::Protocol("a page read was not kept".to_owned()))
    }

    /// The page at `base`: whole, or the readable bytes from its start and
    /// up to its end.
    fn read_page(&mut self, base: u64) -> Result<Page> {
        let size = page_size();
        if let Some(bytes) = self.read_exact(base, size)? {
            return Ok(Page::Whole(bytes));
        }
        let prefix = self.readable_prefix(base, size)?;
        let suffix = match base.checked_add(PAGE) {
            Some(end) => self.readable_suffix(end, size - prefix.len())?,
            None => Vec::new(),
        };
        if prefix.is_empty() && suffix.is_empty() {
            return Ok(Page::Unreadable);
        }
        let mut bytes = vec![None; size];
        for (slot, byte) in bytes.iter_mut().zip(&prefix) {
            *slot = Some(*byte);
        }
        for (slot, byte) in bytes.iter_mut().rev().zip(suffix.iter().rev()) {
            *slot = Some(*byte);
        }
        Ok(Page::Partial(bytes))
    }

    /// The bytes that read from `address` on, `failing` bytes from it
    /// known not to: the longest such read, halving.
    fn readable_prefix(&mut self, address: u64, failing: usize) -> Result<Vec<u8>> {
        let Some(mut good) = self.read_exact(address, 1)? else {
            return Ok(Vec::new());
        };
        let (mut low, mut high) = (1, failing);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            match self.read_exact(address, middle)? {
                Some(bytes) => {
                    good = bytes;
                    low = middle;
                }
                None => high = middle,
            }
        }
        Ok(good)
    }

    /// The bytes that read up to `end`, the `failing` bytes before it
    /// known not to: the longest such read, halving.
    fn readable_suffix(&mut self, end: u64, failing: usize) -> Result<Vec<u8>> {
        if failing == 0 {
            return Ok(Vec::new());
        }
        let Some(mut good) = self.read_exact(end - 1, 1)? else {
            return Ok(Vec::new());
        };
        let (mut low, mut high) = (1, failing);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            match self.read_exact(end - middle as u64, middle)? {
                Some(bytes) => {
                    good = bytes;
                    low = middle;
                }
                None => high = middle,
            }
        }
        Ok(good)
    }

    /// `length` bytes at `address`, in as many requests as the packet
    /// limit needs; `None` if any part does not read whole.
    fn read_exact(&mut self, address: u64, length: usize) -> Result<Option<Vec<u8>>> {
        // `m` doubles in hexadecimal, `x` at most doubles escaped.
        let chunk = hex_capacity(self.packet_limit()).max(1);
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let at = address.wrapping_add(data.len() as u64);
            let want = (length - data.len()).min(chunk);
            match self.read_once(at, want)? {
                Some(bytes) if bytes.len() == want => data.extend_from_slice(&bytes),
                Some(_) | None => return Ok(None),
            }
        }
        Ok(Some(data))
    }

    /// One read of `length` bytes at `address`: `None` if the stub cannot.
    fn read_once(&mut self, address: u64, length: usize) -> Result<Option<Vec<u8>>> {
        let length = length as u64;
        if let Some(dialect) = self.binary {
            let request = Request::ReadMemoryBinary { address, length };
            let reply = self.exchange(&request)?;
            match request.expects().check(&reply) {
                Err(Unexpected::Unsupported) => self.binary = None,
                // An address that does not read.
                Err(Unexpected::Error(_)) => return Ok(None),
                // LLDB's way: `OK` is no bytes.
                Err(Unexpected::Ok) if dialect == BinaryUpload::Lldb => {
                    return Ok(Some(Vec::new()));
                }
                Ok(body) => {
                    return reply::parse_binary_memory(body, dialect)
                        .map(Some)
                        .map_err(|error| Error::Protocol(format!("x reply: {error}")));
                }
                Err(unexpected) => return Err(unexpected_reply(request.name(), unexpected)),
            }
        }
        let request = Request::ReadMemory { address, length };
        let reply = self.exchange(&request)?;
        let digits = match request.expects().check(&reply) {
            Ok(digits) => digits,
            // An address that does not read.
            Err(Unexpected::Error(_)) => return Ok(None),
            Err(unexpected) => return Err(unexpected_reply(request.name(), unexpected)),
        };
        let mut bytes = Vec::new();
        hex::read_bytes(&mut bytes, digits)
            .map_err(|error| Error::Protocol(format!("m reply: {error}")))?;
        Ok(Some(bytes))
    }
}

/// A `vFile` reply's result, its error said for `path`.
fn file_result(path: &str, reply: &[u8]) -> Result<u64> {
    if let Some(Status::Error(code)) = Status::parse(reply) {
        return Err(refused("vFile", code));
    }
    FileReply::parse(reply)
        .map_err(|error| Error::Protocol(format!("vFile reply: {error}")))?
        .result()
        .map_err(|errno| Error::Refused(format!("{path}: errno {errno}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_lines_read_their_range_permissions_offset_and_path() {
        let text = "555555554000-555555555000 r--p 00000000 103:06 28983109                  /tmp/debuggee\n\
                    7ffff7fbc000-7ffff7fbe000 r-xp 00001000 00:00 0                          [vdso]\n\
                    7ffff7fc0000-7ffff7fc2000 rw-p 00000000 00:00 0 \n\
                    not a mapping\n";
        let mappings = parse_maps(text);
        assert_eq!(
            mappings,
            [
                Mapping {
                    start: 0x5555_5555_4000,
                    end: 0x5555_5555_5000,
                    permissions: Permissions {
                        read: true,
                        write: false,
                        execute: false
                    },
                    offset: 0,
                    path: Some("/tmp/debuggee".to_owned()),
                },
                Mapping {
                    start: 0x7fff_f7fb_c000,
                    end: 0x7fff_f7fb_e000,
                    permissions: Permissions {
                        read: true,
                        write: false,
                        execute: true
                    },
                    offset: 0x1000,
                    path: Some("[vdso]".to_owned()),
                },
                Mapping {
                    start: 0x7fff_f7fc_0000,
                    end: 0x7fff_f7fc_2000,
                    permissions: Permissions {
                        read: true,
                        write: true,
                        execute: false
                    },
                    offset: 0,
                    path: None,
                },
            ]
        );
    }

    #[test]
    fn a_partial_page_copies_up_to_its_hole_and_says_its_runs() {
        let mut bytes = vec![None; page_size()];
        for (at, slot) in bytes.iter_mut().enumerate().take(16) {
            *slot = Some(u8::try_from(at).unwrap());
        }
        bytes[page_size() - 1] = Some(0xff);
        let page = Page::Partial(bytes);
        let mut buffer = [0u8; 32];
        assert_eq!(page.copy(10, &mut buffer), 6);
        assert_eq!(buffer[..6], [10, 11, 12, 13, 14, 15]);
        assert_eq!(page.copy(16, &mut buffer), 0);
        assert_eq!(page.run(3), Some((0, 16)));
        assert_eq!(page.run(16), None);
        assert_eq!(
            page.run(page_size() - 1),
            Some((page_size() - 1, page_size()))
        );
        assert_eq!(Page::Unreadable.run(0), None);
        assert_eq!(
            Page::Whole(vec![0; page_size()]).run(5),
            Some((0, page_size()))
        );
    }
}

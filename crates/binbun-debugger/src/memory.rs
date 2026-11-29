//! Memory, in live addresses: read by 4 KiB page into a cache per
//! generation (`x` when the stub offers `binary-upload+`, else `m`), a page
//! that does not read whole split into the parts that do; written with
//! `X`, else `M`, dropping the cache. [`LiveMemory`] is a stopped
//! program's address space as binbun's analyses read one; its regions come
//! from `/proc/<pid>/maps`, read through the stub's host I/O (`vFile`),
//! since gdbserver has no memory map for Linux processes.
//!
//! Each mapping is of a [`Kind`] ([`Target::regions`]): the main image's,
//! a library's, another file's, the heap, a stack, the kernel's.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

/// What a mapping holds, by its path (pwndbg's `vmmap` kinds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The main image's file.
    Image,
    /// A shared object: one the dynamic linker lists, or named as shared
    /// objects are (`libc.so.6`).
    Library,
    /// Another file mapped.
    File,
    /// `[heap]`.
    Heap,
    /// `[stack]`, or a thread's `[stack:N]`.
    Stack,
    /// The vDSO and the vsyscall page.
    Vdso,
    /// The kernel's data for the vDSO (`[vvar]`, `[vvar_vclock]`).
    Vvar,
    /// Anonymous memory, or what else the kernel names.
    Anonymous,
}

impl Kind {
    /// Its name: `image`, `library`, `file`, `heap`, `stack`, `vdso`,
    /// `vvar`, `anonymous`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Library => "library",
            Self::File => "file",
            Self::Heap => "heap",
            Self::Stack => "stack",
            Self::Vdso => "vdso",
            Self::Vvar => "vvar",
            Self::Anonymous => "anonymous",
        }
    }
}

impl Mapping {
    /// Whether `address` is in it.
    pub fn holds(&self, address: u64) -> bool {
        self.start <= address && address < self.end
    }

    /// The file it maps, if it maps one (its path is not the kernel's
    /// name, `[heap]`).
    pub fn file(&self) -> Option<&str> {
        self.path.as_deref().filter(|path| !path.starts_with('['))
    }

    /// Its kind by its path: the main image's when its real path is
    /// `image`; a library's when it is one of `libraries` (real paths) or
    /// named as shared objects are; the kernel's names.
    pub fn kind(&self, image: Option<&Path>, libraries: &[PathBuf]) -> Kind {
        let Some(path) = &self.path else {
            return Kind::Anonymous;
        };
        if path.starts_with('[') {
            return match path.as_str() {
                "[heap]" => Kind::Heap,
                "[stack]" => Kind::Stack,
                "[vdso]" | "[vsyscall]" => Kind::Vdso,
                _ if path.starts_with("[stack:") => Kind::Stack,
                _ if path.starts_with("[vvar") => Kind::Vvar,
                _ => Kind::Anonymous,
            };
        }
        let real = real_path(path);
        if image == Some(real.as_path()) {
            return Kind::Image;
        }
        let name = Path::new(path)
            .file_name()
            .map(|name| name.to_string_lossy());
        if libraries.contains(&real) || name.is_some_and(|name| shared_object(&name)) {
            return Kind::Library;
        }
        Kind::File
    }
}

/// `path` with its links resolved, as far as it exists here (else as it
/// is).
pub fn real_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Whether a file's `name` is a shared object's: `.so`, then any number
/// of `.N` versions (`libc.so.6`, `libfoo.so`).
fn shared_object(name: &str) -> bool {
    let mut name = name;
    loop {
        #[allow(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "shared objects are named `.so`, lower case"
        )]
        if name.ends_with(".so") {
            return true;
        }
        match name.rsplit_once('.') {
            Some((head, version))
                if !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                name = head;
            }
            _ => return false,
        }
    }
}

/// Where the program's files are, at a stop: the main image's real path,
/// and the modules' (real path, base).
#[derive(Debug, Default)]
pub(crate) struct Places {
    /// The main image's file: the mapping holding the entry's, else the
    /// target's program.
    pub(crate) image: Option<PathBuf>,
    /// The libraries the dynamic linker lists.
    pub(crate) libraries: Vec<PathBuf>,
    /// Every module with its base, the main image first.
    pub(crate) bases: Vec<(PathBuf, u64)>,
}

/// Where an address is, as the mappings say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    /// The mappings are unknown (the stub cannot say them).
    Unknown,
    /// No mapping holds it.
    Unmapped,
    /// In a mapping with these permissions, of this kind.
    Mapped {
        permissions: Permissions,
        kind: Kind,
    },
}

/// The mappings in the text of `/proc/<pid>/maps`; lines that do not read
/// are skipped.
pub fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines().filter_map(parse_mapping).collect()
}

/// The mapping of `mappings` (by address, as `/proc/<pid>/maps` lists
/// them) holding `address`.
pub(crate) fn mapping_at(mappings: &[Mapping], address: u64) -> Option<&Mapping> {
    let after = mappings.partition_point(|mapping| mapping.start <= address);
    mappings
        .get(after.checked_sub(1)?)
        .filter(|mapping| mapping.holds(address))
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
    places: Option<Arc<Places>>,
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

    /// The program's mappings at the current stop ([`Self::mappings`]),
    /// each with its kind: the main image's file is the mapping's holding
    /// the entry (`AT_ENTRY`), else the target's program; the libraries
    /// are those the dynamic linker lists ([`Self::modules`]). `None` if
    /// the stub cannot say the mappings.
    ///
    /// # Errors
    ///
    /// As [`Self::mappings`], [`Self::entry`] and [`Self::modules`].
    pub fn regions(&mut self) -> Result<Option<Vec<(Mapping, Kind)>>> {
        self.stopped()?;
        if self.cached_mappings()?.is_none() {
            return Ok(None);
        }
        let places = self.places()?;
        Ok(self.cached_mappings()?.map(|mappings| {
            mappings
                .iter()
                .map(|mapping| {
                    let kind = mapping.kind(places.image.as_deref(), &places.libraries);
                    (mapping.clone(), kind)
                })
                .collect()
        }))
    }

    /// Where `address` is, as the mappings say.
    pub(crate) fn placement(&mut self, address: u64) -> Result<Placement> {
        if self.cached_mappings()?.is_none() {
            return Ok(Placement::Unknown);
        }
        let places = self.places()?;
        let Some(mappings) = self.cached_mappings()? else {
            return Ok(Placement::Unknown);
        };
        Ok(match mapping_at(mappings, address) {
            Some(mapping) => Placement::Mapped {
                permissions: mapping.permissions,
                kind: mapping.kind(places.image.as_deref(), &places.libraries),
            },
            None => Placement::Unmapped,
        })
    }

    /// Where the program's files are at this stop, read once per
    /// generation.
    pub(crate) fn places(&mut self) -> Result<Arc<Places>> {
        if let Some(places) = &self.memory.places {
            return Ok(Arc::clone(places));
        }
        let entry = self.entry()?;
        let from_entry = match (entry, self.cached_mappings()?) {
            (Some(entry), Some(mappings)) => mapping_at(mappings, entry)
                .and_then(|mapping| mapping.path.as_deref())
                .map(real_path),
            _ => None,
        };
        let image = from_entry.or_else(|| {
            Some(self.program.as_str())
                .filter(|program| !program.is_empty())
                .map(real_path)
        });
        let modules = self.modules()?;
        let libraries: Vec<PathBuf> = modules
            .libraries
            .iter()
            .filter(|library| !library.name.is_empty())
            .map(|library| real_path(&library.name))
            .collect();
        let bases = modules
            .main
            .iter()
            .chain(&modules.libraries)
            .filter(|module| !module.name.is_empty())
            .map(|module| (real_path(&module.name), module.base))
            .collect();
        let places = Arc::new(Places {
            image,
            libraries,
            bases,
        });
        self.memory.places = Some(Arc::clone(&places));
        Ok(places)
    }

    pub(crate) fn cached_mappings(&mut self) -> Result<Option<&[Mapping]>> {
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
            return Ok(mapping_at(mappings, address).map(|mapping| Region {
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
    fn a_mapping_is_of_its_kind_by_its_path() {
        let kind = |path: Option<&str>| {
            let mapping = Mapping {
                start: 0x1000,
                end: 0x2000,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: false,
                },
                offset: 0,
                path: path.map(str::to_owned),
            };
            mapping.kind(
                Some(Path::new("/nonexistent/prog")),
                &[PathBuf::from("/nonexistent/plugin.bin")],
            )
        };
        assert_eq!(kind(None), Kind::Anonymous);
        assert_eq!(kind(Some("[heap]")), Kind::Heap);
        assert_eq!(kind(Some("[stack]")), Kind::Stack);
        assert_eq!(kind(Some("[stack:1234]")), Kind::Stack);
        assert_eq!(kind(Some("[vdso]")), Kind::Vdso);
        assert_eq!(kind(Some("[vsyscall]")), Kind::Vdso);
        assert_eq!(kind(Some("[vvar]")), Kind::Vvar);
        assert_eq!(kind(Some("[vvar_vclock]")), Kind::Vvar);
        assert_eq!(kind(Some("[anon:glibc]")), Kind::Anonymous);
        assert_eq!(kind(Some("/nonexistent/prog")), Kind::Image);
        // Listed by the dynamic linker, whatever its name.
        assert_eq!(kind(Some("/nonexistent/plugin.bin")), Kind::Library);
        // Named as shared objects are.
        assert_eq!(kind(Some("/usr/lib/libc.so.6")), Kind::Library);
        assert_eq!(kind(Some("/opt/libfoo.so")), Kind::Library);
        assert_eq!(kind(Some("/opt/libfoo.so.1.2.30")), Kind::Library);
        assert_eq!(kind(Some("/opt/libfoo.so.1.x")), Kind::File);
        assert_eq!(kind(Some("/opt/libfoo.so.")), Kind::File);
        assert_eq!(kind(Some("/opt/notes.sock")), Kind::File);
        assert_eq!(kind(Some("/usr/lib/locale/locale-archive")), Kind::File);
    }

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

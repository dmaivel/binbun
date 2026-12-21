//! What the whole-program analyses found of a binary, kept on disk between
//! runs ([`Cache`]): the recovered program, the functions' summaries, the
//! references, and what callers read under each set of assumptions and
//! passes disabled ([`Callers`](crate::decompile::Callers)). A
//! [`Database`](crate::Database) given a cache reads each from it when it
//! is there and writes it there once computed, so the next run on the same
//! binary decompiles a first function at once.
//!
//! An entry is found by a key hashing everything its result depends on:
//! binbun's build ([`build`]: its version, the format of the entries, and
//! the executable or library running it), the binary's bytes, the debug
//! information read for it, the type databases added to binbun's own, and
//! per entry the seeds and corrections recovery took, the user's types,
//! the passes disabled and the assumptions. An entry is one file: a magic
//! number, its key, and the result encoded (postcard) and compressed
//! (zstd). One that does not read back (damaged, cut short, another key's)
//! is ignored and written again. The folder is bounded: past its limit,
//! the entries read longest ago are removed first.

use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use serde::Serialize;
use serde::de::DeserializeOwned;

/// The format of the entries: raise it whenever what an entry holds or
/// how it is encoded changes without binbun's version changing.
const FORMAT: u32 = 3;

/// The first bytes of every entry.
const MAGIC: &[u8; 8] = b"binbunAC";

/// The bytes a cache holds at most unless told otherwise
/// ([`Cache::with_limit`]).
pub const LIMIT: u64 = 1 << 30;

/// The environment variable that, set (to anything), turns the cache off
/// ([`Cache::standard`]).
pub const NO_CACHE: &str = "BINBUN_NO_CACHE";

/// The analysis cache for one binary: a folder, and what identifies the
/// binary and the binbun reading it.
#[derive(Clone, PartialEq, Eq)]
pub struct Cache {
    dir: PathBuf,
    limit: u64,
    /// binbun's build, the binary's bytes, the debug information's file.
    origin: [u8; 32],
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("dir", &self.dir)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

/// What an entry is found by: its kind (in its file's name) and the hash
/// of what it depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    kind: &'static str,
    hash: [u8; 32],
}

impl Key {
    /// The key of the entry of kind `kind` that depends on what this one
    /// does and on what `more` adds.
    pub(crate) fn then(&self, kind: &'static str, more: impl FnOnce(&mut Hasher)) -> Self {
        let mut hasher = Hasher::new(kind);
        hasher.bytes(&self.hash);
        more(&mut hasher);
        Self {
            kind,
            hash: hasher.finish(),
        }
    }
}

/// What a key hashes, each part told from the next.
pub(crate) struct Hasher(blake3::Hasher);

impl Hasher {
    fn new(kind: &str) -> Self {
        let mut hasher = Self(blake3::Hasher::new());
        hasher.text(kind);
        hasher
    }

    /// Adds `bytes`, with their length.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        self.0.update(&(bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    /// Adds `text`.
    pub(crate) fn text(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    /// Adds `value`.
    pub(crate) fn number(&mut self, value: u64) {
        self.0.update(&value.to_le_bytes());
    }

    /// Adds `value`'s `Debug` text, which must be the same for equal
    /// values (no hash map in it).
    pub(crate) fn debug(&mut self, value: &dyn fmt::Debug) {
        struct Length<'h>(&'h mut blake3::Hasher, u64);
        impl fmt::Write for Length<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.0.update(text.as_bytes());
                self.1 += text.len() as u64;
                Ok(())
            }
        }
        let mut writer = Length(&mut self.0, 0);
        // Writing to a hasher does not fail.
        let _ = fmt::write(&mut writer, format_args!("{value:?}"));
        let length = writer.1;
        self.number(length);
    }

    fn finish(&self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

impl Cache {
    /// The cache in `dir` for the binary whose image is `file` (its bytes:
    /// a universal file's slice's) read with the debug information in the
    /// file `debug`, if any (known by its path, size and time of change).
    pub fn new(dir: impl Into<PathBuf>, file: &[u8], debug: Option<&Path>) -> Self {
        let mut hasher = Hasher::new("origin");
        hasher.bytes(&build());
        hasher.bytes(blake3::hash(file).as_bytes());
        match debug {
            Some(debug) => {
                hasher.number(1);
                file_identity(&mut hasher, debug);
            }
            None => hasher.number(0),
        }
        Self {
            dir: dir.into(),
            limit: LIMIT,
            origin: hasher.finish(),
        }
    }

    /// [`Self::new`] in binbun's own folder
    /// ([`binbun_paths::Place::Analyses`]); `None` where [`NO_CACHE`] is
    /// set or there is no such folder.
    pub fn standard(file: &[u8], debug: Option<&Path>) -> Option<Self> {
        if std::env::var_os(NO_CACHE).is_some() {
            return None;
        }
        let dir = binbun_paths::Place::Analyses.path()?;
        Some(Self::new(dir, file, debug))
    }

    /// The cache holding at most `bytes` (past them, the entries read
    /// longest ago are removed).
    #[must_use]
    pub fn with_limit(mut self, bytes: u64) -> Self {
        self.limit = bytes;
        self
    }

    /// Its folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The key of the entry of kind `kind` that depends on the binary and
    /// on what `more` adds; the type databases added to binbun's own are
    /// in every key.
    pub(crate) fn key(&self, kind: &'static str, more: impl FnOnce(&mut Hasher)) -> Key {
        let mut hasher = Hasher::new(kind);
        hasher.bytes(&self.origin);
        type_databases(&mut hasher);
        more(&mut hasher);
        Key {
            kind,
            hash: hasher.finish(),
        }
    }

    /// The file of the entry `key`.
    fn path(&self, key: &Key) -> PathBuf {
        let mut name = String::with_capacity(key.kind.len() + 1 + 64);
        name.push_str(key.kind);
        name.push('-');
        for byte in key.hash {
            // Writing to a string does not fail.
            let _ = write!(name, "{byte:02x}");
        }
        self.dir.join(name)
    }

    /// The entry `key`, if it is there and reads back; marked as read now.
    pub(crate) fn load<T: DeserializeOwned>(&self, key: &Key) -> Option<T> {
        let path = self.path(key);
        let mut file = File::open(&path).ok()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        let value = decode(&bytes, key);
        match value {
            Some(_) => {
                let _ = file.set_modified(SystemTime::now());
            }
            None => {
                let _ = fs::remove_file(&path);
            }
        }
        value
    }

    /// Writes `value` as the entry `key` (replacing any), then removes the
    /// entries read longest ago while the cache holds more than its limit
    /// (never the one just written).
    /// A cache that cannot be written is left as it is.
    pub(crate) fn store<T: Serialize>(&self, key: &Key, value: &T) {
        static WRITTEN: AtomicU64 = AtomicU64::new(0);
        let Ok(encoded) = postcard::to_stdvec(value) else {
            return;
        };
        let mut bytes = Vec::with_capacity(encoded.len() / 4 + MAGIC.len() + 32);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&key.hash);
        ruzstd::encoding::compress(
            encoded.as_slice(),
            &mut bytes,
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        if fs::create_dir_all(&self.dir).is_err() {
            return;
        }
        let _ = binbun_paths::tag_cache(&self.dir);
        // Written aside and renamed: a reader never sees half an entry.
        let temporary = self.dir.join(format!(
            ".writing-{}-{}",
            std::process::id(),
            WRITTEN.fetch_add(1, Ordering::Relaxed)
        ));
        let written = File::create(&temporary).and_then(|mut file| file.write_all(&bytes));
        let path = self.path(key);
        if written.is_err() || fs::rename(&temporary, &path).is_err() {
            let _ = fs::remove_file(&temporary);
            return;
        }
        self.evict(&path);
    }

    /// Removes the entries read longest ago but `kept` (the one just
    /// written) while the cache holds more than its limit.
    fn evict(&self, kept: &Path) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut files: Vec<(SystemTime, u64, PathBuf)> = entries
            .flatten()
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
            .filter(|entry| entry.file_name() != "CACHEDIR.TAG" && entry.path() != kept)
            .filter_map(|entry| {
                let meta = entry.metadata().ok()?;
                meta.is_file()
                    .then_some(())
                    .and_then(|()| Some((meta.modified().ok()?, meta.len(), entry.path())))
            })
            .collect();
        let mut total: u64 = files.iter().map(|(_, size, _)| size).sum::<u64>()
            + fs::metadata(kept).map_or(0, |meta| meta.len());
        if total <= self.limit {
            return;
        }
        files.sort();
        for (_, size, path) in files {
            if total <= self.limit {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(size);
            }
        }
    }
}

/// The value of the entry `key` in its file's `bytes`, if they are one.
fn decode<T: DeserializeOwned>(bytes: &[u8], key: &Key) -> Option<T> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let rest = rest.strip_prefix(&key.hash)?;
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(rest).ok()?;
    let mut encoded = Vec::new();
    decoder.read_to_end(&mut encoded).ok()?;
    postcard::from_bytes(&encoded).ok()
}

/// What tells binbun's builds apart: its version, [`FORMAT`], and the
/// executable or library running this code (its path, size and time of
/// change: a build of another source is another file), computed once.
pub fn build() -> [u8; 32] {
    static BUILD: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut hasher = Hasher::new("build");
        hasher.text(env!("CARGO_PKG_VERSION"));
        hasher.number(u64::from(FORMAT));
        match module() {
            Some(module) => file_identity(&mut hasher, &module),
            None => hasher.number(0),
        }
        hasher.finish()
    });
    *BUILD
}

/// The file of the executable or shared library this code is in: on
/// Linux the mapping holding it (a Python extension's, not Python's),
/// elsewhere the executable.
fn module() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let address = module as *const () as usize;
        let maps = fs::read_to_string("/proc/self/maps").ok()?;
        let found = maps.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let (start, end) = fields.next()?.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            let path = fields.nth(4)?;
            ((start..end).contains(&address) && path.starts_with('/')).then(|| PathBuf::from(path))
        });
        if found.is_some() {
            return found;
        }
    }
    std::env::current_exe().ok()
}

/// Adds what tells the file at `path` apart from another or from itself
/// changed: its absolute path, size and time of change (nothing more where
/// it cannot be read).
fn file_identity(hasher: &mut Hasher, path: &Path) {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    hasher.text(&path.to_string_lossy());
    match fs::metadata(&path) {
        Ok(meta) => {
            hasher.number(meta.len());
            let changed = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0, |since| since.as_nanos());
            hasher.bytes(&changed.to_le_bytes());
        }
        Err(_) => hasher.number(u64::MAX),
    }
}

/// Adds the type databases added to binbun's own
/// ([`binbun_typedb::database_dir`]): each file's name, size and time of
/// change.
fn type_databases(hasher: &mut Hasher) {
    let mut files: Vec<(String, u64, u128)> = binbun_typedb::database_dir()
        .and_then(|dir| fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            let changed = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0, |since| since.as_nanos());
            Some((
                entry.file_name().to_string_lossy().into_owned(),
                meta.len(),
                changed,
            ))
        })
        .collect();
    files.sort();
    hasher.number(files.len() as u64);
    for (name, size, changed) in files {
        hasher.text(&name);
        hasher.number(size);
        hasher.bytes(&changed.to_le_bytes());
    }
}

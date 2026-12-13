//! The analysis cache ([`binbun::cache`]): a database given one decompiles
//! as one without; what it keeps is found again only under the same
//! binary, assumptions and user types; a damaged entry is ignored and
//! written again.

#![allow(clippy::unwrap_used, reason = "test helpers fail loudly")]

use std::fs;
use std::path::{Path, PathBuf};

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::cache::Cache;
use binbun::corrections::Corrections;
use binbun::decompile::{Assumptions, Options};
use binbun::user::{UserTypes, data_model};
use binbun_loader::Image;
use binbun_typedb::c::Scope;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// An empty folder of its own for the test `name`.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("binbun-cache-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn database<'a>(image: &'a Image<'a>, cache: Option<Cache>) -> Database<'a> {
    Database::with_cache(image, Seeds::ALL, None, Corrections::default(), cache).unwrap()
}

/// Every function's C under `assume`, one after another.
fn c(database: &Database<'_>, assume: Assumptions) -> String {
    let options = Options {
        style: Some("kr".to_owned()),
        assume,
        ..Options::default()
    };
    let mut all = String::new();
    database.decompile_all(
        &options,
        |output| output,
        |output| {
            if let Ok(decompiled) = output.result
                && let Some(c) = decompiled.c
            {
                all.push_str(&c.text);
            }
        },
    );
    all
}

/// The entries of kind `kind` in `dir`.
fn entries(dir: &Path, kind: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&format!("{kind}-")))
        })
        .collect();
    found.sort();
    found
}

#[test]
fn the_cached_database_decompiles_as_the_computed_one() {
    let dir = folder("same");
    let data = fixture("program-x86_64.elf");
    let image = Image::parse(&data).unwrap();
    for assume in [Assumptions::ALL, Assumptions::NONE] {
        let computed = c(&database(&image, None), assume);
        let first = c(
            &database(&image, Some(Cache::new(&dir, &data, None))),
            assume,
        );
        let again = c(
            &database(&image, Some(Cache::new(&dir, &data, None))),
            assume,
        );
        assert!(computed.contains("loop_sum("), "{computed}");
        assert_eq!(first, computed, "{assume}: written");
        assert_eq!(again, computed, "{assume}: read back");
    }
    assert_eq!(entries(&dir, "program").len(), 1);
    assert_eq!(entries(&dir, "references").len(), 1);
    // One entry per assumption set.
    assert_eq!(entries(&dir, "callers").len(), 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn another_binary_is_analysed_again() {
    let dir = folder("binary");
    for name in ["program-x86_64.elf", "enums-x86_64.elf"] {
        let data = fixture(name);
        let image = Image::parse(&data).unwrap();
        let cached = c(
            &database(&image, Some(Cache::new(&dir, &data, None))),
            Assumptions::ALL,
        );
        assert_eq!(
            cached,
            c(&database(&image, None), Assumptions::ALL),
            "{name}"
        );
    }
    assert_eq!(entries(&dir, "program").len(), 2);
    assert_eq!(entries(&dir, "callers").len(), 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_users_types_are_part_of_what_callers_read() {
    let dir = folder("user");
    let data = fixture("enums-x86_64.elf");
    let image = Image::parse(&data).unwrap();
    let user = |database: &Database<'_>| {
        let mut scope = Scope::new(data_model(&image), None);
        scope
            .define("enum state { IDLE = 1, BUSY = 2, DONE = 3, GONE = 4, LOST = 5 };")
            .unwrap();
        let entry = database
            .function(database.find_function("status").unwrap())
            .unwrap()
            .entry;
        let ty = scope.declaration("enum state status(void)").unwrap().ty;
        let mut user = UserTypes::new(scope.into_types(), 64);
        user.set_prototype(entry, ty);
        user
    };
    let plain = c(
        &database(&image, Some(Cache::new(&dir, &data, None))),
        Assumptions::ALL,
    );
    let typed = database(&image, Some(Cache::new(&dir, &data, None)));
    typed.set_user(user(&typed));
    let typed = c(&typed, Assumptions::ALL);
    let computed = database(&image, None);
    computed.set_user(user(&computed));
    assert_eq!(typed, c(&computed, Assumptions::ALL));
    assert_ne!(typed, plain);
    assert_eq!(entries(&dir, "callers").len(), 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_damaged_entry_is_ignored_and_written_again() {
    let dir = folder("damaged");
    let data = fixture("program-x86_64.elf");
    let image = Image::parse(&data).unwrap();
    let computed = c(&database(&image, None), Assumptions::ALL);
    c(
        &database(&image, Some(Cache::new(&dir, &data, None))),
        Assumptions::ALL,
    );
    let mut damaged = Vec::new();
    for kind in ["program", "references", "callers"] {
        for path in entries(&dir, kind) {
            let mut bytes = fs::read(&path).unwrap();
            // Cut short, and its last bytes changed.
            bytes.truncate(bytes.len() * 2 / 3);
            if let Some(last) = bytes.last_mut() {
                *last ^= 0xff;
            }
            fs::write(&path, &bytes).unwrap();
            damaged.push((path, bytes));
        }
    }
    let again = c(
        &database(&image, Some(Cache::new(&dir, &data, None))),
        Assumptions::ALL,
    );
    assert_eq!(again, computed);
    for (path, bytes) in damaged {
        assert_ne!(fs::read(&path).unwrap(), bytes, "{}", path.display());
    }
    // Garbage under an entry's name.
    for path in entries(&dir, "callers") {
        fs::write(&path, b"not an entry").unwrap();
    }
    let again = c(
        &database(&image, Some(Cache::new(&dir, &data, None))),
        Assumptions::ALL,
    );
    assert_eq!(again, computed);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_oldest_entries_go_past_the_limit() {
    let dir = folder("limit");
    let data = fixture("program-x86_64.elf");
    let image = Image::parse(&data).unwrap();
    let small = Cache::new(&dir, &data, None).with_limit(1);
    let computed = c(&database(&image, None), Assumptions::ALL);
    assert_eq!(
        c(&database(&image, Some(small)), Assumptions::ALL),
        computed
    );
    // Each entry written evicts every older one: the last alone is left.
    let left = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name() != "CACHEDIR.TAG")
        .count();
    assert_eq!(left, 1);
    fs::remove_dir_all(&dir).unwrap();
}

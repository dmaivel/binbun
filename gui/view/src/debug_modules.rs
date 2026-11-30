//! The Modules panel: the program's modules at its stop, the main image
//! first, each with its base, size, slide and identity (its build-id; the
//! project's binary said to be the project's build or another), the
//! memory map's regions folded under it (permissions, range, kind), and
//! the regions of no module (heap, stack, anonymous memory) after them.
//! A stub without a memory map shows the modules alone and says why; one
//! without the dynamic linker's list, the main image and why.
//!
//! Read at a stop only while the panel shows (the Debugger's
//! `Read::Modules`); the last stop's stay greyed while the program runs
//! and after it ended, until the next run.

use std::collections::HashSet;

#[cfg(target_os = "linux")]
use binbun_session::debugger::{LoadedModule, Matched, ModuleMap, Region};
use binbun_session::debugger::{Read, Reply, Request};

use crate::debug::{DebugState, DebugView};

/// A module's identity against the project's binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// The project's binary, its build.
    Project,
    /// The project's binary's name, another build: breakpoints are not
    /// set in it.
    AnotherBuild,
    /// Any other module.
    Other,
}

/// A module as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleInfo {
    /// Its path.
    pub path: String,
    /// Its file name.
    pub name: String,
    /// Its lowest mapped address, else its slide.
    pub base: u64,
    /// The span of its regions, if the map was read.
    pub size: Option<u64>,
    /// What is added to its file's addresses.
    pub slide: u64,
    /// Its build-id (lowercase hex), from the live headers.
    pub build_id: Option<String>,
    /// Its identity against the project's binary.
    pub identity: Identity,
}

/// A region of the memory map as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    /// Its first address.
    pub start: u64,
    /// The address past its last.
    pub end: u64,
    /// Its permissions (`r-x`).
    pub permissions: String,
    /// Its kind's name (`image`, `library`, `file`, `heap`, `stack`,
    /// `vdso`, `vvar`, `anonymous`).
    pub kind: &'static str,
    /// The file mapped, or what it is (`[stack]`), if anything.
    pub path: Option<String>,
    /// The module it is of, by its index.
    pub module: Option<usize>,
}

/// The modules and the memory map read at a stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleMapView {
    /// The main image first, then the libraries in the linker's order.
    pub modules: Vec<ModuleInfo>,
    /// Why no library is listed, if none is.
    pub unlisted: Option<String>,
    /// The regions, else why the stub gives no memory map.
    pub regions: Result<Vec<RegionInfo>, String>,
}

#[cfg(target_os = "linux")]
impl From<&LoadedModule> for ModuleInfo {
    fn from(module: &LoadedModule) -> Self {
        Self {
            path: module.path.clone(),
            name: module.name.clone(),
            base: module.base,
            size: module.size,
            slide: module.slide,
            build_id: module.build_id.clone(),
            identity: match module.matched {
                Matched::Project => Identity::Project,
                Matched::AnotherBuild => Identity::AnotherBuild,
                Matched::Other => Identity::Other,
            },
        }
    }
}

#[cfg(target_os = "linux")]
impl From<&Region> for RegionInfo {
    fn from(region: &Region) -> Self {
        Self {
            start: region.start,
            end: region.end,
            permissions: region.permissions.clone(),
            kind: region.kind.as_str(),
            path: region.path.clone(),
            module: region.module,
        }
    }
}

#[cfg(target_os = "linux")]
impl From<&ModuleMap> for ModuleMapView {
    fn from(map: &ModuleMap) -> Self {
        Self {
            modules: map.modules.iter().map(ModuleInfo::from).collect(),
            unlisted: map.unlisted.clone(),
            regions: map
                .regions
                .as_ref()
                .map(|regions| regions.iter().map(RegionInfo::from).collect())
                .map_err(Clone::clone),
        }
    }
}

/// The Modules panel's state: the last read and the modules opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Modules {
    /// The last read: the stop's generation, and the map or why not.
    read: Option<(u64, Result<ModuleMapView, String>)>,
    /// The generation asked for last.
    asked: Option<u64>,
    /// The modules opened, by path (kept across stops and runs).
    open: HashSet<String>,
}

impl Modules {
    /// A new run: the last one's read forgotten.
    pub fn forget(&mut self) {
        self.read = None;
        self.asked = None;
    }

    /// The reply to the read asked at stop `generation`.
    pub fn replied(&mut self, generation: u64, result: &Result<Reply, String>) {
        let read = match result {
            #[cfg(target_os = "linux")]
            Ok(Reply::Modules(map)) => Ok(ModuleMapView::from(&**map)),
            // Stale: a later stop asks again.
            Ok(_) => return,
            Err(why) => Err(why.clone()),
        };
        self.read = Some((generation, read));
    }

    /// Opens module `path`'s regions, or folds them.
    pub fn toggle(&mut self, path: &str) {
        if !self.open.remove(path) {
            self.open.insert(path.to_owned());
        }
    }
}

/// A row of the panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A module: its index, what it is, whether its regions are open
    /// (`None`: no map to fold).
    Module {
        /// Its index.
        index: usize,
        /// The module.
        module: ModuleInfo,
        /// Its regions open, folded, or none to show.
        open: Option<bool>,
    },
    /// A region under its module.
    Region(RegionInfo),
    /// The header over the regions of no module.
    Others,
    /// A region of no module.
    Other(RegionInfo),
}

/// What the panel shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModulesBody {
    /// The modules, their regions and the others.
    List {
        /// The rows.
        entries: Vec<Entry>,
        /// Why what is missing is (no memory map, no library list).
        notes: Vec<String>,
        /// The stop's now (else the last stop's: greyed).
        live: bool,
    },
    /// Nothing to list.
    Empty {
        /// Why.
        sentence: String,
        /// Whether Run… would fill it.
        run: bool,
    },
}

impl DebugView {
    /// The read of the modules, while stopped and not asked for at this
    /// stop yet; asked from then.
    pub fn modules_request(&mut self) -> Option<Request> {
        let generation = self.stop.as_ref()?.generation;
        if self.modules.asked == Some(generation) {
            return None;
        }
        self.modules.asked = Some(generation);
        Some(Request::Read {
            generation,
            read: Read::Modules,
        })
    }

    /// The Modules panel's body.
    pub fn modules_body(&self) -> ModulesBody {
        let stop = self.stop.as_ref().map(|stop| stop.generation);
        let empty = |sentence: &str, run| ModulesBody::Empty {
            sentence: sentence.to_owned(),
            run,
        };
        let Some((generation, read)) = &self.modules.read else {
            return match &self.state {
                DebugState::Idle => empty("Run a program to see its modules here", true),
                DebugState::Starting => empty("The program is starting", false),
                DebugState::Running | DebugState::Pausing => {
                    empty("The program runs: its modules show when it stops", false)
                }
                DebugState::Stopped => empty("Reading the modules…", false),
                DebugState::Failed(_) => empty("The program did not start", true),
                DebugState::Exited(_)
                | DebugState::Killed(_)
                | DebugState::Terminated
                | DebugState::Detached
                | DebugState::Lost(_) => empty("The program ended", true),
            };
        };
        let live = stop == Some(*generation);
        let map = match read {
            Ok(map) => map,
            Err(why) if live => return empty(&sentence(why), false),
            Err(_) => return empty("The program runs: its modules show when it stops", false),
        };
        let mut entries = Vec::new();
        let regions = map.regions.as_ref().ok();
        for (index, module) in map.modules.iter().enumerate() {
            let own = move || {
                regions
                    .into_iter()
                    .flatten()
                    .filter(move |region| region.module == Some(index))
            };
            let open = regions
                .is_some()
                .then(|| self.modules.open.contains(&module.path));
            entries.push(Entry::Module {
                index,
                module: module.clone(),
                open: open.filter(|_| own().next().is_some()),
            });
            if open == Some(true) {
                entries.extend(own().cloned().map(Entry::Region));
            }
        }
        let others: Vec<Entry> = regions
            .into_iter()
            .flatten()
            .filter(|region| region.module.is_none())
            .cloned()
            .map(Entry::Other)
            .collect();
        if !others.is_empty() {
            entries.push(Entry::Others);
            entries.extend(others);
        }
        let mut notes = Vec::new();
        if let Some(why) = &map.unlisted {
            notes.push(sentence(why));
        }
        if let Err(why) = &map.regions {
            notes.push(sentence(why));
        }
        ModulesBody::List {
            entries,
            notes,
            live,
        }
    }
}

/// `why` as a sentence: its first letter capital.
fn sentence(why: &str) -> String {
    let mut chars = why.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `size` written binbun's way: `5000h`.
pub fn size_text(size: u64) -> String {
    format!("{size:X}h")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use binbun_session::debugger::{Debug, Read, Reason, Reply, Request, State, Stopped};

    use super::{Entry, Identity, ModuleInfo, ModuleMapView, ModulesBody, RegionInfo};
    use crate::debug::DebugView;

    const BINARY: &str = "/repo/tests/fixtures/debuggee-O0-x86_64.elf";
    const LIBC: &str = "/usr/lib/libc.so.6";

    fn module(path: &str, base: u64, identity: Identity) -> ModuleInfo {
        ModuleInfo {
            path: path.into(),
            name: path.rsplit('/').next().unwrap_or(path).into(),
            base,
            size: Some(0x5000),
            slide: base,
            build_id: Some("ac0c8f6e".into()),
            identity,
        }
    }

    fn region(
        start: u64,
        permissions: &str,
        kind: &'static str,
        module: Option<usize>,
    ) -> RegionInfo {
        RegionInfo {
            start,
            end: start + 0x1000,
            permissions: permissions.into(),
            kind,
            path: None,
            module,
        }
    }

    fn map(regions: Result<Vec<RegionInfo>, String>) -> ModuleMapView {
        ModuleMapView {
            modules: vec![
                module(BINARY, 0x5555_5555_4000, Identity::Project),
                module(LIBC, 0x7fff_f7d8_c000, Identity::Other),
            ],
            unlisted: None,
            regions,
        }
    }

    fn the_map() -> Vec<RegionInfo> {
        vec![
            region(0x5555_5555_4000, "r--", "image", Some(0)),
            region(0x5555_5555_5000, "r-x", "image", Some(0)),
            region(0x5555_5555_9000, "rw-", "heap", None),
            region(0x7fff_f7d8_c000, "r--", "library", Some(1)),
            region(0x7fff_f7db_4000, "r-x", "library", Some(1)),
            region(0x7fff_fffd_d000, "rw-", "stack", None),
        ]
    }

    fn stopped(view: &mut DebugView, generation: u64) {
        view.apply(&Debug::State(State::Stopped(Arc::new(Stopped {
            generation,
            thread: Some(1),
            pc: 0x5555_5555_54ed,
            address: Some(0x14ed),
            place: None,
            reason: Reason::Breakpoint { id: 1 },
        }))));
    }

    /// The view at stop 3, `read` replied to the read of the modules (as
    /// the Debugger would, its reply folded in).
    fn read_at_the_stop(read: Result<ModuleMapView, String>) -> DebugView {
        let mut view = DebugView::default();
        view.apply(&Debug::State(State::Starting));
        stopped(&mut view, 3);
        assert!(view.modules_request().is_some());
        view.modules.read = Some((3, read));
        view
    }

    /// The modules are asked for once per stop, and again at the next.
    #[test]
    fn the_modules_are_asked_for_once_per_stop() {
        let mut view = DebugView::default();
        assert!(view.modules_request().is_none());
        stopped(&mut view, 3);
        assert!(matches!(
            view.modules_request(),
            Some(Request::Read {
                generation: 3,
                read: Read::Modules
            })
        ));
        assert!(view.modules_request().is_none());
        stopped(&mut view, 4);
        assert!(matches!(
            view.modules_request(),
            Some(Request::Read { generation: 4, .. })
        ));
    }

    /// Modules fold their regions until opened; the regions of no module
    /// (heap, stack) come after them under their header, in the map's
    /// order.
    #[test]
    fn regions_fold_under_their_module_and_the_others_follow() {
        let mut view = read_at_the_stop(Ok(map(Ok(the_map()))));
        let ModulesBody::List {
            entries,
            notes,
            live,
        } = view.modules_body()
        else {
            panic!("a list");
        };
        assert!(live && notes.is_empty());
        let kinds: Vec<_> = entries
            .iter()
            .map(|entry| match entry {
                Entry::Module { index, open, .. } => format!("module {index} {open:?}"),
                Entry::Region(region) => format!("region {}", region.permissions),
                Entry::Others => "others".to_owned(),
                Entry::Other(region) => format!("other {}", region.kind),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "module 0 Some(false)",
                "module 1 Some(false)",
                "others",
                "other heap",
                "other stack"
            ]
        );

        view.modules.toggle(LIBC);
        let ModulesBody::List { entries, .. } = view.modules_body() else {
            panic!("a list");
        };
        let libc: Vec<_> = entries
            .iter()
            .skip(2)
            .map_while(|entry| match entry {
                Entry::Region(region) => Some(region.start),
                Entry::Module { .. } | Entry::Others | Entry::Other(_) => None,
            })
            .collect();
        assert_eq!(libc, [0x7fff_f7d8_c000, 0x7fff_f7db_4000]);
        assert!(matches!(
            entries[1],
            Entry::Module {
                open: Some(true),
                ..
            }
        ));

        // Folded again.
        view.modules.toggle(LIBC);
        assert!(matches!(
            view.modules_body(),
            ModulesBody::List { ref entries, .. } if entries.len() == 5
        ));
    }

    /// A stub without a memory map: the modules alone, nothing to fold,
    /// and why.
    #[test]
    fn without_a_memory_map_the_modules_show_alone_saying_why() {
        let view = read_at_the_stop(Ok(map(Err(
            "the stub has no host I/O (vFile): no memory map".into(),
        ))));
        let ModulesBody::List { entries, notes, .. } = view.modules_body() else {
            panic!("a list");
        };
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .all(|entry| matches!(entry, Entry::Module { open: None, .. }))
        );
        assert_eq!(notes, ["The stub has no host I/O (vFile): no memory map"]);
    }

    /// The last stop's modules are greyed once the program runs; a new
    /// run forgets them.
    #[test]
    fn the_last_stops_modules_grey_while_running_and_go_with_a_new_run() {
        let mut view = read_at_the_stop(Ok(map(Ok(the_map()))));
        view.apply(&Debug::State(State::Running));
        assert!(matches!(
            view.modules_body(),
            ModulesBody::List { live: false, .. }
        ));
        view.apply(&Debug::State(State::Starting));
        assert!(matches!(
            view.modules_body(),
            ModulesBody::Empty { run: false, .. }
        ));
    }

    /// A refused read says why at its stop; a stale reply changes
    /// nothing.
    #[test]
    fn a_refused_read_says_why_and_a_stale_one_is_dropped() {
        let mut view = DebugView::default();
        stopped(&mut view, 3);
        view.modules.replied(3, &Ok(Reply::Stale));
        assert_eq!(
            view.modules_body(),
            ModulesBody::Empty {
                sentence: "Reading the modules…".into(),
                run: false
            }
        );
        view.modules.replied(3, &Err("the stub went away".into()));
        assert_eq!(
            view.modules_body(),
            ModulesBody::Empty {
                sentence: "The stub went away".into(),
                run: false
            }
        );
    }
}

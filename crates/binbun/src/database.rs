//! One loaded executable as a program database ([`Database`]): its
//! recovered functions, their names, the type library for its target and
//! its imports' prototypes, and its debug information if given; each
//! function decompiled on demand, or every function as a stream; its
//! cross-references and strings, built once for the whole program when
//! first asked for; the user's types over every other declaration
//! ([`Database::set_user`]).

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, TryLockError};

use binbun_ast::types::{Type as AstType, TypeId, Types};
use binbun_debuginfo::info::DebugModel;
use binbun_decompile::data::Data as _;
use binbun_decompile::itanium::Exceptions;
use binbun_decompile::prototype::Prototypes as _;
use binbun_decompile::typing::{GlobalShape, GlobalType};
use binbun_loader::{Image, Machine};
use binbun_print::c;
use binbun_print::c::Image as _;
use binbun_print::layout::render;
use binbun_print::style::Style;
use binbun_semantics::Declarations;
use binbun_typedb::{LibraryError, TypeLibrary};

use crate::analysis::{Seeds, analyse_corrected, names, type_library};
use crate::cache::{Cache, Hasher, Key};
use crate::calls::CallGraph;
use crate::cfg::{Function, FunctionId, Program};
use crate::corrections::{self, Bounds, Corrections, Item};
use crate::data::ImageData;
use crate::debug::DebugInfo;
use crate::decompile::{
    self, Assumptions, Callers, ImageFacts, Interfaces, L1, Lifted, Lowerer, Options, Output, Pool,
    Prepared, callers_for, callers_on, decompile_l1, exceptions, stream_kept, stream_on,
};
use crate::funclets;
use crate::lift::ImageEnvironment;
use crate::manglings::Manglings;
use crate::progress::Progress;
use crate::prototypes::{Imports, LibraryPrototypes};
use crate::references::References;
use crate::strings::{self, Literal};
use crate::summary::{Summaries, summaries};
use crate::user::{UserPrototypes, UserTypes, data_model};

/// What the whole-program caches are keyed by: the user's types' version,
/// the passes disabled, and the assumptions ([`Callers::assume`]).
type CacheKey = (u64, Vec<String>, Assumptions);

/// Why an image cannot be made a [`Database`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Its type library cannot be loaded ([`type_library`]).
    Library(LibraryError),
    /// binbun cannot decode its machine code yet.
    Unsupported(Machine),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Library(error) => write!(f, "type library: {error}"),
            Self::Unsupported(machine) => write!(f, "cannot decode {machine:?} code yet"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            Self::Unsupported(_) => None,
        }
    }
}

/// A field of a global's type with the references into it
/// ([`Database::global_fields`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalField {
    /// Its offset from the global's start, in bytes.
    pub offset: u64,
    /// Its size in bytes.
    pub bytes: u64,
    /// Its name as the C prints it (`dword_4`, `unknown_8`; an array's
    /// element `[i]`; empty for a value's whole).
    pub name: String,
    /// How many references start in its bytes.
    pub references: usize,
}

/// One loaded executable: its functions as recovery found them, the names
/// of its addresses, the type library for its target, its imports and
/// data; functions are referred to by [`FunctionId`].
#[derive(Debug)]
pub struct Database<'a> {
    image: &'a Image<'a>,
    library: TypeLibrary,
    program: Program,
    /// The names of addresses, from symbols ([`names`]), and functions'
    /// from debug information where they have no symbol.
    names: BTreeMap<u64, String>,
    imports: Imports,
    /// What its symbols' and imports' manglings say ([`Manglings`]).
    manglings: Manglings,
    /// Its debug information, if given ([`Self::with_debug`]).
    debug: Option<DebugInfo>,
    /// The image's data, its addresses named by symbols, else (an import
    /// thunk) by the import.
    data: ImageData<'a>,
    /// Its exceptions' landing pads and how unwinding resumes
    /// ([`exceptions`]).
    exceptions: Exceptions,
    /// What every function does to registers and the stack, once computed.
    summaries: OnceLock<Summaries>,
    /// The cross-references, once built.
    references: OnceLock<References>,
    /// The call graph, once built.
    calls: OnceLock<CallGraph>,
    /// What callers read of each function, once computed per set of
    /// passes disabled and version of the user's types ([`Self::callers`]).
    /// Held only to look up or insert, never while one computes.
    callers: Mutex<BTreeMap<CacheKey, Arc<Callers>>>,
    /// Held while [`Self::callers`] computes (one at a time).
    computing: Mutex<()>,
    /// How far the whole-program pass running has got ([`Self::progress`]).
    progress: Progress,
    /// The user's types ([`Self::set_user`]) and their version.
    user: RwLock<(u64, Arc<UserTypes>)>,
    /// The user's corrections recovery took ([`Self::with_corrections`]).
    corrections: Corrections,
    /// The image's facts recovery started from.
    seeds: Seeds,
    /// Where what the whole-program passes find is kept between runs
    /// ([`Self::with_cache`]), with the key of the recovered program, on
    /// which every other entry depends.
    cache: Option<(Cache, Key)>,
}

impl<'a> Database<'a> {
    /// The functions of `image` recovered from `seeds` ([`analyse`]), with
    /// the type library for its target ([`type_library`]).
    ///
    /// # Errors
    ///
    /// The type library cannot be loaded, or binbun cannot decode the
    /// image's machine code yet.
    pub fn new(image: &'a Image<'a>, seeds: Seeds) -> Result<Self, Error> {
        Self::with_debug(image, seeds, None)
    }

    /// The functions of `image` recovered from `seeds` ([`analyse`]), with
    /// the type library for its target ([`type_library`]) and the image's
    /// `debug` information, if given, as the strongest evidence of its
    /// functions' prototypes and names and their variables
    /// ([`DebugInfo`]).
    ///
    /// # Errors
    ///
    /// The type library cannot be loaded, or binbun cannot decode the
    /// image's machine code yet.
    pub fn with_debug(
        image: &'a Image<'a>,
        seeds: Seeds,
        debug: Option<DebugModel>,
    ) -> Result<Self, Error> {
        Self::with_corrections(image, seeds, debug, Corrections::default())
    }

    /// [`Self::with_debug`] with the user's `corrections` as seeds and
    /// constraints of recovery ([`analyse_corrected`]): with none, the
    /// same database.
    ///
    /// # Errors
    ///
    /// The type library cannot be loaded, or binbun cannot decode the
    /// image's machine code yet.
    pub fn with_corrections(
        image: &'a Image<'a>,
        seeds: Seeds,
        debug: Option<DebugModel>,
        corrections: Corrections,
    ) -> Result<Self, Error> {
        Self::with_cache(image, seeds, debug, corrections, None)
    }

    /// [`Self::with_corrections`] keeping what the whole-program passes
    /// find in `cache` (for the image and debug information given): the
    /// recovered program, the summaries, the references and what callers
    /// read ([`Self::callers_under`]) are read from it where it holds them
    /// and written to it once computed, so a later database of the same
    /// binary starts from them. The same database, cached or not.
    ///
    /// # Errors
    ///
    /// The type library cannot be loaded, or binbun cannot decode the
    /// image's machine code yet.
    pub fn with_cache(
        image: &'a Image<'a>,
        seeds: Seeds,
        debug: Option<DebugModel>,
        corrections: Corrections,
        cache: Option<Cache>,
    ) -> Result<Self, Error> {
        let library = type_library(image).map_err(Error::Library)?;
        let cache = cache.map(|cache| {
            let key = cache.key("program", |hasher| {
                hasher.number(u64::from(seeds.stated));
                hasher.number(u64::from(seeds.pointers));
                hasher.debug(&corrections);
            });
            (cache, key)
        });
        let kept = cache.as_ref().and_then(|(cache, key)| cache.load(key));
        let program = match kept {
            Some(program) => program,
            None => {
                let program = analyse_corrected(image, seeds, &library, &corrections)
                    .map_err(|error| Error::Unsupported(error.0))?;
                if let Some((cache, key)) = &cache {
                    cache.store(key, &program);
                }
                program
            }
        };
        let debug = debug.map(|model| DebugInfo::new(model, image));
        let mut names = names(image);
        if let Some(debug) = &debug {
            let taken = names.values().map(String::as_str).collect();
            let from_debug: Vec<(u64, String)> = debug
                .names(&taken)
                .into_iter()
                .filter(|&(address, _)| {
                    program.function_at(address).is_some()
                        || debug.model().globals.contains_key(&address)
                })
                .map(|(entry, name)| (entry, name.to_owned()))
                .collect();
            for (entry, name) in from_debug {
                names.entry(entry).or_insert(name);
            }
        }
        let imports = Imports::new(image, &program);
        // A driver's entry point that no symbol or debug information names
        // is its `DriverEntry`: what the system calls it as.
        if let Some(entry) = image.entry.filter(|&entry| imports.is_driver_entry(entry))
            && !names.contains_key(&entry)
            && !names.values().any(|name| name == "DriverEntry")
        {
            names.insert(entry, "DriverEntry".to_owned());
        }
        let manglings = Manglings::new(image);
        // Symbols first; an import thunk without one takes its import's.
        let mut data_names = names.clone();
        for (entry, name) in imports.thunk_names() {
            data_names.entry(entry).or_insert_with(|| name.to_owned());
        }
        // A thunk of one of the image's own functions without one takes
        // that function's (a PLT stub of an exported function).
        for (entry, _) in imports.own_thunks() {
            if let Some(name) = data_names.get(&imports.stands_for(entry)).cloned() {
                data_names.entry(entry).or_insert(name);
            }
        }
        let objects = debug.as_ref().map(DebugInfo::objects).unwrap_or_default();
        let exceptions = exceptions(image, imports.thunk_names(), imports.nothrow(&library));
        let data = ImageData::new(image, data_names, &objects, program.data());
        Ok(Self {
            image,
            library,
            program,
            names,
            imports,
            manglings,
            debug,
            data,
            exceptions,
            summaries: OnceLock::new(),
            references: OnceLock::new(),
            calls: OnceLock::new(),
            callers: Mutex::new(BTreeMap::new()),
            computing: Mutex::new(()),
            progress: Progress::default(),
            user: RwLock::new((0, Arc::new(UserTypes::default()))),
            corrections,
            seeds,
            cache,
        })
    }

    /// The image.
    pub fn image(&self) -> &'a Image<'a> {
        self.image
    }

    /// The user's corrections recovery took.
    pub fn corrections(&self) -> &Corrections {
        &self.corrections
    }

    /// The image's facts recovery started from.
    pub fn seeds(&self) -> Seeds {
        self.seeds
    }

    /// Why the bytes at `address` cannot be `item` in the program as
    /// recovered ([`corrections::check_item`]).
    ///
    /// # Errors
    ///
    /// The reason, for the user.
    pub fn check_item(&self, address: u64, item: Item) -> Result<(), String> {
        corrections::check_item(self.image, &self.program, address, item)
    }

    /// Why the function at `entry` cannot have `bounds` in the program as
    /// recovered ([`corrections::check_bounds`]).
    ///
    /// # Errors
    ///
    /// The reason, for the user.
    pub fn check_bounds(&self, entry: u64, bounds: Bounds) -> Result<(), String> {
        corrections::check_bounds(self.image, &self.program, entry, bounds)
    }

    /// The recovered control flow: blocks and functions.
    pub fn program(&self) -> &Program {
        &self.program
    }

    /// The type library for the image's target.
    pub fn library(&self) -> &TypeLibrary {
        &self.library
    }

    /// The names of addresses, from symbols, and functions' from debug
    /// information where they have no symbol.
    pub fn names(&self) -> &BTreeMap<u64, String> {
        &self.names
    }

    /// The name of `address` ([`Self::names`]).
    pub fn name(&self, address: u64) -> Option<&str> {
        self.names.get(&address).map(String::as_str)
    }

    /// The debug information, if given.
    pub fn debug(&self) -> Option<&DebugInfo> {
        self.debug.as_ref()
    }

    /// The image's data, as lowering and the printer read it.
    pub fn data(&self) -> &ImageData<'a> {
        &self.data
    }

    /// Its exceptions' landing pads and how unwinding resumes, as the L2
    /// passes and the structure check read them.
    pub fn exceptions(&self) -> &Exceptions {
        &self.exceptions
    }

    /// The user's types ([`Self::set_user`]) over the prototypes of the
    /// image's imports (declared, else from their manglings) and of the
    /// functions it defines (debug information, declared where they
    /// interpose their exported name, else from their manglings).
    pub fn prototypes(&self) -> UserPrototypes<'_> {
        self.versioned().1
    }

    /// The declared prototypes without the user's types.
    pub fn declared(&self) -> LibraryPrototypes<'_> {
        self.imports
            .prototypes(&self.library, &self.manglings, self.debug.as_ref())
    }

    /// The user's types.
    pub fn user(&self) -> Arc<UserTypes> {
        let user = self.user.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&user.1)
    }

    /// Takes `user` as the user's types: every function decompiled from
    /// now on reads them, and what was found of the whole program under
    /// the old ones is computed again when next asked for, and dropped
    /// then (functions decompiled before are not: decompile again what
    /// the change reaches). It never waits for a computation in progress.
    pub fn set_user(&self, user: UserTypes) {
        let mut state = self.user.write().unwrap_or_else(PoisonError::into_inner);
        state.0 += 1;
        state.1 = Arc::new(user);
    }

    /// The version of the user's types and the prototypes with them, read
    /// together.
    fn versioned(&self) -> (u64, UserPrototypes<'_>) {
        let (version, user) = {
            let state = self.user.read().unwrap_or_else(PoisonError::into_inner);
            (state.0, Arc::clone(&state.1))
        };
        (version, UserPrototypes::new(self.declared(), user))
    }

    /// The registers and intrinsics of the image's architecture, if its
    /// code is lifted.
    pub fn declarations(&self) -> Option<&'static Declarations> {
        ImageEnvironment::new(self.image, &[])
            .ok()
            .map(|environment| environment.declarations())
    }

    /// The functions, in the order recovery made them.
    pub fn functions(&self) -> impl Iterator<Item = (FunctionId, &Function)> {
        self.program.functions.iter()
    }

    /// Function `id`.
    pub fn function(&self, id: FunctionId) -> Option<&Function> {
        self.program.functions.get(id)
    }

    /// The function that starts at `address`.
    pub fn function_at(&self, address: u64) -> Option<FunctionId> {
        self.program.function_at(address)
    }

    /// The function `wanted` names: a symbol, or a hexadecimal address
    /// (`0x` optional), of its entry or of the entry of one of its
    /// [`parts`](Function::parts) (a cold part's symbol names the function
    /// it is a part of).
    ///
    /// # Errors
    ///
    /// No symbol has the name and it is not an address, or no function
    /// or part starts there.
    pub fn find_function(&self, wanted: &str) -> Result<FunctionId, String> {
        let entry = self
            .names
            .iter()
            .find(|(_, name)| *name == wanted)
            .map(|(&address, _)| address)
            .or_else(|| u64::from_str_radix(wanted.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| format!("no function {wanted}"))?;
        self.function_at(entry)
            .or_else(|| {
                self.functions()
                    .find(|(_, function)| function.parts.binary_search(&entry).is_ok())
                    .map(|(id, _)| id)
            })
            .ok_or_else(|| format!("no function at {entry:#x}"))
    }

    /// What every function does to registers and the stack, by entry
    /// ([`summaries`]); computed once (by [`Self::references`], if that
    /// comes first).
    pub fn summaries(&self) -> &Summaries {
        self.summaries.get_or_init(|| {
            self.cached("summaries", |_| {}, || summaries(self.image, &self.program))
        })
    }

    /// The entry of kind `kind` (keyed by the program and what `more`
    /// adds) read from the cache, else `compute`d and written there.
    fn cached<T: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        kind: &'static str,
        more: impl FnOnce(&mut Hasher),
        compute: impl FnOnce() -> T,
    ) -> T {
        let Some((cache, program)) = &self.cache else {
            return compute();
        };
        let key = program.then(kind, more);
        if let Some(kept) = cache.load(&key) {
            return kept;
        }
        let computed = compute();
        cache.store(&key, &computed);
        computed
    }

    /// Every reference to an address in the program, from code and data
    /// ([`References`]); built once, lifting each function once (on
    /// [`decompile::threads`] threads) and keeping the summaries that
    /// computes on the way.
    pub fn references(&self) -> &References {
        self.references.get_or_init(|| {
            let mut found = None;
            let references = self.cached(
                "references",
                |_| {},
                || {
                    let (references, summaries) = References::build(
                        self.image,
                        &self.program,
                        decompile::threads(),
                        &self.progress,
                    );
                    found = Some(summaries);
                    references
                },
            );
            if let Some(summaries) = found {
                self.summaries.get_or_init(|| {
                    if let Some((cache, program)) = &self.cache {
                        cache.store(&program.then("summaries", |_| {}), &summaries);
                    }
                    summaries
                });
            }
            references
        })
    }

    /// How far the whole-program pass running ([`Self::references`], or
    /// a pass of [`Self::callers`]) has got, read from any thread.
    pub fn progress(&self) -> &Progress {
        &self.progress
    }

    /// The string literals of the image's data: those referred to, and
    /// those of at least `min` characters found by scanning
    /// ([`strings::strings`]).
    pub fn strings(&self, min: usize) -> Vec<Literal> {
        strings::strings(self.image, self.references(), &self.data, min)
    }

    /// Which function calls which ([`CallGraph`]), from the recovered
    /// control flow alone; built once.
    pub fn calls(&self) -> &CallGraph {
        self.calls
            .get_or_init(|| CallGraph::build(self.image, &self.program))
    }

    /// What the callers of each function read of it ([`callers`]), the
    /// passes `disabled`, under no assumption: computed once for the whole
    /// program (with the summaries and references, lifting on
    /// [`decompile::threads`] threads), so one function decompiled alone
    /// reads the same as in the whole program.
    pub fn callers(&self, disabled: &[String]) -> Arc<Callers> {
        self.callers_under(Assumptions::NONE, disabled)
    }

    /// [`Self::callers`] under the assumptions `assume`
    /// ([`callers`](decompile::callers)), each set kept apart.
    pub fn callers_under(&self, assume: Assumptions, disabled: &[String]) -> Arc<Callers> {
        let (version, prototypes) = self.versioned();
        self.callers_with(version, &prototypes, disabled, assume, None)
    }

    /// What [`Self::callers_under`] found under `assume` with the passes
    /// `disabled` and the latest user's types it has computed for,
    /// without computing or waiting for a computation: `None` if none is
    /// kept, or one is in progress.
    pub fn known_callers(&self, assume: Assumptions, disabled: &[String]) -> Option<Arc<Callers>> {
        // One in progress: not looked up meanwhile (it may be for newer
        // user types). Another thread looking one up does not count.
        if matches!(self.computing.try_lock(), Err(TryLockError::WouldBlock)) {
            return None;
        }
        let cache = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .iter()
            .filter(|((_, other, under), _)| other.as_slice() == disabled && *under == assume)
            .max_by_key(|((version, ..), _)| *version)
            .map(|(_, callers)| Arc::clone(callers))
    }

    /// [`Self::callers_under`] under the user's types of `version`,
    /// `prototypes`: kept, else found ([`callers_for`]) and kept; `on` a
    /// pool, keeping each function's L1 where given ([`callers_on`]).
    fn callers_with<'s>(
        &'s self,
        version: u64,
        prototypes: &'s UserPrototypes<'_>,
        disabled: &'s [String],
        assume: Assumptions,
        on: Option<(&Pool<'s>, &'s Lifted)>,
    ) -> Arc<Callers> {
        let key: CacheKey = (version, disabled.to_vec(), assume);
        let kept = || {
            let cache = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
            cache.get(&key).map(Arc::clone)
        };
        if let Some(callers) = kept() {
            return callers;
        }
        let _computing = self
            .computing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Another thread may have computed them while this one waited.
        if let Some(callers) = kept() {
            return callers;
        }
        let user = prototypes.user_types();
        let found = self.cached(
            "callers",
            |hasher| {
                if user.is_empty() {
                    hasher.number(0);
                } else {
                    hasher.number(1);
                    hasher.debug(&user.contents());
                }
                hasher.number(disabled.len() as u64);
                for pass in disabled {
                    hasher.text(pass);
                }
                hasher.number(u64::from(assume.bits()));
            },
            || self.compute_callers(prototypes, disabled, assume, on),
        );
        let found = Arc::new(found);
        let mut cache = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
        // What older user types found is never asked for again.
        cache.retain(|(other, ..), _| *other >= version);
        cache.insert(key, Arc::clone(&found));
        found
    }

    /// What callers read under `assume` with the passes `disabled` and the
    /// user's types' `prototypes`, computed ([`callers_for`]); `on` a
    /// pool, keeping each function's L1 where given ([`callers_on`]).
    fn compute_callers<'s>(
        &'s self,
        prototypes: &'s UserPrototypes<'_>,
        disabled: &'s [String],
        assume: Assumptions,
        on: Option<(&Pool<'s>, &'s Lifted)>,
    ) -> Callers {
        let references = self.references();
        match on {
            Some((pool, lifted)) => {
                let lowerer = Lowerer {
                    image: self.image,
                    program: &self.program,
                    summaries: self.summaries(),
                    prototypes,
                    data: &self.data,
                    disabled,
                    threads: decompile::threads(),
                    progress: &self.progress,
                    lifted,
                    assume,
                };
                callers_on(pool, lowerer, references)
            }
            None => callers_for(
                self.image,
                &self.program,
                self.summaries(),
                references,
                prototypes,
                &self.data,
                disabled,
                decompile::threads(),
                assume,
                &self.progress,
            ),
        }
    }

    /// The bytes of the data object (a data symbol with a size, an
    /// import's pointer slot) that holds `address`, if one does.
    pub fn object(&self, address: u64) -> Option<Range<u64>> {
        self.data
            .object(address)
            .map(|object| object.start..object.start.saturating_add(object.size))
    }

    /// The name of `address`: a symbol, else (an import thunk) its
    /// import's, else (an import's pointer slot) its import's with `_ptr`.
    pub fn data_name(&self, address: u64) -> Option<String> {
        self.data.symbol(address)
    }

    /// The first byte of the global object holding `address`: of the
    /// named object holding it ([`Self::object`]), else `address` itself
    /// (data no object names is a global at each address accessed).
    pub fn global_start(&self, address: u64) -> u64 {
        self.data
            .object(address)
            .map_or(address, |object| object.start)
    }

    /// The one type of the global object holding `address` over the whole
    /// program ([`Globals`](binbun_decompile::typing::Globals): every
    /// function's evidence joined, the user's
    /// type and debug information's above all), with the evidence for
    /// why; every function's C declares and accesses the global as it.
    /// From the whole-program callers pass with no pass disabled
    /// ([`Self::callers`], computed on first use). `None` where no
    /// function's code reaches the global (or none of it says more than
    /// its address).
    pub fn global_type(&self, address: u64) -> Option<GlobalType> {
        let start = self.global_start(address);
        self.callers(&[]).schemes.globals().get(start).cloned()
    }

    /// The C declaration of a global of type `ty` (found with `callers`,
    /// whose table holds the structs it names) named `name`, as every
    /// function's C declares it under `style`, without `extern` and the
    /// closing `;` (`struct struct_disable_priv_mode_1 current_user`); a
    /// declared type as the user or debug information states it now.
    /// `None` where the image's code is not lifted or the type is no
    /// longer declared.
    pub fn global_declaration(
        &self,
        callers: &Callers,
        ty: &GlobalType,
        name: &str,
        style: &Style,
    ) -> Option<String> {
        let declarations = self.declarations()?;
        let (types, id) = self.global_table(callers, ty)?;
        let long = self.data.long_width();
        let document = c::declaration(&types, id, name, declarations, style, long).ok()?;
        let text = render(&document, style);
        Some(text.trim_end().trim_end_matches(';').to_owned())
    }

    /// The type `ty` of a global (found with `callers`, whose table holds
    /// the structs it names) in a table of its own, with the structs it
    /// holds or points to, pointers the image's width: a declared type as
    /// the user or debug information states it now. `None` where a
    /// declared type is no longer declared.
    pub fn global_table(&self, callers: &Callers, ty: &GlobalType) -> Option<(Types, TypeId)> {
        let pointer = u16::from(data_model(self.image).pointer) * 8;
        if ty.shape == GlobalShape::Declared {
            let mut types = Types::new(pointer);
            let id = self.prototypes().global(ty.start, &mut types)?;
            Some((types, id))
        } else {
            ty.table(callers.schemes.structs(), pointer)
        }
    }

    /// The name the C gives the global starting at `start` where nothing
    /// names it: IDA's word for its type over the whole program (found
    /// with `callers`: [`Types::vocabulary`], a pointer's `off`; `unk`
    /// where none is known) and its address in hex (`qword_136450`).
    pub fn automatic_global_name(&self, callers: &Callers, start: u64) -> String {
        let word = callers
            .schemes
            .globals()
            .get(start)
            .and_then(|ty| self.global_table(callers, ty))
            .map_or("unk", |(types, id)| types.vocabulary(id, "off"));
        format!("{word}_{start:x}")
    }

    /// The fields of a global of type `ty` (found with `callers`) as a
    /// hex view overlays them: a struct's members (named as the C names
    /// them; the bytes no access reaches too), an array's elements (`[i]`),
    /// else the whole value; each with how many references there are into
    /// its bytes ([`References::within`]: a binary search each, so a
    /// field's count costs a logarithm of the program's references). A
    /// reference counts where it starts: a 16-byte copy of two fields
    /// counts for the first.
    pub fn global_fields(&self, callers: &Callers, ty: &GlobalType) -> Vec<GlobalField> {
        let table = self.global_table(callers, ty);
        let mut fields = Vec::new();
        match table
            .as_ref()
            .and_then(|(types, id)| Some((types, types.get(*id)?)))
        {
            Some((types, AstType::Struct(aggregate) | AstType::Union(aggregate))) => {
                for member in &aggregate.fields {
                    let bytes = types.width(member.ty).map_or(0, |bits| bits / 8);
                    let name = member.name.clone().unwrap_or_else(|| {
                        format!("{}_{:x}", types.vocabulary(member.ty, "ptr"), member.offset)
                    });
                    fields.push((member.offset, bytes, name));
                }
            }
            Some((types, &AstType::Array { element, length })) => {
                let bytes = types.width(element).map_or(0, |bits| bits / 8);
                for index in 0..length.unwrap_or(0) {
                    fields.push((index.saturating_mul(bytes), bytes, format!("[{index}]")));
                }
            }
            Some(_) | None => fields.push((0, ty.size, String::new())),
        }
        let references = self.references();
        fields
            .into_iter()
            .filter(|&(_, bytes, _)| bytes > 0)
            .map(|(offset, bytes, name)| {
                let first = ty.start.saturating_add(offset);
                GlobalField {
                    offset,
                    bytes,
                    name,
                    references: references.within(first..first.saturating_add(bytes)).len(),
                }
            })
            .collect()
    }

    /// Function `id` decompiled under `options`, with the interfaces of
    /// the program's functions found once for the whole program
    /// ([`Self::callers`], with the summaries and the references), as the
    /// whole program decompiles it ([`Self::decompile_all`]), so it is the
    /// same; a later function (under the same passes disabled) costs only
    /// its own work.
    pub fn decompile(&self, id: FunctionId, options: &Options) -> Output {
        if self.function(id).is_none() {
            return Output {
                id,
                entry: 0,
                name: None,
                result: Err("not a function of the program".to_owned()),
            };
        }
        let (version, prototypes) = self.versioned();
        let (prepared, interfaces) =
            self.prepare_with(version, &prototypes, id, &options.disabled, options.assume);
        self.output(
            id,
            prepared.map(L1::Prepared),
            &interfaces,
            &prototypes,
            options,
        )
    }

    /// Function `id` in L1 as decompilation starts from it (the passes
    /// `disabled`), with the interfaces of the program's functions under
    /// no assumption: what [`Self::decompile`] lowers.
    pub fn prepare(
        &self,
        id: FunctionId,
        disabled: &[String],
    ) -> (Result<Prepared, String>, Interfaces) {
        self.prepare_under(id, Assumptions::NONE, disabled)
    }

    /// [`Self::prepare`], with the interfaces found under the assumptions
    /// `assume` ([`Self::callers_under`]).
    pub fn prepare_under(
        &self,
        id: FunctionId,
        assume: Assumptions,
        disabled: &[String],
    ) -> (Result<Prepared, String>, Interfaces) {
        let (version, prototypes) = self.versioned();
        self.prepare_with(version, &prototypes, id, disabled, assume)
    }

    /// [`Self::prepare_under`] under the user's types of `version`,
    /// `prototypes`.
    fn prepare_with(
        &self,
        version: u64,
        prototypes: &UserPrototypes<'_>,
        id: FunctionId,
        disabled: &[String],
        assume: Assumptions,
    ) -> (Result<Prepared, String>, Interfaces) {
        let callers = self.callers_with(version, prototypes, disabled, assume, None);
        let prepared = decompile_l1(self.image, &self.program, id, self.summaries(), disabled);
        (prepared, Interfaces::of(&self.program, &callers))
    }

    /// Computes and keeps what decompiling function `id` (the passes
    /// `disabled`) under the assumptions `assume` reads of other functions
    /// ([`Self::decompile`]): the whole program's interfaces under them
    /// ([`Self::callers_under`]), once for every function, so a later
    /// decompilation costs only its own work; the output is the same
    /// warmed or not.
    pub fn warm(&self, id: FunctionId, assume: Assumptions, disabled: &[String]) {
        if self.function(id).is_some() {
            self.callers_under(assume, disabled);
        }
    }

    /// Every function decompiled under `options` and given to `work`, on
    /// [`decompile::threads`] threads ([`Self::decompile_all_on`]).
    pub fn decompile_all<T: Send>(
        &self,
        options: &Options,
        work: impl Fn(Output) -> T + Sync,
        ready: impl FnMut(T),
    ) {
        self.decompile_all_on(options, decompile::threads(), work, ready);
    }

    /// Every function decompiled under `options` and given to `work`, on
    /// `threads` threads (one pool of workers, [`stream_on`]), what `work`
    /// makes of each handed to `ready` callees first, as
    /// [`stream`](decompile::stream) hands them over. Each is decompiled as
    /// on one thread, so the results and their order are the same whatever
    /// the threads. What callers read ([`Self::callers`]) comes first, on
    /// the same workers: it builds the references, which compute the
    /// summaries on the way, so the functions are not lifted for the
    /// summaries alone; where it is not kept yet, each function's L1 it
    /// lifts is kept for decompiling it ([`callers_on`]), so each is
    /// lifted once.
    ///
    /// The funclets built into their functions' code (Microsoft x64,
    /// [`funclets::built_in`]) are not decompiled on their own: their code
    /// is their function's.
    pub fn decompile_all_on<T: Send>(
        &self,
        options: &Options,
        threads: usize,
        work: impl Fn(Output) -> T + Sync,
        ready: impl FnMut(T),
    ) {
        let (version, prototypes) = self.versioned();
        let built_in = funclets::built_in(self.image, &self.program);
        let lifted = Lifted::default();
        let work = |id: FunctionId, prepared: Result<L1, String>, interfaces: &Interfaces| {
            let entry = self.function(id).map_or(0, |function| function.entry);
            (!built_in.contains(&entry))
                .then(|| work(self.output(id, prepared, interfaces, &prototypes, options)))
        };
        let mut ready = ready;
        let ready = |done: Option<T>| {
            if let Some(done) = done {
                ready(done);
            }
        };
        let disabled = options.disabled.as_slice();
        Pool::scope(threads, |pool| {
            let callers = self.callers_with(
                version,
                &prototypes,
                disabled,
                options.assume,
                Some((pool, &lifted)),
            );
            let known = Interfaces::of(&self.program, &callers);
            let summaries = self.summaries();
            if threads <= 1 {
                let mut ready = ready;
                stream_kept(
                    self.image,
                    &self.program,
                    summaries,
                    &known,
                    disabled,
                    &lifted,
                    |id, prepared, known| ready(work(id, prepared, known)),
                );
            } else {
                stream_on(
                    pool,
                    self.image,
                    &self.program,
                    summaries,
                    &Arc::new(known),
                    disabled,
                    &lifted,
                    &work,
                    ready,
                );
            }
        });
    }

    /// Function `id`, in `l1` with its callees' `interfaces`, decompiled
    /// ([`decompile::decompile`]).
    fn output(
        &self,
        id: FunctionId,
        l1: Result<L1, String>,
        interfaces: &Interfaces,
        prototypes: &UserPrototypes<'_>,
        options: &Options,
    ) -> Output {
        let entry = self.function(id).map_or(0, |function| function.entry);
        let name = self.data.symbol(entry);
        let facts = ImageFacts {
            prototypes,
            data: &self.data,
            exceptions: &self.exceptions,
        };
        let result = l1.and_then(|l1| {
            decompile::decompile(self.image, l1, name.as_deref(), interfaces, &facts, options)
        });
        Output {
            id,
            entry,
            name,
            result,
        }
    }
}

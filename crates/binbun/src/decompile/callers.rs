//! What the callers of each function read of it, over the whole program
//! ([`callers`]): computed once per binary (cached by
//! [`Database`](crate::Database)), so one function decompiled alone and
//! the whole program agree.
//!
//! A function's interface found from its body over-approximates: a result
//! register every exit writes is a return value even where it only holds
//! what a callee left (`void f(void) { g(); }`). Only callers can tell.
//! The rule: **a function's return value is dropped when no caller reads
//! it**: at no call to it does the caller's lowering use the result before
//! overwriting it, and every tail call to it (or call whose result only
//! reaches the caller's own return) is in a function whose own return
//! value is dropped, recursively. Functions with callers we cannot see
//! keep their body's interface: the entry point, exported functions,
//! functions whose address is taken (in code or data: calls through
//! pointers are unknown callers of every one of them), functions no call
//! or jump of the program reaches, and the callees of a function whose
//! body cannot be lowered.
//!
//! Soundness: a return value no caller reads is a value nothing observes;
//! dropping it removes no effect and no value any C statement uses (the
//! callers' calls had no result place for it, or its place was dead, as
//! their lowering found). Callers' interfaces only shrink when a callee's
//! result is dropped (its register after the call becomes undefined), so a
//! call found not to read a result never reads it after the drop.
//!
//! Likewise a parameter register is one where the body passes it on by
//! rule 1 or merely sits before a later one. Two rules drop such
//! registers from the interface, whatever lowering found.
//!
//! First, from the callees: **an argument register belongs to a
//! function's interface only if its body reads it, or passes it to a
//! callee at a parameter that belongs to that callee's interface** (System
//! V AMD64 psABI §3.2.1: registers other than `rbx`, `rbp`, `r12`–`r15`
//! "belong to the called function"; AAPCS64 §6.1.1 and §6.1.2: a
//! subroutine need not preserve the argument registers `x0`–`x7` and
//! `v0`–`v7`: so what a caller leaves in an argument register its callee
//! never reads is a dead store; the Microsoft x64 convention's volatile
//! registers, `rcx`, `rdx`, `r8`, `r9` and `xmm0`–`xmm5`, the same). Its
//! body reads a register when it uses its entry value otherwise than as a
//! call's register argument ([`Found::reads`]), or passes it to a callee
//! whose reads no interface of the program decides ([`Found::opaque`]: a
//! declared prototype's parameters, a call through a pointer, to code no
//! function of the program starts at; such a callee is assumed to read
//! every argument it is given), or to a function with no interface (its
//! callers take the convention's integer argument registers), or to a
//! variadic one past its named parameters. The read ones are the least
//! fixed point over the call graph from those ([`unread_parameters`]), so
//! recursion keeps nothing on its own: a register a cycle of functions
//! only passes around is read by none. A register before a read one in
//! the convention's order stays a parameter (C passes arguments by
//! position), but passing on what it holds makes no caller read anything;
//! with stack parameters, every integer argument register stays. The rule
//! reads only the function's body and its callees, so it holds for every
//! function, whoever calls it: the entry point, exported functions and
//! functions whose address is taken too. An indirect caller may assume
//! no more than the ABI promises, and the ABI makes a callee's behaviour
//! depend only on what it reads; the C declaration every reference to the
//! address takes is the one interface (below), so a call through the
//! pointer passes exactly what the definition takes.
//! A function whose prototype is its own, its definition's (debug
//! information's, the user's: [`Found::own_reads`]), reads only what its
//! body reads or computes a call's argument from: a register its
//! declaration places no parameter in, which it only passes on in place
//! to a callee (whose prototype is unknown: `PyModule_GetState(m)` passes
//! on `x1`..`x7` as it found them), is no parameter, whatever the callee
//! reads. The declaration says the function takes nothing there, so what
//! it passes on there is garbage to that callee.
//! A declaration that is not the function's own (the type library's for
//! the name a definition is exported under, a mangling's) states the
//! registers its parameters are in, which stay parameters whatever the
//! body does; any other register is the function's parameter as for one
//! with no declaration, by what its body reads or passes on: such a
//! declaration may say less than the definition takes (`main`'s of
//! `envp`).
//!
//! The reading view makes five assumptions here (`assume`, stated in its
//! C with its others: [`View::ASSUMPTIONS`](super::View::ASSUMPTIONS)).
//! The first: **an argument register a function only passes on as it
//! found it, where nothing says the callee reads it, holds no argument**
//! ([`Found::forwarded`]: past a variadic prototype's named parameters
//! with no format string counting them, or to an import with no
//! declaration, or at a call through a pointer after the last argument
//! that call sets: a call setting an argument was given its arguments by
//! the function's code, which left the registers after them alone; not a
//! call setting none, as a dispatch hands its own arguments to a pointer
//! so; and, as [`unread_parameters`] finds it passed to a
//! function of the program: to one with no interface, as an import's
//! stub, or past the named parameters of a variadic definition
//! recognised from its code ([`Interface::variadic`]) that has no format
//! of its own), unless a call of the program sets it: passes a computed
//! value there, or the entry value of a register of its caller that is
//! read or is itself set (a value handed down a chain of functions that
//! each only pass it on is an argument of each).
//! `open(path, O_RDONLY)` leaves `rdx` as it was, and so does a
//! wrapper passing its third argument on: the exact view keeps the
//! register a parameter of both (sound: the wrapper's is one), the
//! reading view of neither unless a caller is seen to set it. So the
//! assumption can hide an argument a function with callers unseen passes
//! on; it adds nothing.
//! A recognised definition says no more than a prototype's `...`: its
//! `va_start` saves every unnamed argument register whatever a call
//! passes (System V AMD64 psABI §3.5.7, the register save area), and
//! which of them a `va_arg` then reads its named arguments decide when
//! it runs. The exact view keeps the register (the saved copy may be
//! read); the reading view assumes as for the prototype.
//!
//! The second: **an argument register a function only passes on as it
//! found it, to whatever callees no declaration states the parameters
//! of, holds no argument where some call of the program leaves it
//! undefined** ([`Found::passed_on`], [`Passed::undefined`]: an earlier
//! call's leftover, or the entry value of such a register of the caller
//! that is itself left so). C gives a function one prototype, so a call
//! that passes nothing there shows the function takes nothing there; a
//! value another call happens to leave in the register is then a stale
//! one, not an argument (`png_free(png_ptr, ptr)` after `rdx` was
//! loaded for something else). This holds for a function with callers
//! unseen too, and through a call by pointer (`error_fn(png_ptr, msg)`
//! with `rdx` to `r9` untouched): one call seen suffices. A register the
//! function's own code reads, computes an argument from, passes in
//! another register or at a declared parameter stays, whatever its
//! callers leave there. So this one hides an argument only of a
//! function called with fewer arguments than it takes, which only
//! passes the missing one on.
//!
//! The third: **a function with a declaration that is not its own (not
//! a variadic one) takes no argument in a register that declaration
//! places no parameter in and its code only passes on as it found it**
//! ([`Found::declared_reads`]). Every call of the program to it is
//! lowered by that declaration and passes nothing there, as a caller
//! in another module compiled against it does. So no call sets such a
//! register, whatever it holds at the call (a stale value at a call of
//! `__stack_chk_fail()` is no argument of it), and what the function
//! passes on of it is left undefined for its callee (the second
//! assumption's evidence; what a function passes on of a register its
//! own prototype places nothing in is so too). The exact view keeps the
//! register, as stated above. The assumption hides an argument only of
//! a definition that takes more than its declaration states and does
//! nothing with it but pass it on in place; a register its code reads,
//! computes from or passes in another register stays in both views.
//!
//! The fourth: **no function takes an argument in the x87 unit**
//! ([`Convention::x87`]: its registers, tag word, TOP, control and status
//! words and condition codes): no convention passes one there (System V
//! x86-64 passes the X87 classes in memory; Microsoft x64 leaves the
//! stack unused), and the reading view takes the stack as empty at entry
//! ([`AssumeEmptyX87`](binbun_ssa::float::AssumeEmptyX87)), so what a
//! function reads of the unit there (a stored environment, an exception
//! raised with `fwait`) is no caller's argument.
//!
//! The fifth: **a register the convention has a function keep, which it
//! saves and restores, holds no argument** ([`Found::kept`]: saved in a
//! slot that holds nothing else, its entry value back wherever it
//! returns). Every convention binbun has (System V x86-64's `rbx`, `rbp`,
//! `r12`–`r15`; Microsoft x64's and its `rdi`, `rsi`, `xmm6`–`xmm15`;
//! AAPCS64's `x19`–`x29`, `d8`–`d15`) has callers expect those preserved,
//! never read; what else the function reads of the entry value is its
//! own variable on a path that has not assigned it (GCC leaves one
//! uninitialised where its use is guarded by the same condition as its
//! assignment). Unread, the register leaves its interface, and so its
//! callers', which only passed theirs on. Code that does take a value in
//! such a register does not save it (a retpoline thunk, `setjmp`), or is
//! Swift's (`self` in `r13`/`x20`), whose mangled functions are left out;
//! the exact view keeps the read.
//!
//! Soundness: every call of the program to a function of the program with
//! no prototype is seen (its passes, [`Found::passes`]), and every other
//! use of a register's entry value makes it read. A register dropped by
//! this rule is one whose entry value no run of the function hands to
//! anything that reads it: its body never uses it, and each callee it
//! passes it to drops that parameter in turn (or keeps it only for the
//! position of a later one, and never reads it). So taking its entry value
//! as undefined changes no value any statement or callee uses.
//!
//! Second, from the callers: **a parameter register is dropped when every
//! caller leaves garbage in it** (at every
//! call to the function the register holds, on every path, an undefined
//! value or the caller's own entry value of a register that is itself
//! dropped), **and the body reads it only to pass it to calls**; to a
//! least fixed point of the kept ones, in the stream's order. The same
//! functions keep their body's interface as for return values, and a
//! parameter before a kept one in the convention's order stays (C passes
//! arguments by position). The function's lowering then takes the
//! register's entry value as undefined, as for the first rule
//! ([`Context::dropped`](binbun_decompile::lower::Context::dropped)): it
//! is no parameter, what it passed on is undefined, and rule 1 at its
//! calls through pointers stops before it where nothing later is passed.
//! This rule runs on the interfaces the first leaves.
//!
//! Soundness: every caller the program has is seen (the visible functions
//! keep everything), and each one passes nothing defined there, so in no
//! run of the program does the function get a value in that register;
//! the body only hands that undefined value on, never computes, stores,
//! branches on or returns it, so taking it as undefined changes no
//! value any statement uses. The differential checks each function from
//! the states its callers start it from: the dropped registers undefined
//! ([`Mapping::dropped`](binbun_decompile::mapping::Mapping::dropped)),
//! and a call's argument agrees only where L2 defines every bit L1
//! defines: L2 passing an undefined value where L1 passes a defined one
//! (one not from a dropped register) is a difference, no longer hidden by
//! comparing only the bits both define.
//!
//! Then **one interface per function**, which its definition, every call
//! to it and every reference to its address take ([`Callers::interfaces`]):
//! each function's interface found again by lowering with the drops
//! above, callees first, and again for every function whose lowering read
//! an interface that changed after it was found, until none changes
//! ([`settle`]; a cycle of calls starts from its members' interfaces
//! less the drops, not the convention; bounded by [`ROUNDS`]).
//! Lowering a function with the same interfaces finds the same interface,
//! so the definition is what its callers declare and pass.
//!
//! Last, the solver's top-down specialisation: each function's sweep solve
//! (callees first, with its callees' schemes) records what each of its
//! calls to a function of the program passes at each parameter
//! ([`Found::arguments`]: the class its argument rounds to alone, a
//! constant zero, another integer constant). The rule: **a parameter of a
//! function whose callers we all see, other than one its body only passes
//! on in the same register ([`Found::padding`]: callers leave anything
//! there), takes the class every call to it passes there** (zero
//! agreeing with any class, other integer constants with any integer; a
//! caller whose solve gave nothing blocks it), as a lower bound in the
//! function's own solve at Related strength, below its body's flags and
//! operations ([`Callers::specialised`]). Once: the classes are the
//! bottom-up sweep's, not solved again with the specialisation; return
//! values are not specialised. Types change no value, so soundness is
//! not at stake.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use binbun_decompile::data::Data;
use binbun_decompile::lower::{
    Ahead, Context, Convention, Found, Interface, Passed, Read, SolvedAhead, solve_ahead,
};
use binbun_decompile::mapping::Source;
use binbun_decompile::prototype::{AllocSize, Prototypes};
use binbun_decompile::typing::{Argument, Class, FunctionTypes, Schemes, Summary};
use binbun_loader::{Image, SymbolSource};
use binbun_semantics::ir::RegisterId;
use binbun_ssa::stack::Protector;

use super::pool::Pool;
use super::stream::{Lifted, Moved, interface, lower_ahead, round_ahead};
use super::{Interfaces, Prepared, decompile_l1, reading_l1, with_context, with_context_reading};
use crate::analysis::names;
use crate::cfg::{Destination, Exit, FunctionId, Program};
use crate::classes::classes;
use crate::progress::Progress;
use crate::references::{Kind, References};
use crate::summary::{Summaries, callees_first};
use crate::target::{convention, setup};
use crate::user::data_model;

/// What callers read of the functions of a program ([`callers`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Callers {
    /// The entries of the functions whose return value no caller reads.
    pub unread: BTreeSet<u64>,
    /// For each function some of whose parameter registers are dropped
    /// from its interface (no callee reads what its body passes on of
    /// them, or every caller leaves garbage in them), those registers (in
    /// order), by entry.
    pub dropped: BTreeMap<u64, Vec<RegisterId>>,
    /// Every function's interface, with the drops above, by entry: the
    /// one its definition, every call to it and every reference to its
    /// address take. A function with none (it does not lower, or leaves
    /// for code it does not know) is called by the convention.
    pub interfaces: BTreeMap<u64, Interface>,
    /// Each function's scheme, computed callees first with the
    /// interfaces its body gives (before the drops above: a scheme's
    /// parameters are by where they are, so a dropped one is just not
    /// passed).
    pub schemes: Arc<Schemes>,
    /// For each function whose callers all agree on the class of some of
    /// its parameters (the top-down specialisation), those parameters
    /// with the class, by entry.
    pub specialised: BTreeMap<u64, Vec<(Source, Class)>>,
    /// For each function whose return value is the vector result
    /// register's though every exit leaves a value in the integer one
    /// too, that register, by entry ([`preferred`]).
    pub preferred: BTreeMap<u64, RegisterId>,
    /// Whether these are the reading view's: lowering with them takes its
    /// `futex` assumption ([`Context::assume_futex`](binbun_decompile::lower::Context::assume_futex)),
    /// its frame's ([`Context::assume_forward_reach`](binbun_decompile::lower::Context::assume_forward_reach))
    /// and its calls' ([`Context::assume_arguments_in_order`](binbun_decompile::lower::Context::assume_arguments_in_order)).
    pub assume: bool,
}

impl Callers {
    /// Whether no caller reads the return value of the function at
    /// `entry`.
    pub fn result_unread(&self, entry: u64) -> bool {
        self.unread.contains(&entry)
    }

    /// The parameter registers dropped from the interface of the function
    /// at `entry`.
    pub fn dropped(&self, entry: u64) -> &[RegisterId] {
        self.dropped.get(&entry).map_or(&[], Vec::as_slice)
    }

    /// The parameters of the function at `entry` every caller passes one
    /// class at, with the class.
    pub fn specialised(&self, entry: u64) -> &[(Source, Class)] {
        self.specialised.get(&entry).map_or(&[], Vec::as_slice)
    }

    /// The vector result register the function at `entry` returns in,
    /// where its callers showed it does ([`Self::preferred`]).
    pub fn preferred(&self, entry: u64) -> Option<RegisterId> {
        self.preferred.get(&entry).copied()
    }
}

/// What the callers of every function of `program` (recovered from
/// `image`, with `summaries`, its `references`, declared `prototypes` and
/// the image's `data`) read of it, the passes `disabled` as decompilation
/// runs them: every function's interface is found from its body, callees
/// first as [`stream`](super::stream) finds them, with how it reads each
/// callee's return value ([`Read`]) and what it passes in each register
/// ([`Passed`]) and its scheme (with its callees' schemes known so far:
/// in a cycle of calls, the first reached has none of the others'); then
/// the return values no caller reads, the parameters no callee reads or
/// every caller leaves garbage in, the classes every caller passes, and
/// every function's one interface, as the [module](self) states. The
/// sweeps themselves are one thread's; the functions' L1 (which reads
/// only the finished `summaries`) is lifted, lowered and solved ahead of
/// them on a pool of `threads` workers, and the rounds that settle the
/// interfaces lower there too, each function as lowering them one after
/// another in order would, so the result is the same whatever the
/// threads. With
/// `assume`, under the reading view's assumption about registers only
/// passed on (the [module](self) states it).
#[expect(
    clippy::too_many_arguments,
    reason = "what the sweep reads of the program, and how to share the lifting"
)]
pub fn callers(
    image: &Image<'_>,
    program: &Program,
    summaries: &Summaries,
    references: &References,
    prototypes: &(dyn Prototypes + Sync),
    data: &(dyn Data + Sync),
    disabled: &[String],
    threads: usize,
    assume: bool,
) -> Callers {
    callers_for(
        image,
        program,
        summaries,
        references,
        prototypes,
        data,
        disabled,
        threads,
        &[assume],
        &Progress::default(),
    )
    .pop()
    .unwrap_or_default()
}

/// [`callers`] under each of `assume` (the reading view's assumption or
/// not), in its order, found together: the sweeps, which no assumption
/// changes, run once, and [`settle`] lowers a function once a round for
/// every view that finds it again. Each is the same as found alone; both
/// views together cost little more than one. Each sweep and round is a
/// pass of `progress`, each function lowered a step.
#[expect(
    clippy::too_many_arguments,
    reason = "what the sweep reads of the program, and how to share the lifting"
)]
pub fn callers_for(
    image: &Image<'_>,
    program: &Program,
    summaries: &Summaries,
    references: &References,
    prototypes: &(dyn Prototypes + Sync),
    data: &(dyn Data + Sync),
    disabled: &[String],
    threads: usize,
    assume: &[bool],
    progress: &Progress,
) -> Vec<Callers> {
    let lifted = Lifted::default();
    let lowerer = Lowerer {
        image,
        program,
        summaries,
        prototypes,
        data,
        disabled,
        threads,
        progress,
        lifted: &lifted,
        reading: None,
    };
    Pool::scope(threads, |pool| {
        callers_on(pool, lowerer, references, assume)
    })
}

/// [`callers_for`] on `pool`, with what `lowerer` reads (its threads the
/// pool's), keeping each function's L1 in its `lifted` for what
/// decompiles them next.
pub(crate) fn callers_on<'s>(
    pool: &Pool<'s>,
    lowerer: Lowerer<'s>,
    references: &References,
    assume: &[bool],
) -> Vec<Callers> {
    let Lowerer {
        image,
        program,
        prototypes,
        data,
        ..
    } = lowerer;
    let names = names(image);
    let order = targets_first(program);
    let sweep = |preferred: &BTreeMap<u64, RegisterId>, guess: Option<Interfaces>| {
        lowerer.sweep(pool, &order, &names, references, preferred, guess)
    };
    // A function its callers show to return in the vector register
    // ([`preferred`]) is one from the start of a second sweep: its scheme
    // and its callers' interfaces and schemes are then found with the
    // return value it has. Once: what that sweep shows of others is left.
    let (mut known, mut whole, mut found) = sweep(&BTreeMap::new(), None);
    let preferred = preferred(program, &found);
    if !preferred.is_empty() {
        (known, whole, found) = sweep(&preferred, Some(known));
    }
    unkept_in_swift(&mut found, &names);
    let convention = setup(image, image.entry.unwrap_or_default())
        .map(|setup| convention(image, setup.declarations));
    let assumed = reading_found(&found);
    let specialised = specialised(&whole, &found);
    let unread = unread(program, whole.clone(), &found);
    let mut views: Vec<Interfaces> = assume
        .iter()
        .map(|&assume| {
            let view = match &assumed {
                Some(assumed) if assume => assumed,
                Some(_) | None => &found,
            };
            let dropped = convention
                .as_ref()
                .map(|convention| drops(convention, &whole, view, assume))
                .unwrap_or_default();
            Interfaces {
                interfaces: less(view, &dropped, &unread),
                functions: known.functions.clone(),
                callers: Callers {
                    unread: unread.clone(),
                    dropped,
                    interfaces: BTreeMap::new(),
                    schemes: Arc::clone(&known.callers.schemes),
                    specialised: specialised.clone(),
                    preferred: preferred.clone(),
                    assume,
                },
            }
        })
        .collect();
    let found = Arc::new(found);
    settle(lowerer, pool, &order, &found, &mut views);
    let pointer = u16::from(data_model(image).pointer) * 8;
    views
        .into_iter()
        .map(|known| typed(known, own_signatures(&found), prototypes, data, pointer))
        .collect()
}

/// Each function's signature as the sweep's solve rounds it, of those
/// `found` (the schemes' solves, which both views read).
fn own_signatures(found: &BTreeMap<u64, Found>) -> BTreeMap<u64, FunctionTypes> {
    found
        .iter()
        .map(|(&entry, function)| (entry, function.signature.clone()))
        .collect()
}

/// The functions `found` as the reading view lowers them, where that
/// differs: one making a `futex` call its code does not settle, or whose
/// frame is all memory only because a stack address may step back from
/// where it points, as under the view's assumptions ([`Found::assumed`]).
fn reading_found(found: &BTreeMap<u64, Found>) -> Option<BTreeMap<u64, Found>> {
    found.values().any(|f| f.assumed.is_some()).then(|| {
        found
            .iter()
            .map(|(&entry, f)| (entry, f.assumed.as_deref().unwrap_or(f).clone()))
            .collect()
    })
}

/// The parameter registers dropped from the interfaces of the functions
/// `found` (of `whole`, those whose callers are not all seen), under
/// `convention`, with the reading view's assumptions if `assume`: those no
/// run reads, and those every caller leaves garbage in.
fn drops(
    convention: &Convention,
    whole: &BTreeSet<u64>,
    found: &BTreeMap<u64, Found>,
    assume: bool,
) -> BTreeMap<u64, Vec<RegisterId>> {
    let unread = unread_parameters(convention, found, assume);
    let garbage = garbage(convention, whole, found, &unread);
    dropped(found, &unread, &garbage)
}

/// Each function's interface its body gave (of those `found`, by entry)
/// less the registers `dropped` from it, and the return value if no
/// caller reads it (`unread`).
fn less(
    found: &BTreeMap<u64, Found>,
    dropped: &BTreeMap<u64, Vec<RegisterId>>,
    unread: &BTreeSet<u64>,
) -> BTreeMap<u64, Interface> {
    found
        .iter()
        .filter_map(|(&entry, function)| {
            let mut interface = function.interface.clone()?;
            let dropped = dropped.get(&entry).map_or(&[][..], Vec::as_slice);
            let kept: Vec<bool> = interface
                .parameters
                .iter()
                .map(|source| match source {
                    Source::Register(piece) => !dropped.contains(&piece.register),
                    Source::Stack { .. } => true,
                })
                .collect();
            // An allocation's size parameters, counted in what is kept.
            let at = |old: usize| {
                kept.get(old)
                    .copied()?
                    .then(|| kept.iter().take(old).filter(|&&k| k).count())
            };
            interface.alloc_size = interface.alloc_size.and_then(|alloc| {
                Some(AllocSize {
                    size: at(alloc.size)?,
                    count: match alloc.count {
                        Some(count) => Some(at(count)?),
                        None => None,
                    },
                })
            });
            let mut flags = kept.iter();
            interface
                .parameters
                .retain(|_| flags.next().copied().unwrap_or(true));
            if unread.contains(&entry) {
                interface.returns.clear();
            }
            Some((entry, interface))
        })
        .collect()
}

/// What callers read with the interfaces `known` settled: one type per
/// global, joined from every function's evidence and the final
/// interfaces of the functions stored in them (finding interfaces solves
/// no types, so it reads neither; pointers `pointer` bits), then one
/// signature per function from each one's own (`signatures`, as the
/// sweep's solve rounds it) and its callers' agreement, then the user's
/// versions of structs (`prototypes`): the table's structs stay the ones
/// the sweep found, as the join left them.
fn typed(
    mut known: Interfaces,
    signatures: BTreeMap<u64, FunctionTypes>,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    pointer: u16,
) -> Callers {
    let schemes = Arc::make_mut(&mut known.callers.schemes);
    schemes.settle_globals(data, prototypes, &known.interfaces, pointer);
    schemes.settle_signatures(signatures, &known.callers.specialised, pointer);
    if let Some((types, stated)) = prototypes.user_structs() {
        schemes.state_structs(&types, &stated);
    }
    Callers {
        interfaces: known.interfaces,
        ..known.callers
    }
}

/// How many times [`settle`] finds interfaces again at most. Interfaces
/// mostly shrink, and a change reaches the functions that read it in the
/// next round; on the corpus the most rounds any binary takes is 14
/// (python313.dll: long cycles of calls, a few functions a round at the
/// end), most take 3 or 4. A register a callee gains (a vector register a
/// cycle's convention did not pass) can grow its callers, so termination
/// is bounded rather than proved.
const ROUNDS: usize = 64;

/// When a function's lowering read the interfaces of its callees, or an
/// interface changed, as lowering the functions one after another in
/// the order, round after round, would have it: the round, the place in
/// the order, and whether it is a change (made after the read at the
/// same place).
type Time = (usize, usize, bool);

/// Every function's interface ([`Callers::interfaces`]) with the drops
/// each of `views` has, into it: found by lowering each function of
/// `order` (callees first) with the interfaces known then, which start as
/// each function's from the sweep less its drops; then again each whose
/// lowering read an interface (of a function it calls or jumps to) that
/// changed after, until none did or [`ROUNDS`] rounds, each a pass of
/// the lowerer's `progress`. Each round lowers only the functions some
/// view finds again, each once for all of them ([`Lowerer::round`]); a
/// view lowers only its own. A function that does not lower, or leaves
/// for code it does not know, has none.
///
/// A round is as lowering its functions one after another in `order`
/// would have it: a function reads the interfaces of its callees before
/// it in `order` as found this round, and those after it (a cycle's,
/// and its own) as before the round; it is found again the next round
/// where one it read changed after it read it ([`Time`]). `found` is the
/// sweep's (its lowerings' callees); a function of the first round whose
/// lowering would read all the sweep's did is as the sweep found it
/// ([`Round::swept`]).
fn settle<'s>(
    lowerer: Lowerer<'s>,
    pool: &Pool<'s>,
    order: &[FunctionId],
    found: &Arc<BTreeMap<u64, Found>>,
    views: &mut Vec<Interfaces>,
) {
    let place: BTreeMap<FunctionId, usize> =
        order.iter().enumerate().map(|(at, &id)| (id, at)).collect();
    let mut settling: Vec<Settling> = views
        .iter()
        .map(|_| Settling {
            work: order.iter().copied().collect(),
            ..Settling::default()
        })
        .collect();
    for round in 0..ROUNDS {
        let work: Vec<FunctionId> = order
            .iter()
            .copied()
            .filter(|id| settling.iter().any(|view| view.work.contains(id)))
            .collect();
        if work.is_empty() {
            break;
        }
        lowerer.progress.start(work.len());
        let shared = Arc::new(core::mem::take(views));
        // The first round takes what the sweep found where its lowering
        // read the same.
        let swept = (round == 0).then(|| Arc::clone(found));
        let findings = lowerer.round(pool, &work, &place, found, swept, &shared, &settling);
        *views = Arc::try_unwrap(shared).unwrap_or_else(|shared| (*shared).clone());
        for (&id, finding) in work.iter().zip(findings) {
            let (Some(entry), Some(&at)) = (
                lowerer.program.functions.get(id).map(|f| f.entry),
                place.get(&id),
            ) else {
                continue;
            };
            for ((known, view), finding) in views.iter_mut().zip(&mut settling).zip(finding) {
                let Some((interface, callees)) = finding else {
                    continue;
                };
                if known.interfaces.get(&entry) != interface.as_ref() {
                    view.changed.insert(entry, (round, at, true));
                    match interface {
                        Some(interface) => known.interfaces.insert(entry, interface),
                        None => known.interfaces.remove(&entry),
                    };
                }
                view.read.insert(id, ((round, at, false), callees));
            }
        }
        for view in &mut settling {
            view.work = order
                .iter()
                .copied()
                .filter(|id| {
                    view.read.get(id).is_some_and(|(at, callees)| {
                        callees
                            .iter()
                            .any(|callee| view.changed.get(callee).is_some_and(|when| when > at))
                    })
                })
                .collect();
        }
    }
}

/// The entries whose interfaces the lowering of function `id` of
/// `program` may read: what it calls or jumps to, as recovery found it,
/// and as the sweep's lowering of it, `found`, and each view's last,
/// `settling`, read.
fn reads(
    program: &Program,
    id: FunctionId,
    found: &BTreeMap<u64, Found>,
    settling: &[Settling],
) -> BTreeSet<u64> {
    let entry = program.functions.get(id).map(|f| f.entry);
    let swept = entry.and_then(|entry| found.get(&entry));
    targets(program, id)
        .into_iter()
        .chain(swept.into_iter().flat_map(|f| f.callees.iter().copied()))
        .chain(
            settling
                .iter()
                .filter_map(|view| view.read.get(&id))
                .flat_map(|(_, callees)| callees.iter().copied()),
        )
        .collect()
}

/// What a function's lowering finds for each view ([`Lowerer::find`]):
/// its interface and the entries whose interfaces it read, `None` for a
/// view that does not find it again.
type Finding = Vec<Option<(Option<Interface>, BTreeSet<u64>)>>;

/// What a round of [`settle`] knows of its functions, by their index in
/// the round ([`Lowerer::round`]), shared by its tasks.
struct Round {
    /// Each function.
    ids: Vec<FunctionId>,
    /// Each function's entry.
    entries: Vec<u64>,
    /// Each function's place in the order.
    places: Vec<usize>,
    /// The index of each function of the round.
    index: BTreeMap<u64, usize>,
    /// The entries whose interfaces each function's lowering may read
    /// ([`reads`]).
    reads: Vec<BTreeSet<u64>>,
    /// Whether each view finds each function again.
    finds: Vec<Vec<bool>>,
    /// How many of its callees before it each function waits for.
    unmet: Vec<usize>,
    /// The functions waiting for each.
    waiting: Vec<Vec<usize>>,
    /// What each function found before the callees before it it waits
    /// for were found, with what it read then ([`Round::reading`]).
    guessed: Vec<Option<(Vec<Reading>, Finding)>>,
    /// What each function found, once found.
    found: Vec<Option<Finding>>,
    /// What the sweep found of each function, where the round may take
    /// it ([`Round::swept`]).
    swept: Option<Arc<BTreeMap<u64, Found>>>,
}

impl Round {
    /// The functions of the round among `reads` before function `at` in
    /// the order and not found yet.
    fn unfound(&self, at: usize, reads: &BTreeSet<u64>) -> Vec<usize> {
        let place = self.places.get(at).copied().unwrap_or_default();
        reads
            .iter()
            .filter_map(|entry| self.index.get(entry).copied())
            .filter(|&callee| {
                self.places.get(callee).is_some_and(|&p| p < place)
                    && self.found.get(callee).is_some_and(Option::is_none)
            })
            .collect()
    }

    /// Whether function `at`, found in the first round, is found in no
    /// later one, but where a callee of a callee changes: none of the
    /// interfaces it may read is of itself or of a function after it in
    /// the order (no change of one can come after its reading it).
    fn settled(&self, at: usize) -> bool {
        let place = self.places.get(at).copied().unwrap_or_default();
        self.swept.is_some()
            && self.reads.get(at).is_some_and(|reads| {
                reads.iter().all(|entry| {
                    self.index
                        .get(entry)
                        .and_then(|&callee| self.places.get(callee))
                        .is_some_and(|&p| p < place)
                })
            })
    }

    /// Function `at` waits for those of `callees` before it in the order
    /// and not found yet.
    fn wait(&mut self, at: usize, callees: &BTreeSet<u64>) {
        let unfound = self.unfound(at, callees);
        if let Some(unmet) = self.unmet.get_mut(at) {
            *unmet += unfound.len();
        }
        for callee in unfound {
            if let Some(waiting) = self.waiting.get_mut(callee) {
                waiting.push(at);
            }
        }
    }

    /// Whether what function `at` found, `finding`, with the interfaces
    /// it read, `read` ([`Self::reading`]), is what it finds with those
    /// it reads now, of `views`: every interface it looked up (of its
    /// callees, and its own) is the same.
    fn agrees(&self, at: usize, views: &[Interfaces], read: &[Reading], finding: &Finding) -> bool {
        let now = self.reading(at, views);
        let own = self.entries.get(at).copied();
        finding
            .iter()
            .zip(read.iter().zip(&now))
            .all(|(finding, (then, now))| {
                finding.as_ref().is_none_or(|(_, callees)| {
                    callees
                        .iter()
                        .copied()
                        .chain(own)
                        .all(|entry| then.get(&entry) == now.get(&entry))
                })
            })
    }

    /// Function `at` found, `finding`: then each function waiting for
    /// it alone that found what it finds now ([`Self::agrees`]), and so
    /// on. The functions found, and those to find again, with what they
    /// read now.
    fn found(
        &mut self,
        at: usize,
        finding: Finding,
        views: &[Interfaces],
    ) -> (Vec<usize>, Vec<usize>) {
        let (mut found, mut again) = (Vec::new(), Vec::new());
        let mut next = vec![(at, finding)];
        while let Some((at, finding)) = next.pop() {
            if let Some(slot) = self.found.get_mut(at) {
                *slot = Some(finding);
            }
            found.push(at);
            let waiting = self
                .waiting
                .get_mut(at)
                .map(core::mem::take)
                .unwrap_or_default();
            for waiter in waiting {
                let Some(unmet) = self.unmet.get_mut(waiter) else {
                    continue;
                };
                *unmet = unmet.saturating_sub(1);
                if *unmet > 0 {
                    continue;
                }
                let Some((read, finding)) = self.guessed.get_mut(waiter).and_then(Option::take)
                else {
                    // Still finding: it checks once through.
                    continue;
                };
                if self.agrees(waiter, views, &read, &finding) {
                    next.push((waiter, finding));
                } else {
                    again.push(waiter);
                }
            }
        }
        (found, again)
    }

    /// What the sweep found of function `at`, as `known` (a view) finds
    /// it with the interfaces `read`, where that is what its lowering
    /// finds: the sweep's lowering of it ran under the same context but
    /// for the interfaces of its callees, and those it looked up are the
    /// same in `read`. The sweep lowered with none of its callers'
    /// findings: no register dropped, its return value read, and the
    /// interfaces of those of its callees before it in the order as the
    /// sweep found them (the others none); under the reading view's
    /// assumptions, it found what they change ([`Found::assumed`]), or
    /// they change nothing.
    fn swept(
        &self,
        at: usize,
        known: &Interfaces,
        read: &Reading,
    ) -> Option<(Option<Interface>, BTreeSet<u64>)> {
        let swept = self.swept.as_ref()?;
        let entry = *self.entries.get(at)?;
        let place = *self.places.get(at)?;
        let callers = &known.callers;
        let unread = callers.result_unread(entry)
            || (callers.assume
                && known
                    .interfaces
                    .get(&entry)
                    .is_some_and(|interface| interface.returns.is_empty()));
        if unread || !callers.dropped(entry).is_empty() {
            return None;
        }
        let found = swept.get(&entry)?;
        let found = match &found.assumed {
            Some(assumed) if callers.assume => assumed,
            Some(_) | None => found,
        };
        let alike = found.callees.iter().all(|callee| {
            let before = self
                .index
                .get(callee)
                .and_then(|&callee| self.places.get(callee))
                .is_some_and(|&p| p < place);
            let then = before
                .then(|| swept.get(callee)?.interface.as_ref())
                .flatten();
            then == read.get(callee)
        });
        alike.then(|| (found.interface.clone(), found.callees.clone()))
    }

    /// The interfaces function `at` reads in each view of `views` that
    /// finds it again (the others' empty): of its callees before it in
    /// the order as found this round, the others' (its own too) as
    /// `views` has them.
    fn reading(&self, at: usize, views: &[Interfaces]) -> Vec<Reading> {
        let place = self.places.get(at).copied().unwrap_or_default();
        let own = self.entries.get(at).copied();
        let finds = self.finds.get(at).map_or(&[][..], Vec::as_slice);
        views
            .iter()
            .enumerate()
            .map(|(view, known)| {
                if !finds.get(view).copied().unwrap_or(false) {
                    return Reading::new();
                }
                let reads = self.reads.get(at).into_iter().flatten().copied();
                reads
                    .chain(own)
                    .filter_map(|entry| {
                        let this_round = self
                            .index
                            .get(&entry)
                            .copied()
                            .filter(|&callee| {
                                self.places.get(callee).is_some_and(|&p| p < place)
                                    && self
                                        .finds
                                        .get(callee)
                                        .and_then(|finds| finds.get(view))
                                        .copied()
                                        .unwrap_or(false)
                            })
                            .and_then(|callee| {
                                self.found.get(callee)?.as_ref()?.get(view)?.as_ref()
                            });
                        let interface = match this_round {
                            Some((interface, _)) => interface.clone(),
                            None => known.interfaces.get(&entry).cloned(),
                        };
                        Some((entry, interface?))
                    })
                    .collect()
            })
            .collect()
    }
}

/// What a task of a round of [`settle`] holds ([`Lowerer::round`]): the
/// round, the views as they were when it started, and where to say a
/// function is found.
#[derive(Clone)]
struct RoundTasks {
    round: Arc<Mutex<Round>>,
    views: Arc<Vec<Interfaces>>,
    done: Sender<usize>,
}

/// What [`callers_on`] lowers with: the program (recovered from `image`,
/// with its `summaries`), what lowering reads, the passes `disabled`, how
/// many threads lift and lower, the progress, shared by those threads,
/// where each function's L1 is kept from one pass to the next, and in
/// which view it is decompiled next.
#[derive(Clone, Copy)]
pub(crate) struct Lowerer<'a> {
    pub(crate) image: &'a Image<'a>,
    pub(crate) program: &'a Program,
    pub(crate) summaries: &'a Summaries,
    pub(crate) prototypes: &'a (dyn Prototypes + Sync),
    pub(crate) data: &'a (dyn Data + Sync),
    pub(crate) disabled: &'a [String],
    pub(crate) threads: usize,
    pub(crate) progress: &'a Progress,
    pub(crate) lifted: &'a Lifted,
    /// Where the reading view decompiles the functions next, the image's
    /// stack protector: each function's L1 is kept as that view's once no
    /// round is to find it again ([`Lowerer::read`]).
    pub(crate) reading: Option<&'a Protector>,
}

impl<'s> Lowerer<'s> {
    /// Function `id` in L1: kept, else lifted.
    fn prepared(self, id: FunctionId) -> Result<Prepared, String> {
        self.lifted
            .lift(self.image, self.program, id, self.summaries, self.disabled)
    }

    /// The sweep of `order` (the functions named `names`, those
    /// `references` shows called from where we cannot see visible), with
    /// the functions `preferred` returning in the vector result register:
    /// what is known after it, the functions whose body's interface stays
    /// (callers we do not see, or whose calls lowering does not see), and
    /// what each function's body gave. Each function is lifted, lowered
    /// and its types solved ahead of the sweep on `pool`
    /// ([`Self::solved_ahead`]), and its types rounded in the sweep, on
    /// this thread, under the structs known then; lowered and solved again
    /// here where its callees' interfaces or schemes they read are not
    /// those the sweep knows ([`Self::summarised`]). Each function's L1 is
    /// kept.
    fn sweep(
        self,
        pool: &Pool<'s>,
        order: &[FunctionId],
        names: &BTreeMap<u64, String>,
        references: &References,
        preferred: &BTreeMap<u64, RegisterId>,
        guess: Option<Interfaces>,
    ) -> (Interfaces, BTreeSet<u64>, BTreeMap<u64, Found>) {
        let (image, program) = (self.image, self.program);
        let callers = Callers {
            preferred: preferred.clone(),
            ..Callers::default()
        };
        let mut known = Interfaces::of(program, &callers);
        Arc::make_mut(&mut known.callers.schemes).set_classes(classes(image));
        // What a function is lowered ahead with but its callees'
        // interfaces (which lowering ahead reads alone of what the sweep
        // finds).
        let base = Arc::new(known.clone());
        let mut whole = visible(image, program, references);
        let mut found: BTreeMap<u64, Found> = BTreeMap::new();
        self.progress.start(order.len());
        let guess = guess.map(Arc::new);
        self.solved_ahead(pool, order, base, guess, |id, arrived| {
            self.progress.step();
            let Some(entry) = program.functions.get(id).map(|f| f.entry) else {
                return;
            };
            Arc::make_mut(&mut known.callers.schemes).visit(entry);
            let Some((mut function, summary)) = self.summarised(id, entry, arrived, &known) else {
                whole.extend(targets(program, id));
                return;
            };
            let schemes = Arc::make_mut(&mut known.callers.schemes);
            if let Some(summary) = summary {
                schemes.insert(entry, summary);
            }
            let structs = core::mem::take(&mut function.structs);
            schemes.add_structs(entry, names.get(&entry).map(String::as_str), structs);
            for target in targets(program, id) {
                if !function.results.contains_key(&target) {
                    whole.insert(target);
                }
            }
            if let Some(interface) = &function.interface {
                known.interfaces.insert(entry, interface.clone());
            }
            found.insert(entry, function);
        });
        (known, whole, found)
    }

    /// Each of `order` lifted (or taken where kept), lowered
    /// ([`lower_ahead`]) and its types solved ([`Self::solve`]) ahead on
    /// `pool`, at most [`SOLVE_AHEAD`] a thread beyond the last visited:
    /// lifted at once, lowered once its callees before it in `order` are,
    /// with their interfaces so found, and solved once they are, with
    /// their schemes so found (the rest of `base`); then handed to `visit`
    /// in `order`, on this thread, as it [`Arrived`].
    fn solved_ahead(
        self,
        pool: &Pool<'s>,
        order: &[FunctionId],
        base: Arc<Interfaces>,
        guess: Option<Arc<Interfaces>>,
        mut visit: impl FnMut(FunctionId, Arrived),
    ) {
        let (arrivals, results) = mpsc::channel::<(usize, Arrived)>();
        let ahead = Sweeping {
            schedule: Arc::new(Mutex::new(Schedule::new(self.program, order, guess))),
            base,
            arrivals,
        };
        let mut arrived: BTreeMap<usize, Arrived> = BTreeMap::new();
        let window = self.threads.max(1).saturating_mul(SOLVE_AHEAD);
        let mut admitted = 0;
        for (at, &id) in order.iter().enumerate() {
            while let Some(&next) = order.get(admitted)
                && admitted < at.saturating_add(window)
            {
                lock(&ahead.schedule).admit(admitted);
                self.queue(pool, &ahead, Work::Lift(admitted, next));
                admitted += 1;
            }
            let arrival = loop {
                if let Some(arrival) = arrived.remove(&at) {
                    break arrival;
                }
                // The pool stopped (a task panicked): its scope reports it.
                let Some((place, arrival)) = pool.receive(&results) else {
                    return;
                };
                arrived.insert(place, arrival);
            };
            visit(id, arrival);
        }
    }

    /// Queues `work` on `pool` ([`Self::run`]), its function's place its
    /// place: once done, the work it lets the threads do is queued, and
    /// the function it sees through sent to the sweep.
    fn queue(self, pool: &Pool<'s>, ahead: &Sweeping, work: Work) {
        let ahead = ahead.clone();
        pool.spawn(work.place(), move |pool| {
            let done = self.run(work, &ahead.base);
            let (works, arrival) = lock(&ahead.schedule).done(done);
            for work in works {
                self.queue(pool, &ahead, work);
            }
            if let Some(arrival) = arrival {
                pool.post(&ahead.arrivals, arrival);
            }
        });
    }

    /// Does `work`: lifts a function ([`decompile_l1`], or takes it where
    /// kept), lowers one ahead ([`lower_ahead`]) or solves its types
    /// ([`Self::solve`]), with what the work gives of its callees and the
    /// rest of `base`.
    fn run(self, work: Work, base: &Interfaces) -> Done {
        match work {
            Work::Lift(at, id) => Done::Lifted(
                at,
                self.lifted
                    .take(id)
                    .unwrap_or_else(|| {
                        let prepared = decompile_l1(
                            self.image,
                            self.program,
                            id,
                            self.summaries,
                            self.disabled,
                        )?;
                        // What lowering finds before reading its context,
                        // found here, off the chains of callees: why it
                        // fails, if it does, is found again by lowering.
                        let _ = with_context(
                            self.image,
                            prepared.l1.entry,
                            base,
                            self.prototypes,
                            self.data,
                            |context| {
                                prepared
                                    .facts
                                    .prepare(&prepared.l1, context)
                                    .map_err(|error| error.to_string())
                            },
                        );
                        Ok(Moved::new(prepared))
                    })
                    .map(Box::new),
            ),
            Work::Lower(at, moved, read) => {
                let prepared = moved.prepared();
                let ahead = lower_ahead(
                    self.image,
                    &prepared,
                    self.prototypes,
                    self.data,
                    &read,
                    base,
                );
                Done::Lowered(
                    at,
                    read,
                    Box::new(Moved::new(prepared)),
                    ahead.map(Box::new),
                )
            }
            Work::Solve(at, moved, ahead, read, schemes) => {
                let prepared = moved.prepared();
                let solved = self.solve(&prepared, &read, base, &schemes, *ahead);
                Done::Solved(
                    at,
                    read,
                    schemes,
                    Box::new(Moved::new(prepared)),
                    solved.map(Box::new),
                )
            }
        }
    }

    /// [`lower_ahead`]'s function `prepared`, lowered `ahead`, its types
    /// solved ([`solve_ahead`]) under the interfaces `read` and the
    /// schemes `schemes` (the rest of `known`).
    ///
    /// # Errors
    ///
    /// The image's code is not lifted.
    fn solve(
        self,
        prepared: &Prepared,
        read: &Reading,
        known: &Interfaces,
        schemes: &Schemes,
        ahead: Ahead,
    ) -> Result<SolvedAhead, String> {
        with_context_reading(
            self.image,
            prepared.l1.entry,
            read,
            known,
            self.prototypes,
            self.data,
            |context| {
                let context = Context {
                    schemes,
                    ..*context
                };
                Ok(solve_ahead(&prepared.l1, &prepared.facts, &context, ahead))
            },
        )
    }

    /// What the sweep finds of function `id` at `entry` as it `arrived`
    /// from the threads: its types solved there, rounded under `known`
    /// ([`round_ahead`]); lowered and solved again on this thread where
    /// they failed there, or an interface or scheme of its callees they
    /// read is not `known`'s ([`read_alike`], [`schemes_alike`]). `None`
    /// where it has no L1 or lowering fails. Its L1 is kept.
    fn summarised(
        self,
        id: FunctionId,
        entry: u64,
        arrived: Arrived,
        known: &Interfaces,
    ) -> Option<(Found, Option<Summary>)> {
        let Arrived { read, schemes, l1 } = arrived;
        let (moved, solved) = match l1 {
            Ok(l1) => l1,
            Err(error) => {
                self.lifted.keep_moved(id, Err(error));
                return None;
            }
        };
        let prepared = moved.prepared();
        let solved = match solved {
            Ok(solved)
                if read_alike(&solved.found, &read, &known.interfaces)
                    && schemes_alike(entry, &solved, &schemes, &known.callers.schemes) =>
            {
                Ok(*solved)
            }
            Ok(_) | Err(_) => lower_ahead(
                self.image,
                &prepared,
                self.prototypes,
                self.data,
                &known.interfaces,
                known,
            )
            .and_then(|ahead| {
                self.solve(
                    &prepared,
                    &known.interfaces,
                    known,
                    &known.callers.schemes,
                    ahead,
                )
            }),
        };
        let summarised = solved
            .and_then(|solved| {
                round_ahead(
                    self.image,
                    &prepared,
                    self.prototypes,
                    self.data,
                    known,
                    solved,
                )
            })
            .ok();
        self.lifted.keep(id, Ok(prepared));
        summarised
    }

    /// What each function of `work` (in `order`, at their `place`s
    /// there) finds ([`Self::find`]) for each of `views` that finds it
    /// again (`settling`), in its order, each a step of the progress: as
    /// lowering them one after another in `order` would, each queued on
    /// `pool` once its callees before it in `order` are found. `found`
    /// is the sweep's.
    #[expect(
        clippy::too_many_arguments,
        reason = "what a round reads of the program, the sweep and the views"
    )]
    fn round(
        self,
        pool: &Pool<'s>,
        work: &[FunctionId],
        place: &BTreeMap<FunctionId, usize>,
        found: &BTreeMap<u64, Found>,
        swept: Option<Arc<BTreeMap<u64, Found>>>,
        views: &Arc<Vec<Interfaces>>,
        settling: &[Settling],
    ) -> Vec<Finding> {
        let entries: Vec<u64> = work
            .iter()
            .map(|&id| self.program.functions.get(id).map_or(0, |f| f.entry))
            .collect();
        let places: Vec<usize> = work
            .iter()
            .map(|id| place.get(id).copied().unwrap_or_default())
            .collect();
        let mut round = Round {
            ids: work.to_vec(),
            index: entries.iter().enumerate().map(|(at, &e)| (e, at)).collect(),
            entries,
            places,
            reads: work
                .iter()
                .map(|&id| reads(self.program, id, found, settling))
                .collect(),
            finds: work
                .iter()
                .map(|id| settling.iter().map(|view| view.work.contains(id)).collect())
                .collect(),
            unmet: vec![0; work.len()],
            waiting: vec![Vec::new(); work.len()],
            guessed: (0..work.len()).map(|_| None).collect(),
            found: vec![None; work.len()],
            swept,
        };
        for at in 0..work.len() {
            let reads = round.reads.get(at).cloned().unwrap_or_default();
            round.wait(at, &reads);
        }
        let (done, finished) = mpsc::channel();
        let tasks = RoundTasks {
            round: Arc::new(Mutex::new(round)),
            views: Arc::clone(views),
            done,
        };
        for at in 0..work.len() {
            self.find(pool, &tasks, at);
        }
        let round = Arc::clone(&tasks.round);
        drop(tasks);
        for _ in 0..work.len() {
            // The pool stopped (a task panicked): its scope reports it.
            if pool.receive(&finished).is_none() {
                return Vec::new();
            }
            self.progress.step();
        }
        let found = core::mem::take(&mut lock(&round).found);
        found.into_iter().map(Option::unwrap_or_default).collect()
    }

    /// What function `id` finds in each of `views` that `finds` it again,
    /// with the interfaces it reads there (`reading`): where the sweep's
    /// finding stands (`swept`, [`Round::swept`]), that; else lowered.
    fn finding(
        self,
        id: FunctionId,
        views: &[Interfaces],
        reading: &[Reading],
        finds: &[bool],
        swept: Vec<Option<(Option<Interface>, BTreeSet<u64>)>>,
    ) -> Finding {
        let lowers = finds
            .iter()
            .zip(&swept)
            .any(|(&finds, swept)| finds && swept.is_none());
        let prepared = lowers.then(|| self.prepared(id));
        let finding = views
            .iter()
            .zip(reading)
            .zip(finds.iter().zip(swept))
            .map(|((known, read), (&finds, swept))| {
                finds.then(|| {
                    if let Some(swept) = swept {
                        return swept;
                    }
                    prepared
                        .as_ref()
                        .and_then(|prepared| prepared.as_ref().ok())
                        .and_then(|prepared| {
                            interface(
                                self.image,
                                prepared,
                                self.prototypes,
                                self.data,
                                read,
                                known,
                            )
                            .ok()
                        })
                        .map_or((None, BTreeSet::new()), |found| {
                            (found.interface, found.callees)
                        })
                })
            })
            .collect();
        if let Some(prepared) = prepared {
            self.lifted.keep(id, prepared);
        }
        finding
    }

    /// Queues on `pool`, after everything else, keeping function `id`'s
    /// L1 as the reading view's where that view decompiles it next
    /// ([`Self::reading`]): the reading view's L1 ([`reading_l1`]), what
    /// its lowering finds before reading its context found too. Where
    /// that fails, its L1 stays, and the view finds why again.
    fn read(self, pool: &Pool<'s>, id: FunctionId) {
        let Some(protector) = self.reading else {
            return;
        };
        pool.spawn(usize::MAX, move |_| {
            let Some(moved) = self.lifted.take_lifted(id) else {
                return;
            };
            let prepared = moved.prepared();
            match reading_l1(self.image, protector, &prepared, self.disabled) {
                Ok((reading, assumed)) => {
                    // Why it fails, if it does, lowering finds again.
                    let _ = with_context(
                        self.image,
                        reading.l1.entry,
                        &Interfaces::default(),
                        self.prototypes,
                        self.data,
                        |context| {
                            reading
                                .facts
                                .prepare(&reading.l1, context)
                                .map_err(|error| error.to_string())
                        },
                    );
                    self.lifted.keep_reading(id, reading, assumed);
                }
                Err(_) => self.lifted.keep(id, Ok(prepared)),
            }
        });
    }

    /// Queues on `pool` finding function `at` of the round `tasks` share:
    /// its interface in each view that finds it again, with what it reads
    /// ([`Round::reading`]), the callees before it not found yet as they
    /// were before the round. Once they are found, it is found if it
    /// looked up the same interfaces of them, else found again
    /// ([`Round::found`]); so are the functions waiting for it. Where it
    /// read an interface that was not among those it may read
    /// ([`Round::reads`]), it may read that one too.
    fn find(self, pool: &Pool<'s>, tasks: &RoundTasks, at: usize) {
        let place = lock(&tasks.round)
            .places
            .get(at)
            .copied()
            .unwrap_or_default();
        let tasks = tasks.clone();
        pool.spawn(place, move |pool| {
            loop {
                let (id, reading, finds, swept) = {
                    let round = lock(&tasks.round);
                    let id = round.ids.get(at).copied();
                    let finds = round.finds.get(at).cloned().unwrap_or_default();
                    let reading = round.reading(at, &tasks.views);
                    let swept: Vec<_> = tasks
                        .views
                        .iter()
                        .zip(&reading)
                        .map(|(known, read)| round.swept(at, known, read))
                        .collect();
                    (id, reading, finds, swept)
                };
                let Some(id) = id else {
                    return;
                };
                let finding = self.finding(id, &tasks.views, &reading, &finds, swept);
                let mut round = lock(&tasks.round);
                let unread: BTreeSet<u64> = finding
                    .iter()
                    .flatten()
                    .flat_map(|(_, callees)| callees.iter().copied())
                    .filter(|callee| {
                        round
                            .reads
                            .get(at)
                            .is_some_and(|reads| !reads.contains(callee))
                    })
                    .collect();
                round.wait(at, &unread);
                if let Some(reads) = round.reads.get_mut(at) {
                    reads.extend(unread);
                }
                if round.unmet.get(at).is_some_and(|&unmet| unmet > 0) {
                    if let Some(guessed) = round.guessed.get_mut(at) {
                        *guessed = Some((reading, finding));
                    }
                    return;
                }
                if !round.agrees(at, &tasks.views, &reading, &finding) {
                    continue;
                }
                let (found, again) = round.found(at, finding, &tasks.views);
                let settled: Vec<FunctionId> = found
                    .iter()
                    .filter(|&&at| round.settled(at))
                    .filter_map(|&at| round.ids.get(at).copied())
                    .collect();
                drop(round);
                for id in settled {
                    self.read(pool, id);
                }
                for waiter in again {
                    self.find(pool, &tasks, waiter);
                }
                // The round's views are its caller's again once every
                // task is through with them.
                let RoundTasks { round, views, done } = tasks;
                drop((round, views));
                for at in found {
                    pool.post(&done, at);
                }
                return;
            }
        });
    }
}

/// `mutex`'s value, whatever thread panicked holding it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The interfaces of its callees a function's lowering ahead read, by
/// entry ([`Lowerer::solved_ahead`]).
type Reading = BTreeMap<u64, Interface>;

/// How many functions per thread the sweep lifts, lowers and solves ahead
/// of the one it rounds ([`Lowerer::solved_ahead`]). Each waits for its
/// callees to be lowered, then solved, so a call chain's run one after
/// another; the further ahead, the less the sweep waits for them, and the
/// more functions it holds: on perf, 16 a thread waited 2.5 s of a 6.4 s
/// sweep, 64 2.0 s of 6.3 s (1.6 GB more at the peak).
const SOLVE_AHEAD: usize = 16;

/// What the tasks of [`Lowerer::solved_ahead`] share: the [`Schedule`],
/// what a function is lowered ahead with but its callees' interfaces, and
/// where the functions seen through go.
#[derive(Clone)]
struct Sweeping {
    schedule: Arc<Mutex<Schedule>>,
    base: Arc<Interfaces>,
    arrivals: Sender<(usize, Arrived)>,
}

/// What a thread does for [`Lowerer::solved_ahead`] ([`Lowerer::run`]):
/// lift the function at a place in the order; lower it ahead, lifted (its
/// L1 as it moves), with the interfaces of its callees it reads; or solve
/// its types, lowered, with those and the schemes of its callees.
enum Work {
    Lift(usize, FunctionId),
    Lower(usize, Box<Moved>, Reading),
    Solve(usize, Box<Moved>, Box<Ahead>, Reading, Box<Schemes>),
}

impl Work {
    /// The place of its function in the order.
    const fn place(&self) -> usize {
        match *self {
            Self::Lift(at, _) | Self::Lower(at, ..) | Self::Solve(at, ..) => at,
        }
    }
}

/// What a thread did ([`Work`]): the function at a place lifted (its L1
/// as it moves), lowered ahead (with the interfaces it read) or its
/// types solved (with those, and the schemes it read), or why it is not.
enum Done {
    Lifted(usize, Result<Box<Moved>, String>),
    Lowered(usize, Reading, Box<Moved>, Result<Box<Ahead>, String>),
    Solved(usize, Reading, Box<Schemes>, Box<Moved>, SolvedTypes),
}

/// What solving a function's types ahead solved ([`Lowerer::solve`]),
/// or why lowering or solving it failed.
type SolvedTypes = Result<Box<SolvedAhead>, String>;

/// A function as it arrives from the threads to the sweep
/// ([`Lowerer::solved_ahead`]): the interfaces of its callees its
/// lowering read, the schemes of its callees its solve read, and its L1
/// (as it moves) with its types solved, or why lowering or solving it
/// failed; or why there is no L1.
struct Arrived {
    read: Reading,
    schemes: Box<Schemes>,
    l1: Result<(Box<Moved>, SolvedTypes), String>,
}

/// The functions waiting, by place, for their callees before them to
/// reach a stage ([`Schedule`]): how many of each one's callees are yet
/// to, the waiting functions each is a callee of, and what each holds
/// for when they have, once it does.
struct Gate<T> {
    unmet: BTreeMap<usize, usize>,
    waiting: BTreeMap<usize, Vec<usize>>,
    held: BTreeMap<usize, T>,
}

impl<T> Gate<T> {
    /// None waiting.
    const fn new() -> Self {
        Self {
            unmet: BTreeMap::new(),
            waiting: BTreeMap::new(),
            held: BTreeMap::new(),
        }
    }

    /// The function at `at` waits for `callees`, yet to reach the stage.
    fn wait(&mut self, at: usize, callees: Vec<usize>) {
        if callees.is_empty() {
            return;
        }
        self.unmet.insert(at, callees.len());
        for callee in callees {
            self.waiting.entry(callee).or_default().push(at);
        }
    }

    /// `item` of the function at `at` back if it waits for none of its
    /// callees, else none: held until they have reached the stage.
    fn pass(&mut self, at: usize, item: T) -> Option<T> {
        if self.unmet.contains_key(&at) {
            self.held.insert(at, item);
            return None;
        }
        Some(item)
    }

    /// The function at `callee` reached the stage: the items of the
    /// functions that waited for it last and hold one.
    fn reached(&mut self, callee: usize) -> Vec<(usize, T)> {
        let mut passed = Vec::new();
        for waiter in self.waiting.remove(&callee).unwrap_or_default() {
            let Some(count) = self.unmet.get_mut(&waiter) else {
                continue;
            };
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.unmet.remove(&waiter);
                if let Some(item) = self.held.remove(&waiter) {
                    passed.push((waiter, item));
                }
            }
        }
        passed
    }
}

/// A function lowered ahead waiting for its callees' schemes to solve its
/// types: its L1 (as it moves), what lowering found, and the interfaces
/// of its callees it read.
type Unsolved = (Box<Moved>, Box<Ahead>, Reading);

/// What [`Lowerer::solved_ahead`] knows of the functions it works on, by
/// their places in `order`: each one's callees before it, the interfaces
/// of those lowered and the schemes of those solved (`None`: one has
/// none), and those waiting for their callees to be either.
struct Schedule {
    entries: Vec<Option<u64>>,
    callees: Vec<Vec<usize>>,
    interfaces: BTreeMap<usize, Option<Interface>>,
    summaries: BTreeMap<usize, Option<Summary>>,
    /// The functions waiting to be lowered, lifted.
    lowering: Gate<Box<Moved>>,
    /// The functions waiting to be solved, lowered.
    solving: Gate<Unsolved>,
    /// What an earlier sweep knew at its end, where there was one: each
    /// function is lowered and solved at once with the interfaces and
    /// schemes of its callees it found, which the sweep checks
    /// ([`Lowerer::summarised`]).
    guess: Option<Arc<Interfaces>>,
}

impl Schedule {
    /// The functions of `program` in `order`, none lowered nor solved:
    /// each one's callees before it (what it calls or jumps to).
    fn new(program: &Program, order: &[FunctionId], guess: Option<Arc<Interfaces>>) -> Self {
        let place: BTreeMap<FunctionId, usize> =
            order.iter().enumerate().map(|(at, &id)| (id, at)).collect();
        let callees = order
            .iter()
            .enumerate()
            .map(|(at, &id)| {
                let before: BTreeSet<usize> = targets(program, id)
                    .into_iter()
                    .filter_map(|target| program.function_at(target))
                    .filter_map(|callee| place.get(&callee).copied())
                    .filter(|&callee| callee < at)
                    .collect();
                before.into_iter().collect()
            })
            .collect();
        Self {
            entries: order
                .iter()
                .map(|&id| program.functions.get(id).map(|f| f.entry))
                .collect(),
            callees,
            interfaces: BTreeMap::new(),
            summaries: BTreeMap::new(),
            lowering: Gate::new(),
            solving: Gate::new(),
            guess,
        }
    }

    /// The interfaces of the function at `at`'s callees, lowered.
    fn reading(&self, at: usize) -> Reading {
        if let Some(guess) = &self.guess {
            return self
                .callees
                .get(at)
                .into_iter()
                .flatten()
                .filter_map(|&callee| {
                    let entry = (*self.entries.get(callee)?)?;
                    Some((entry, guess.interfaces.get(&entry)?.clone()))
                })
                .collect();
        }
        self.callees
            .get(at)
            .into_iter()
            .flatten()
            .filter_map(|&callee| {
                let interface = self.interfaces.get(&callee)?.clone()?;
                Some(((*self.entries.get(callee)?)?, interface))
            })
            .collect()
    }

    /// The schemes of the function at `at`'s callees, solved, for solving
    /// it: each of theirs before its ([`Schemes::before`]).
    fn schemes(&self, at: usize) -> Schemes {
        let entry = |place: usize| self.entries.get(place).copied().flatten();
        let mut schemes = Schemes::new();
        for &callee in self.callees.get(at).into_iter().flatten() {
            let summary = match &self.guess {
                Some(guess) => entry(callee)
                    .zip(entry(at))
                    .and_then(|(callee, at)| guess.callers.schemes.before(at, callee)),
                None => self.summaries.get(&callee).and_then(Option::as_ref),
            };
            if let Some(summary) = summary
                && let Some(entry) = entry(callee)
            {
                schemes.visit(entry);
                schemes.insert(entry, summary.clone());
            }
        }
        if let Some(entry) = entry(at) {
            schemes.visit(entry);
        }
        schemes
    }

    /// The function at `at` to lift, lower and solve: it waits for its
    /// callees yet to be lowered, and to be solved.
    fn admit(&mut self, at: usize) {
        if self.guess.is_some() {
            return;
        }
        let callees = self.callees.get(at).map_or(&[][..], Vec::as_slice);
        let unlowered = callees
            .iter()
            .copied()
            .filter(|callee| !self.interfaces.contains_key(callee))
            .collect();
        let unsolved = callees
            .iter()
            .copied()
            .filter(|callee| !self.summaries.contains_key(callee))
            .collect();
        self.lowering.wait(at, unlowered);
        self.solving.wait(at, unsolved);
    }

    /// What `done` lets the threads do, and the function it is of where
    /// that is through, to arrive in the sweep: its types solved, or it
    /// failed (it has no interface nor scheme then, for its callers).
    fn done(&mut self, done: Done) -> (Vec<Work>, Option<(usize, Arrived)>) {
        let failed = |read, l1| Arrived {
            read,
            schemes: Box::new(Schemes::new()),
            l1,
        };
        match done {
            Done::Lifted(at, Ok(moved)) => {
                let lower = self.lowering.pass(at, moved);
                let work = lower.map(|moved| Work::Lower(at, moved, self.reading(at)));
                (work.into_iter().collect(), None)
            }
            Done::Lifted(at, Err(error)) => (
                self.failed(at),
                Some((at, failed(Reading::new(), Err(error)))),
            ),
            Done::Lowered(at, read, moved, Err(error)) => (
                self.failed(at),
                Some((at, failed(read, Ok((moved, Err(error)))))),
            ),
            Done::Lowered(at, read, moved, Ok(ahead)) => {
                let mut works = self.lowered(at, ahead.found.interface.clone());
                if let Some((moved, ahead, read)) = self.solving.pass(at, (moved, ahead, read)) {
                    works.push(Work::Solve(
                        at,
                        moved,
                        ahead,
                        read,
                        Box::new(self.schemes(at)),
                    ));
                }
                (works, None)
            }
            Done::Solved(at, read, schemes, moved, solved) => {
                let summary = solved
                    .as_ref()
                    .ok()
                    .and_then(|solved| solved.summary.clone());
                let arrived = Arrived {
                    read,
                    schemes,
                    l1: Ok((moved, solved)),
                };
                (self.solved(at, summary), Some((at, arrived)))
            }
        }
    }

    /// The function at `at` not lifted or lowered: it has no interface nor
    /// scheme. The work of the functions waiting for it last.
    fn failed(&mut self, at: usize) -> Vec<Work> {
        let mut works = self.lowered(at, None);
        works.extend(self.solved(at, None));
        works
    }

    /// The function at `at` lowered, with `interface`: the lowerings of the
    /// lifted functions waiting for it last.
    fn lowered(&mut self, at: usize, interface: Option<Interface>) -> Vec<Work> {
        self.interfaces.insert(at, interface);
        self.lowering
            .reached(at)
            .into_iter()
            .map(|(waiter, moved)| Work::Lower(waiter, moved, self.reading(waiter)))
            .collect()
    }

    /// The function at `at` solved, with `summary`: the solves of the
    /// lowered functions waiting for it last.
    fn solved(&mut self, at: usize, summary: Option<Summary>) -> Vec<Work> {
        self.summaries.insert(at, summary);
        self.solving
            .reached(at)
            .into_iter()
            .map(|(waiter, (moved, ahead, read))| {
                Work::Solve(waiter, moved, ahead, read, Box::new(self.schemes(waiter)))
            })
            .collect()
    }
}

/// Whether solving a function's types ahead, which solved `solved` for
/// the function at `entry` with its callees' schemes `read`, read of
/// each callee it may look up the scheme `known` has (none where it has
/// none): then solving it with `known` solves the same.
fn schemes_alike(entry: u64, solved: &SolvedAhead, read: &Schemes, known: &Schemes) -> bool {
    solved
        .callees
        .iter()
        .all(|&callee| read.before(entry, callee) == known.before(entry, callee))
}

/// Whether lowering a function ahead, which found `found` with its
/// callees' interfaces `read`, read of each callee it looked up the
/// interface `known` has (none where it has none): then lowering it with
/// `known` finds the same.
fn read_alike(found: &Found, read: &Reading, known: &BTreeMap<u64, Interface>) -> bool {
    found
        .callees
        .iter()
        .chain(
            found
                .assumed
                .iter()
                .flat_map(|assumed| assumed.callees.iter()),
        )
        .all(|callee| read.get(callee) == known.get(callee))
}

/// One view's progress through [`settle`].
#[derive(Default)]
struct Settling {
    /// The functions it finds again this round.
    work: BTreeSet<FunctionId>,
    /// When each function's interface last changed, by entry.
    changed: BTreeMap<u64, Time>,
    /// For each function found, when it was, and the entries whose
    /// interfaces its lowering read.
    read: BTreeMap<FunctionId, (Time, BTreeSet<u64>)>,
}

/// The functions of those `found` (each function's [`Found`], by entry)
/// that return in the vector result register though their bodies say the
/// integer one, with that register: every exit writes both
/// ([`Found::alternative`]: `__scalbnf` works on the exponent in `eax`
/// down to its last instruction), some caller reads the vector register
/// after calling it ([`Found::strays`]: a register a call may change is
/// read only where the callee returns in it), and no caller is seen to
/// read the integer one, itself or through callers that return it on
/// ([`unread`] of the callers seen alone: a wrapper that jumps to it
/// returns whichever it returns). The body alone cannot tell such a
/// function from one that returns the integer and leaves a float it
/// compared; the callers can. [`settle`] then finds its interface, and
/// its callers', again.
fn preferred(program: &Program, found: &BTreeMap<u64, Found>) -> BTreeMap<u64, RegisterId> {
    let unseen = unread(program, BTreeSet::new(), found);
    found
        .iter()
        .filter_map(|(&entry, function)| {
            let register = function.alternative?.register;
            let read = found.values().any(|caller| caller.strays.contains(&entry));
            (read && unseen.contains(&entry)).then_some((entry, register))
        })
        .collect()
}

/// The top-down specialisation of the functions `found` (each function's
/// [`Found`], by entry): for each one not `whole`, the parameters other
/// than padding ([`Found::padding`]) every call to it passes one class at
/// ([`Found::arguments`], joined by
/// [`Argument::join`]), with the class. A caller whose calls to it give
/// no arguments (its solve refused, or a call typed otherwise than by
/// the callee's interface) blocks every parameter.
fn specialised(
    whole: &BTreeSet<u64>,
    found: &BTreeMap<u64, Found>,
) -> BTreeMap<u64, Vec<(Source, Class)>> {
    let mut joined: BTreeMap<u64, Option<Vec<(Source, Argument)>>> = BTreeMap::new();
    for function in found.values() {
        for &callee in function.passes.keys() {
            if whole.contains(&callee) {
                continue;
            }
            let passed = function.arguments.get(&callee);
            let slot = joined.entry(callee).or_insert_with(|| passed.cloned());
            let (Some(known), Some(passed)) = (slot.as_mut(), passed) else {
                *slot = None;
                continue;
            };
            for (source, argument) in known.iter_mut() {
                *argument = passed
                    .iter()
                    .find(|(at, _)| at == source)
                    .map_or(Argument::Unknown, |&(_, other)| argument.join(other));
            }
        }
    }
    joined
        .into_iter()
        .filter_map(|(callee, arguments)| {
            // A padding parameter takes what callers leave there.
            let padding = found.get(&callee)?.padding();
            let classes: Vec<(Source, Class)> = arguments?
                .into_iter()
                .filter(|(source, _)| match source {
                    Source::Register(piece) => !padding.contains(&piece.register),
                    Source::Stack { .. } => true,
                })
                .filter_map(|(source, argument)| Some((source, argument.class()?)))
                .collect();
            (!classes.is_empty()).then_some((callee, classes))
        })
        .collect()
}

/// The entries of the functions of `program` whose return value no caller
/// reads: of those `found` (each function's [`Found`], by entry), all but
/// the `whole` ones, those read ([`Read::Yes`]) and those whose callers
/// return their result where theirs is read ([`Read::Returned`]).
fn unread(
    program: &Program,
    mut kept: BTreeSet<u64>,
    found: &BTreeMap<u64, Found>,
) -> BTreeSet<u64> {
    // For each caller, the callees whose result it returns.
    let mut passes: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (&caller, function) in found {
        for (&callee, &read) in &function.results {
            match read {
                Read::Yes => {
                    kept.insert(callee);
                }
                Read::Returned => passes.entry(caller).or_default().push(callee),
                Read::No => {}
            }
        }
    }
    let mut work: Vec<u64> = kept.iter().copied().collect();
    while let Some(caller) = work.pop() {
        for &callee in passes.get(&caller).map_or(&[][..], Vec::as_slice) {
            if kept.insert(callee) {
                work.push(callee);
            }
        }
    }
    program
        .functions
        .values()
        .map(|function| function.entry)
        .filter(|entry| !kept.contains(entry))
        .collect()
}

/// A function's parameter: its entry and register.
type Parameter = (u64, RegisterId);

/// The register parameters of `interface`, in order.
fn registers(interface: &Interface) -> Vec<RegisterId> {
    interface
        .parameters
        .iter()
        .filter_map(|source| match source {
            Source::Register(piece) => Some(piece.register),
            Source::Stack { .. } => None,
        })
        .collect()
}

/// Whether `interface` has stack parameters: then every integer argument
/// register is a parameter. Stack parameters are printed as scalars, and
/// C passes a scalar on the stack only after the integer argument
/// registers are taken, so a prototype with one names them all. (A struct
/// over 16 bytes or a `long double` goes on the stack without taking a
/// register; until such a parameter is placed, the registers before it
/// stay.)
fn stack(interface: &Interface) -> bool {
    interface
        .parameters
        .iter()
        .any(|source| matches!(source, Source::Stack { .. }))
}

/// The registers before `register` in `convention`'s order: its earlier
/// argument registers of the same kind, or where arguments take
/// registers by position, of earlier positions.
fn before(convention: &Convention, register: RegisterId) -> Vec<RegisterId> {
    let lists = [&convention.arguments, &convention.float_arguments];
    let mut earlier = Vec::new();
    for list in lists {
        let Some(position) = list.iter().position(|&r| r == register) else {
            continue;
        };
        if convention.positional {
            earlier.extend(lists.iter().flat_map(|list| list.iter().take(position)));
        } else {
            earlier.extend(list.iter().take(position));
        }
    }
    earlier
}

/// How a callee takes what a call passes in one register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Takes {
    /// It may read it: it has no interface (its callers pass the
    /// convention's integer argument registers), it is a variadic one's
    /// argument past its named parameters, or a register other than an
    /// integer argument one its interface lacks ([`takes`]).
    Always,
    /// Where its parameter in that register is read.
    Parameter,
    /// Never: no call passes it.
    Never,
}

/// How a callee of `interface` (`None`: none) under `convention` takes
/// what a call passes in `register`. The interface is the one the sweep
/// found, before the drops; lowering again with fewer parameters
/// elsewhere never adds an integer argument register to it (a callee
/// without an interface took them all), but may a vector or other one a
/// cycle's convention did not pass, which is then taken as read.
fn takes(convention: &Convention, interface: Option<&Interface>, register: RegisterId) -> Takes {
    let integer = convention.arguments.contains(&register);
    let Some(interface) = interface else {
        return if integer { Takes::Always } else { Takes::Never };
    };
    if registers(interface).contains(&register) {
        Takes::Parameter
    } else if integer && !interface.variadic {
        Takes::Never
    } else {
        Takes::Always
    }
}

/// The register parameters of the functions `found` (each function's
/// [`Found`], by entry, its interface as the sweep found it) no run
/// reads, under `convention`, by entry (in order): those neither read
/// nor before a read one in the convention's order (nor, with stack
/// parameters, an integer argument register). A function's register is
/// read where its body reads it ([`Found::reads`]), passes it to a callee
/// that reads what it is given ([`Found::opaque`], [`Takes::Always`]), or
/// passes it to a function of the program at a parameter that is read
/// ([`Found::undeclared`], [`Found::passes`]): the least fixed point, so
/// what a cycle only passes around is read by none.
/// A function whose prototype is its own (debug information's, the
/// user's: [`Found::own_reads`]) reads only what its body reads or
/// computes from: what it passes on in place to a callee that may read it
/// the declaration says it takes nothing in.
/// With `assume`, a register a function only passes on is not read where
/// some call leaves it undefined ([`Found::passed_on`],
/// [`left_by_calls`]), and, if nothing says the callee reads it
/// ([`Found::forwarded`]; one with no interface, a variadic definition
/// past its named parameters), read only where a call sets it
/// ([`Reads::set_by_calls`]; to a fixed point with the rest); and a
/// function with a declaration that is not its own reads as one whose
/// prototype is ([`taken`]); and no register of the x87 unit is a
/// parameter ([`Convention::x87`]: no convention passes an argument
/// there).
fn unread_parameters(
    convention: &Convention,
    found: &BTreeMap<u64, Found>,
    assume: bool,
) -> BTreeMap<u64, Vec<RegisterId>> {
    let left = if assume {
        left_by_calls(found)
    } else {
        BTreeSet::new()
    };
    let mut reads = Reads::new(found, left, assume);
    // For each parameter, the registers of callers that pass their entry
    // value there.
    let mut passers: BTreeMap<Parameter, Vec<Parameter>> = BTreeMap::new();
    for (&entry, function) in found {
        if let Some(taken) = taken(function, assume) {
            for &register in taken {
                reads.read((entry, register));
            }
            // What it passes on its callees' reading makes it read no more.
            continue;
        }
        for &register in &function.reads {
            reads.read((entry, register));
        }
        for &register in &function.opaque {
            if !assume || !function.forwarded.contains(&register) {
                reads.mark((entry, register));
            }
        }
        for &callee in &function.undeclared {
            let interface = found.get(&callee).and_then(|f| f.interface.as_ref());
            for (&at, passed) in function.passes.get(&callee).into_iter().flatten() {
                let passing = passed.entries.iter().map(|&register| (entry, register));
                match takes(convention, interface, at) {
                    Takes::Always => {
                        // Assumed no argument unless a call sets it: its
                        // own register's entry value, as found, to code
                        // that states nothing of it (a stub jumping to
                        // an undeclared import; past the named
                        // parameters of a variadic definition with no
                        // format of its own).
                        let unstated = interface.is_none_or(|interface| {
                            interface.variadic && interface.format.is_none()
                        });
                        let found_so = assume
                            && unstated
                            && !passed.value
                            && passed.entries.iter().all(|&register| register == at);
                        for parameter in passing {
                            if found_so {
                                reads.unstated.insert(parameter);
                            } else {
                                reads.mark(parameter);
                            }
                        }
                    }
                    Takes::Parameter => passers.entry((callee, at)).or_default().extend(passing),
                    Takes::Never => {}
                }
            }
        }
    }
    loop {
        while let Some(parameter) = reads.work.pop() {
            for passer in passers.remove(&parameter).unwrap_or_default() {
                reads.mark(passer);
            }
        }
        if !assume {
            break;
        }
        reads.set_by_calls();
        if reads.work.is_empty() {
            break;
        }
    }
    let read = reads.read;
    let x87 = no_arguments(convention, assume);
    let mut unread = BTreeMap::new();
    for (&entry, function) in found {
        // A function that leaves for code it does not know has no
        // interface, but its prototype still says what it takes: of
        // the convention's argument registers, what it reads.
        let registers = match (&function.interface, taken(function, assume)) {
            (Some(interface), _) => registers(interface),
            (None, Some(_)) => convention
                .arguments
                .iter()
                .chain(&convention.float_arguments)
                .copied()
                .collect(),
            (None, None) => continue,
        };
        let mut kept: BTreeSet<RegisterId> = registers
            .iter()
            .copied()
            .filter(|&register| read.contains(&(entry, register)) && !x87.contains(&register))
            .collect();
        let earlier: Vec<RegisterId> = kept
            .iter()
            .flat_map(|&register| before(convention, register))
            .collect();
        kept.extend(earlier);
        if function.interface.as_ref().is_some_and(stack) {
            kept.extend(convention.arguments.iter().copied());
        }
        let dropped: Vec<RegisterId> = registers
            .into_iter()
            .filter(|register| !kept.contains(register))
            .collect();
        if !dropped.is_empty() {
            unread.insert(entry, dropped);
        }
    }
    unread
}

/// The registers that hold no argument under `assume`, the reading view's
/// x87 assumption: the x87 unit's ([`Convention::x87`]); none otherwise.
fn no_arguments(convention: &Convention, assume: bool) -> BTreeSet<RegisterId> {
    match &convention.x87 {
        Some(x87) if assume => x87.state().collect(),
        Some(_) | None => BTreeSet::new(),
    }
}

/// The registers `function`'s prototype says are all it takes, where
/// one says so: its own prototype's (debug information's, the user's:
/// [`Found::own_reads`]), or, with `assume`, those of a declaration that
/// is not its own (the type library's for the name it is exported under,
/// its mangling's: [`Found::declared_reads`]). Any other register it
/// only passes on: no parameter, whatever a callee reads or a caller
/// leaves there.
fn taken(function: &Found, assume: bool) -> Option<&BTreeSet<RegisterId>> {
    function.own_reads.as_ref().or(if assume {
        function.declared_reads.as_ref()
    } else {
        None
    })
}

/// The argument registers of the functions `found` that some call of the
/// program leaves undefined: at some call, on some path, the register
/// holds an undefined value ([`Passed::undefined`]: what an earlier call
/// left there), or the entry value of a register the caller only passes
/// on ([`Found::passed_on`]) that is itself left so (to a fixed point),
/// or of one the caller's prototype says it takes nothing in ([`taken`]).
/// C gives a function one prototype, so such a call shows the function
/// takes no argument there, whatever it passes the register on to.
fn left_by_calls(found: &BTreeMap<u64, Found>) -> BTreeSet<Parameter> {
    let mut left: BTreeSet<Parameter> = BTreeSet::new();
    loop {
        let mut grew = false;
        for (&caller, function) in found {
            let taken = taken(function, true);
            for (&callee, passes) in &function.passes {
                for (&at, passed) in passes {
                    let leaves = passed.undefined
                        || passed.entries.iter().any(|register| {
                            taken.is_some_and(|taken| !taken.contains(register))
                                || (function.passed_on.contains(register)
                                    && left.contains(&(caller, *register)))
                        });
                    grew |= leaves && left.insert((callee, at));
                }
            }
        }
        if !grew {
            return left;
        }
    }
}

/// The parameters read so far ([`unread_parameters`]).
struct Reads<'a> {
    /// Each function's [`Found`], by entry.
    found: &'a BTreeMap<u64, Found>,
    /// Those read.
    read: BTreeSet<Parameter>,
    /// Those read whose consequences are not drawn yet.
    work: Vec<Parameter>,
    /// Those some call of the program leaves undefined
    /// ([`left_by_calls`]): under the reading view's assumption only.
    left: BTreeSet<Parameter>,
    /// Those a call of the program sets ([`Self::set_by_calls`]).
    set: BTreeSet<Parameter>,
    /// Those their function only passes on as it found them to code that
    /// states nothing of them (a function with no interface, a variadic
    /// definition past its named parameters): under the reading view's
    /// assumption, read only where a call sets them.
    unstated: BTreeSet<Parameter>,
    /// The callee-saved registers their function keeps ([`Found::kept`]):
    /// under the reading view's assumption, never read.
    kept: BTreeSet<Parameter>,
}

impl<'a> Reads<'a> {
    /// None read yet of the functions `found`, whose calls leave `left`
    /// undefined; with `assume`, none of their kept registers ever.
    fn new(found: &'a BTreeMap<u64, Found>, left: BTreeSet<Parameter>, assume: bool) -> Self {
        let kept = if assume {
            found
                .iter()
                .flat_map(|(&entry, function)| {
                    function.kept.iter().map(move |&register| (entry, register))
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        Self {
            found,
            read: BTreeSet::new(),
            work: Vec::new(),
            left,
            set: BTreeSet::new(),
            unstated: BTreeSet::new(),
            kept,
        }
    }

    /// `parameter` is read, whatever its callers pass: its function's
    /// body reads it, or its own prototype has it; never a register its
    /// function keeps, under the reading view's assumption.
    fn read(&mut self, parameter: Parameter) {
        if !self.kept.contains(&parameter) && self.read.insert(parameter) {
            self.work.push(parameter);
        }
    }

    /// Whether `parameter` holds no argument by what a call shows: its
    /// function only passes it on, and a call of the program leaves it
    /// undefined. A value another call leaves there is then taken for a
    /// stale one (what the register held for something else), not for
    /// an argument.
    fn left_undefined(&self, parameter: Parameter) -> bool {
        self.left.contains(&parameter)
            && self
                .found
                .get(&parameter.0)
                .is_some_and(|function| function.passed_on.contains(&parameter.1))
    }

    /// Whether `parameter` is a register its function's prototype says it
    /// takes nothing in ([`taken`], under the reading view's assumption):
    /// whatever a call leaves there is no argument.
    fn untaken(&self, parameter: Parameter) -> bool {
        self.found
            .get(&parameter.0)
            .and_then(|function| taken(function, true))
            .is_some_and(|taken| !taken.contains(&parameter.1))
    }

    /// What `parameter`'s function passes it on to reads it: it is read,
    /// unless a call shows it holds no argument
    /// ([`Self::left_undefined`]).
    fn mark(&mut self, parameter: Parameter) {
        if !self.left_undefined(parameter) {
            self.read(parameter);
        }
    }

    /// Finds the argument registers a call of the program sets: it
    /// passes a value there, or the entry value of a register of its
    /// caller that is read or itself set (to a fixed point: a value
    /// handed down a chain of functions that each only pass it on is set
    /// in each), and no call shows it holds none
    /// ([`Self::left_undefined`]) nor does its function's prototype
    /// ([`Self::untaken`]). Those of them a function only passes on
    /// where nothing says the callee reads it ([`Found::forwarded`],
    /// [`Self::unstated`]) hold an argument, then: read.
    fn set_by_calls(&mut self) {
        let found = self.found;
        loop {
            let mut grew = false;
            for (&caller, function) in found {
                for (&callee, passes) in &function.passes {
                    for (&at, passed) in passes {
                        let parameter = (callee, at);
                        let holds = |register: &RegisterId| {
                            let own = (caller, *register);
                            self.read.contains(&own) || self.set.contains(&own)
                        };
                        if self.set.contains(&parameter)
                            || self.left_undefined(parameter)
                            || self.untaken(parameter)
                            || !(passed.value || passed.entries.iter().any(holds))
                        {
                            continue;
                        }
                        self.set.insert(parameter);
                        grew = true;
                        if self.unstated.contains(&parameter)
                            || found
                                .get(&callee)
                                .is_some_and(|function| function.forwarded.contains(&at))
                        {
                            self.read(parameter);
                        }
                    }
                }
            }
            if !grew {
                break;
            }
        }
    }
}

/// The registers dropped from each function's interface of those `found`
/// (by entry, in the order of its interface): those no run reads
/// (`unread`, [`unread_parameters`]) and those every caller leaves
/// `garbage` in; of a function with no interface, those its own
/// prototype leaves unread.
fn dropped(
    found: &BTreeMap<u64, Found>,
    unread: &BTreeMap<u64, Vec<RegisterId>>,
    garbage: &BTreeMap<u64, Vec<RegisterId>>,
) -> BTreeMap<u64, Vec<RegisterId>> {
    found
        .iter()
        .filter_map(|(&entry, function)| {
            let unread = unread.get(&entry).map_or(&[][..], Vec::as_slice);
            let garbage = garbage.get(&entry).map_or(&[][..], Vec::as_slice);
            let dropped: Vec<RegisterId> = match &function.interface {
                Some(interface) => registers(interface)
                    .into_iter()
                    .filter(|register| unread.contains(register) || garbage.contains(register))
                    .collect(),
                None => unread.to_vec(),
            };
            (!dropped.is_empty()).then_some((entry, dropped))
        })
        .collect()
}

/// The parameter registers of the functions `found` (each function's
/// [`Found`], by entry) every caller leaves garbage in, under
/// `convention`, by entry, of those `unread` leaves ([`unread_parameters`]):
/// those of functions not `whole` that their body reads only to pass to
/// calls ([`Found::reads`]), that no call passes a value in
/// ([`Passed::value`]) or the entry value of a register its caller keeps,
/// and that no kept parameter after them in the convention's order keeps
/// (C passes arguments by position). The kept ones are the least fixed
/// point from those, so the dropped ones the most. (A caller's `unread`
/// register is passed on only where no parameter is read, so to none of
/// these.)
fn garbage(
    convention: &Convention,
    whole: &BTreeSet<u64>,
    found: &BTreeMap<u64, Found>,
    unread: &BTreeMap<u64, Vec<RegisterId>>,
) -> BTreeMap<u64, Vec<RegisterId>> {
    let mut fixed = Fixed::default();
    let mut parameters: BTreeMap<u64, Vec<RegisterId>> = BTreeMap::new();
    for (&entry, function) in found {
        let Some(interface) = &function.interface else {
            continue;
        };
        let unread = unread.get(&entry).map_or(&[][..], Vec::as_slice);
        let mut registers = registers(interface);
        registers.retain(|register| !unread.contains(register));
        let stack = stack(interface);
        if !whole.contains(&entry) {
            fixed.candidates.extend(
                registers
                    .iter()
                    .filter(|&register| {
                        !function.reads.contains(register)
                            && (!stack || !convention.arguments.contains(register))
                    })
                    .map(|&register| (entry, register)),
            );
        }
        parameters.insert(entry, registers);
    }
    for (&caller, function) in found {
        for (&callee, passed) in &function.passes {
            for &register in parameters.get(&callee).map_or(&[][..], Vec::as_slice) {
                fixed.passed(caller, (callee, register), passed.get(&register));
            }
        }
    }
    for (&entry, registers) in &parameters {
        for &register in registers {
            if !fixed.candidates.contains(&(entry, register)) {
                fixed.keep_before(convention, (entry, register));
            }
        }
    }
    while let Some(parameter) = fixed.work.pop() {
        fixed.keep_before(convention, parameter);
        for next in fixed.follows.remove(&parameter).unwrap_or_default() {
            fixed.keep(next);
        }
    }
    let mut garbage: BTreeMap<u64, Vec<RegisterId>> = BTreeMap::new();
    for (&entry, registers) in &parameters {
        let dropped: Vec<RegisterId> = registers
            .iter()
            .copied()
            .filter(|&register| {
                fixed.candidates.contains(&(entry, register))
                    && !fixed.kept.contains(&(entry, register))
            })
            .collect();
        if !dropped.is_empty() {
            garbage.insert(entry, dropped);
        }
    }
    garbage
}

/// The parameters kept so far ([`garbage`]).
#[derive(Default)]
struct Fixed {
    /// The parameters that may be garbage.
    candidates: BTreeSet<Parameter>,
    /// Those kept.
    kept: BTreeSet<Parameter>,
    /// Those kept whose consequences are not drawn yet.
    work: Vec<Parameter>,
    /// For each candidate, those a call passes its entry value to.
    follows: BTreeMap<Parameter, Vec<Parameter>>,
}

impl Fixed {
    /// Keeps `parameter`, if a candidate.
    fn keep(&mut self, parameter: Parameter) {
        if self.candidates.contains(&parameter) && self.kept.insert(parameter) {
            self.work.push(parameter);
        }
    }

    /// A call of `caller` passes `passed` (`None`: not known) where
    /// `parameter` is.
    fn passed(&mut self, caller: u64, parameter: Parameter, passed: Option<&Passed>) {
        let Some(passed) = passed.filter(|passed| !passed.value) else {
            self.keep(parameter);
            return;
        };
        for &register in &passed.entries {
            let forwarded = (caller, register);
            if self.candidates.contains(&forwarded) {
                self.follows.entry(forwarded).or_default().push(parameter);
            } else {
                self.keep(parameter);
            }
        }
    }

    /// Keeps the parameters of `parameter`'s function before it in
    /// `convention`'s order ([`before`]).
    fn keep_before(&mut self, convention: &Convention, (entry, register): Parameter) {
        for earlier in before(convention, register) {
            self.keep((entry, earlier));
        }
    }
}

/// No kept register ([`Found::kept`]) for the functions `found` whose
/// name (of `names`, by entry) is a Swift mangling (Swift 5's `$s`, 4's
/// `$S`, 3's `_T0`): Swift passes `self` and an async context in
/// callee-saved registers (`r13`/`x20`, `r14`/`x22`), which a function
/// using them too saves and restores, so they may hold arguments.
fn unkept_in_swift(found: &mut BTreeMap<u64, Found>, names: &BTreeMap<u64, String>) {
    for (entry, function) in found {
        let swift = names.get(entry).is_some_and(|name| {
            ["$s", "$S", "_T0"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        });
        if swift {
            function.kept.clear();
            if let Some(assumed) = function.assumed.as_mut() {
                assumed.kept.clear();
            }
        }
    }
}

/// The entries of the functions of `program` with callers we cannot see:
/// the entry point, exported functions, functions whose address is taken
/// (in code or in data), and functions no call or jump of another function
/// reaches.
fn visible(image: &Image<'_>, program: &Program, references: &References) -> BTreeSet<u64> {
    let exported = image
        .symbols
        .iter()
        .filter(|symbol| matches!(symbol.source, SymbolSource::Dynamic | SymbolSource::Export))
        .map(|symbol| symbol.address);
    let mut visible: BTreeSet<u64> = image.entry.into_iter().chain(exported).collect();
    for (id, function) in program.functions.iter() {
        let refs = references.to(function.entry);
        let taken = refs
            .iter()
            .any(|r| matches!(r.kind, Kind::Address | Kind::Pointer(_)));
        let reached = refs.iter().any(|r| {
            matches!(r.kind, Kind::Call | Kind::Jump) && r.function.is_some_and(|f| f != id)
        });
        if taken || !reached {
            visible.insert(function.entry);
        }
    }
    visible
}

/// The functions of `program`, each after those it calls or jumps to
/// ([`targets`]; but in cycles): [`callees_first`] with the functions a
/// function leaves for too, whose interface is as much what it returns
/// as a callee's is (a wrapper that jumps to `inner` returns what `inner`
/// does; found before it, it would take the convention's guess for it,
/// and its callers' reads of its result would be of the wrong register).
fn targets_first(program: &Program) -> Vec<FunctionId> {
    let next = |id: FunctionId| -> Vec<FunctionId> {
        targets(program, id)
            .into_iter()
            .filter_map(|target| program.function_at(target))
            .collect()
    };
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    for id in callees_first(program) {
        if program.functions.get(id).is_none() || !seen.insert(id) {
            continue;
        }
        let mut stack = vec![(id, next(id), 0usize)];
        while let Some((at, list, index)) = stack.last_mut() {
            if let Some(&target) = list.get(*index) {
                *index += 1;
                if seen.insert(target) {
                    stack.push((target, next(target), 0));
                }
            } else {
                order.push(*at);
                stack.pop();
            }
        }
    }
    order
}

/// The entries of the functions that function `id` of `program` calls or
/// jumps to, by its recovered graph.
fn targets(program: &Program, id: FunctionId) -> BTreeSet<u64> {
    let Some(function) = program.functions.get(id) else {
        return BTreeSet::new();
    };
    function
        .blocks
        .iter()
        .filter_map(|&block| match program.blocks.get(block)?.exit {
            Exit::Call {
                callee: Destination::Address(target),
                ..
            }
            | Exit::Jump(Destination::Address(target))
            | Exit::Branch(Destination::Address(target)) => {
                let callee = program.function_at(target)?;
                (callee != id).then_some(target)
            }
            Exit::Call { .. }
            | Exit::Next
            | Exit::Jump(_)
            | Exit::Branch(_)
            | Exit::Return
            | Exit::Stop
            | Exit::Invalid
            | Exit::Limit => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use binbun_decompile::format::Family;
    use binbun_decompile::lower::{Interface, Passed};
    use binbun_decompile::mapping::Piece;
    use binbun_decompile::prototype::Format;

    use super::*;

    const CALLEE: u64 = 0x100;

    /// The first argument register's 64 bits.
    const FIRST: Source = Source::Register(Piece {
        register: RegisterId(7),
        offset: 0,
        width: 64,
    });

    /// A caller whose calls to [`CALLEE`] pass `argument` at [`FIRST`]
    /// (`None`: its solve gave nothing).
    fn caller(argument: Option<Argument>) -> Found {
        let mut found = Found::default();
        found
            .passes
            .insert(CALLEE, BTreeMap::from([(RegisterId(7), Passed::default())]));
        if let Some(argument) = argument {
            found.arguments.insert(CALLEE, vec![(FIRST, argument)]);
        }
        found
    }

    /// The specialisation of [`CALLEE`] (its one parameter [`FIRST`],
    /// which its body reads or, `padding`, only passes on) with `callers`,
    /// `whole` or not.
    fn specialise_with(
        callers: Vec<Option<Argument>>,
        whole: bool,
        padding: bool,
    ) -> Option<Vec<(Source, Class)>> {
        let mut found: BTreeMap<u64, Found> = (0x1000..)
            .zip(callers)
            .map(|(entry, argument)| (entry, caller(argument)))
            .collect();
        let mut callee = Found {
            interface: Some(Interface {
                parameters: vec![FIRST],
                ..Interface::default()
            }),
            ..Found::default()
        };
        if !padding {
            callee.reads.insert(RegisterId(7));
        }
        found.insert(CALLEE, callee);
        let whole: BTreeSet<u64> = whole.then_some(CALLEE).into_iter().collect();
        specialised(&whole, &found).remove(&CALLEE)
    }

    /// [`specialise_with`] a callee that reads its parameter.
    fn specialise(callers: Vec<Option<Argument>>, whole: bool) -> Option<Vec<(Source, Class)>> {
        specialise_with(callers, whole, false)
    }

    #[test]
    fn a_parameter_every_caller_passes_a_pointer_at_is_a_pointer() {
        let pointer = Argument::Class(Class::Pointer(None));
        let callers = vec![Some(pointer), Some(Argument::Zero), Some(pointer)];
        assert_eq!(
            specialise(callers, false),
            Some(vec![(FIRST, Class::Pointer(None))])
        );
    }

    #[test]
    fn one_disagreeing_or_unsolved_caller_blocks_it() {
        let pointer = Some(Argument::Class(Class::Pointer(None)));
        let code = Some(Argument::Class(Class::Code));
        assert_eq!(specialise(vec![pointer, code, pointer], false), None);
        // A non-zero integer constant is no pointer.
        assert_eq!(
            specialise(vec![pointer, Some(Argument::Integer)], false),
            None
        );
        assert_eq!(specialise(vec![pointer, None], false), None);
    }

    #[test]
    fn a_callee_with_callers_we_cannot_see_is_not_specialised() {
        let pointer = Some(Argument::Class(Class::Pointer(None)));
        assert_eq!(specialise(vec![pointer, pointer], true), None);
    }

    #[test]
    fn a_padding_parameter_is_not_specialised() {
        let pointer = Some(Argument::Class(Class::Pointer(None)));
        assert_eq!(specialise_with(vec![pointer, pointer], false, true), None);
    }

    /// System V's integer argument registers in [`convention`]: `rdi`,
    /// `rsi`, `rdx`, `rcx`, `r8`, `r9` as 7, 6, 2, 1, 8, 9; `xmm0` as 20.
    const ARGUMENTS: [u16; 6] = [7, 6, 2, 1, 8, 9];

    /// A System V-shaped convention ([`ARGUMENTS`], one vector argument
    /// register), not positional.
    fn convention() -> Convention {
        Convention {
            arguments: ARGUMENTS.map(RegisterId).to_vec(),
            float_arguments: vec![RegisterId(20)],
            ..Convention::default()
        }
    }

    /// The 64 bits of `register` as a parameter.
    fn whole(register: u16) -> Source {
        Source::Register(Piece {
            register: RegisterId(register),
            offset: 0,
            width: 64,
        })
    }

    /// A function taking the first `count` integer argument registers,
    /// reading `reads` itself.
    fn function(count: usize, reads: &[u16]) -> Found {
        Found {
            interface: Some(Interface {
                parameters: ARGUMENTS.iter().take(count).map(|&r| whole(r)).collect(),
                ..Interface::default()
            }),
            reads: reads.iter().copied().map(RegisterId).collect(),
            ..Found::default()
        }
    }

    /// A computed value in an argument register.
    fn value() -> Passed {
        Passed {
            value: true,
            ..Passed::default()
        }
    }

    /// `function` calls the function at `target` with no prototype,
    /// passing its own entry values of `registers` on in place.
    fn passes_on(function: &mut Found, target: u64, registers: &[u16]) {
        function.undeclared.insert(target);
        let passed = function.passes.entry(target).or_default();
        for &register in registers {
            passed.insert(
                RegisterId(register),
                Passed {
                    entries: BTreeSet::from([RegisterId(register)]),
                    ..Passed::default()
                },
            );
        }
    }

    /// The unread parameters of `found`, by entry, as register numbers.
    fn unread_of(found: &BTreeMap<u64, Found>) -> BTreeMap<u64, Vec<u16>> {
        unread_under(found, false)
    }

    /// [`unread_of`], under the reading view's assumption if `assume`.
    fn unread_under(found: &BTreeMap<u64, Found>, assume: bool) -> BTreeMap<u64, Vec<u16>> {
        unread_parameters(&convention(), found, assume)
            .into_iter()
            .map(|(entry, registers)| (entry, registers.iter().map(|r| r.0).collect()))
            .collect()
    }

    /// `open_like(path, flags)` reads both and passes `rdx` on as it
    /// found it past a variadic callee's named parameters.
    fn open_like() -> Found {
        let mut function = function(3, &[7, 6]);
        function.opaque.insert(RegisterId(2));
        function.forwarded.insert(RegisterId(2));
        function
    }

    #[test]
    fn a_register_only_passed_on_is_a_parameter_unless_assumed_not() {
        let found = BTreeMap::from([(0x100, open_like())]);
        // Sound: the callee may read it.
        assert_eq!(unread_of(&found), BTreeMap::new());
        // The reading view: no caller sets it.
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![2])])
        );
    }

    #[test]
    fn a_register_only_passed_on_stays_where_a_call_sets_it() {
        // `caller` passes a value in `rdx`; `through` reads its own `rdx`
        // and passes it on in place: both set `open_like`'s.
        let mut caller = function(0, &[]);
        caller.undeclared.insert(0x100);
        caller
            .passes
            .entry(0x100)
            .or_default()
            .insert(RegisterId(2), value());
        let found = BTreeMap::from([(0x100, open_like()), (0x200, caller)]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
        let mut through = function(3, &[2]);
        passes_on(&mut through, 0x100, &[7, 6, 2]);
        let found = BTreeMap::from([(0x100, open_like()), (0x300, through)]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
        // One that only passes its own on in turn sets nothing.
        let mut chained = function(3, &[]);
        passes_on(&mut chained, 0x100, &[7, 6, 2]);
        chained.opaque.clear();
        let found = BTreeMap::from([(0x100, open_like()), (0x400, chained)]);
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![2]), (0x400, vec![2])])
        );
    }

    #[test]
    fn a_value_handed_down_through_one_that_only_passes_it_on_is_an_argument() {
        // `caller` passes a value in `rdx` to `stub`, which reads nothing
        // and passes its three registers on in place to `open_like` (a
        // PLT stub of a function the image defines): the value reaches
        // `open_like`'s `rdx`, though `stub`'s is read only if that is.
        let mut caller = function(0, &[]);
        caller.undeclared.insert(0x300);
        caller
            .passes
            .entry(0x300)
            .or_default()
            .insert(RegisterId(2), value());
        let mut stub = function(3, &[]);
        passes_on(&mut stub, 0x100, &[7, 6, 2]);
        let found = BTreeMap::from([(0x100, open_like()), (0x200, caller), (0x300, stub)]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
    }

    #[test]
    fn a_register_a_call_leaves_undefined_is_no_argument_of_one_that_only_passes_it_on() {
        // `error(p, msg)` reads `p` and passes its three registers on in
        // place through a pointer.
        let mut error = function(3, &[7]);
        error.opaque.extend([RegisterId(6), RegisterId(2)]);
        error.passed_on.extend([RegisterId(6), RegisterId(2)]);
        let calls = |rdx: Passed| {
            let mut caller = function(0, &[]);
            caller.undeclared.insert(0x100);
            caller.passes.insert(
                0x100,
                BTreeMap::from([
                    (RegisterId(7), value()),
                    (RegisterId(6), value()),
                    (RegisterId(2), rdx),
                ]),
            );
            caller
        };
        let undefined = Passed {
            undefined: true,
            ..Passed::default()
        };
        // Every call seen leaves a value in `rdx`: it may be an argument.
        let found = BTreeMap::from([(0x100, error.clone()), (0x200, calls(value()))]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
        // One leaves it undefined: the other's value is a stale one.
        let found = BTreeMap::from([
            (0x100, error.clone()),
            (0x200, calls(value())),
            (0x300, calls(undefined.clone())),
        ]);
        assert_eq!(unread_of(&found), BTreeMap::new());
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![2])])
        );
        // What its own code reads stays, whatever a call leaves there.
        error.reads.insert(RegisterId(2));
        error.passed_on.remove(&RegisterId(2));
        let found = BTreeMap::from([(0x100, error), (0x300, calls(undefined))]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
    }

    #[test]
    fn a_parameter_passed_only_to_a_callee_that_drops_it_is_unread() {
        // `f(a1..a6)` reads a1 and passes a1..a6 to `g(a1, a2)`, which
        // reads both: f's a3..a6 are read nowhere.
        let mut f = function(6, &[7]);
        passes_on(&mut f, 0x200, &ARGUMENTS);
        let g = function(2, &[7, 6]);
        let found = BTreeMap::from([(0x100, f), (0x200, g)]);
        assert_eq!(
            unread_of(&found),
            BTreeMap::from([(0x100, vec![2, 1, 8, 9])])
        );
    }

    /// `caller` passes a computed value in `register` to the function at
    /// `target`.
    fn setting(target: u64, register: u16) -> Found {
        let mut caller = function(0, &[]);
        caller.undeclared.insert(target);
        caller
            .passes
            .entry(target)
            .or_default()
            .insert(RegisterId(register), value());
        caller
    }

    #[test]
    fn a_register_passed_on_past_a_variadic_definitions_named_parameters_is_as_past_a_prototypes() {
        // `fail(msg)` reads `msg` and calls `message(fmt, kind, msg, ...)`,
        // a variadic definition of two named parameters, leaving `rcx`,
        // `r8` and `r9` as it found them (and setting `rsi`, `rdx`).
        let mut fail = function(6, &[7]);
        passes_on(&mut fail, 0x500, &[1, 8, 9]);
        fail.passed_on.extend([1, 8, 9].map(RegisterId));
        let mut message = function(2, &[7, 6]);
        if let Some(interface) = message.interface.as_mut() {
            interface.variadic = true;
        }
        let found = BTreeMap::from([(0x100, fail.clone()), (0x500, message.clone())]);
        // Sound: the definition saves every unnamed register and may
        // read the copy.
        assert_eq!(unread_of(&found), BTreeMap::new());
        // The reading view: no call sets them.
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![6, 2, 1, 8, 9])])
        );
        // A call that sets `rcx` makes it an argument (and `rsi`, `rdx`
        // sit before it).
        let set = BTreeMap::from([
            (0x100, fail.clone()),
            (0x200, setting(0x100, 1)),
            (0x500, message.clone()),
        ]);
        assert_eq!(
            unread_under(&set, true),
            BTreeMap::from([(0x100, vec![8, 9])])
        );
        // A definition with a format of its own: what its callers pass
        // past its named parameters their format strings count, and
        // nothing here says these are not among them.
        if let Some(interface) = message.interface.as_mut() {
            interface.format = Some(Format {
                family: Family::Printf,
                string: 0,
                list: false,
            });
        }
        let found = BTreeMap::from([(0x100, fail), (0x500, message)]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
    }

    #[test]
    fn a_register_passed_on_to_a_function_with_no_interface_stays_where_a_call_sets_it() {
        // `through(a, b, c)` passes its three registers on in place to a
        // stub with no interface (it jumps to an undeclared import).
        let mut through = function(3, &[]);
        passes_on(&mut through, 0x300, &[7, 6, 2]);
        let stub = Found::default();
        let found = BTreeMap::from([(0x100, through.clone()), (0x300, stub.clone())]);
        assert_eq!(unread_of(&found), BTreeMap::new());
        // The reading view: no call sets them.
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![7, 6, 2])])
        );
        // A call sets `rdx`: an argument, with those before it.
        let found = BTreeMap::from([(0x100, through), (0x200, setting(0x100, 2)), (0x300, stub)]);
        assert_eq!(unread_under(&found, true), BTreeMap::new());
    }

    /// `declared(a1)`, of a declaration not its own placing one
    /// parameter, with an interface of six registers.
    fn declared() -> Found {
        let mut declared = function(6, &[7]);
        declared.declared_reads = Some(BTreeSet::from([RegisterId(7)]));
        declared
    }

    #[test]
    fn a_declaration_not_its_own_is_assumed_to_say_all_a_function_takes() {
        // `declared(a1)` passes `rsi` to `r9` on through a pointer as it
        // found them.
        let mut wrapper = declared();
        wrapper.opaque.extend([6, 2, 1, 8, 9].map(RegisterId));
        wrapper.passed_on.extend([6, 2, 1, 8, 9].map(RegisterId));
        let found = BTreeMap::from([(0x100, wrapper)]);
        // Sound: the callee may read them, and the declaration may say
        // less than the definition takes.
        assert_eq!(unread_of(&found), BTreeMap::new());
        // The reading view: the declaration places nothing there.
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![6, 2, 1, 8, 9])])
        );
    }

    #[test]
    fn no_call_sets_a_register_its_callees_declaration_places_nothing_in() {
        // `declared(a1)` passes `rcx` on past a variadic prototype's named
        // parameters as it found it, and a call leaves a value there.
        let mut wrapper = declared();
        wrapper.opaque.insert(RegisterId(1));
        wrapper.forwarded.insert(RegisterId(1));
        wrapper.passed_on.insert(RegisterId(1));
        let found = BTreeMap::from([(0x100, wrapper), (0x200, setting(0x100, 1))]);
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![6, 2, 1, 8, 9])])
        );
    }

    #[test]
    fn what_a_function_passes_on_past_its_prototype_is_left_undefined() {
        // `inner(a1)` reads `a1` and passes `rcx` on through a pointer as
        // it found it; `outer(a1)`, whose prototype places one parameter,
        // passes its own `rcx` on to it in place.
        let mut inner = function(4, &[7]);
        inner.opaque.insert(RegisterId(1));
        inner.passed_on.insert(RegisterId(1));
        let passing = |mut outer: Found| {
            passes_on(&mut outer, 0x200, &[7, 1]);
            BTreeMap::from([(0x100, outer), (0x200, inner.clone())])
        };
        // No prototype: `outer`'s `rcx` may be an argument of both.
        assert_eq!(
            unread_under(&passing(function(4, &[7])), true),
            BTreeMap::new()
        );
        // Its own prototype says `outer` takes nothing in `rcx`, in both
        // views: what it passes on there shows `inner` takes nothing
        // there either, as the reading view assumes.
        let mut own = function(4, &[7]);
        own.own_reads = Some(BTreeSet::from([RegisterId(7)]));
        let found = passing(own);
        assert_eq!(unread_of(&found), BTreeMap::from([(0x100, vec![6, 2, 1])]));
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![6, 2, 1]), (0x200, vec![6, 2, 1])])
        );
        // A declaration not its own: assumed to say so, in the reading
        // view only.
        let mut named = function(4, &[7]);
        named.declared_reads = Some(BTreeSet::from([RegisterId(7)]));
        let found = passing(named);
        assert_eq!(unread_of(&found), BTreeMap::new());
        assert_eq!(
            unread_under(&found, true),
            BTreeMap::from([(0x100, vec![6, 2, 1]), (0x200, vec![6, 2, 1])])
        );
    }

    #[test]
    fn reads_cascade_down_a_chain_and_keep_earlier_positions() {
        // `f` passes a1..a6 to `g`, which passes them to `h`, which reads
        // only a4 (rcx): every function keeps a1..a4 (a4 is read down the
        // chain, a1..a3 sit before it), none keeps a5 and a6.
        let mut f = function(6, &[]);
        passes_on(&mut f, 0x200, &ARGUMENTS);
        let mut g = function(6, &[]);
        passes_on(&mut g, 0x300, &ARGUMENTS);
        let h = function(4, &[1]);
        let found = BTreeMap::from([(0x100, f), (0x200, g), (0x300, h)]);
        assert_eq!(
            unread_of(&found),
            BTreeMap::from([(0x100, vec![8, 9]), (0x200, vec![8, 9])])
        );
    }

    #[test]
    fn recursion_alone_reads_nothing() {
        // `f` and `g` pass a1..a3 to each other, and `f` reads a1: a2 and
        // a3 go round the cycle without anyone reading them.
        let mut f = function(3, &[7]);
        passes_on(&mut f, 0x200, &ARGUMENTS[..3]);
        let mut g = function(3, &[]);
        passes_on(&mut g, 0x100, &ARGUMENTS[..3]);
        let found = BTreeMap::from([(0x100, f), (0x200, g)]);
        assert_eq!(
            unread_of(&found),
            BTreeMap::from([(0x100, vec![6, 2]), (0x200, vec![6, 2])])
        );
    }

    #[test]
    fn opaque_callees_and_callees_without_interfaces_read_everything() {
        // Passed to a declared or indirect callee ([`Found::opaque`]).
        let mut f = function(3, &[]);
        f.opaque.insert(RegisterId(2));
        // Passed to a function of the program without an interface.
        let mut g = function(2, &[]);
        passes_on(&mut g, 0x300, &ARGUMENTS[..2]);
        let h = Found::default();
        // Passed past a variadic interface's named parameters.
        let mut i = function(2, &[]);
        passes_on(&mut i, 0x500, &ARGUMENTS[..2]);
        let mut variadic = function(1, &[7]);
        if let Some(interface) = variadic.interface.as_mut() {
            interface.variadic = true;
        }
        let found = BTreeMap::from([
            (0x100, f),
            (0x200, g),
            (0x300, h),
            (0x400, i),
            (0x500, variadic),
        ]);
        assert_eq!(unread_of(&found), BTreeMap::new());
    }

    #[test]
    fn stack_parameters_keep_every_integer_argument_register() {
        let mut f = function(6, &[]);
        if let Some(interface) = f.interface.as_mut() {
            interface.parameters.push(Source::Stack {
                offset: 8,
                bytes: 8,
            });
        }
        let found = BTreeMap::from([(0x100, f)]);
        assert_eq!(unread_of(&found), BTreeMap::new());
    }

    #[test]
    fn both_rules_drop_and_the_garbage_rule_runs_on_what_reads_leave() {
        // `f(a1, a2, a3)` reads a1 and passes a2, a3 to `g(a1, a2)`, which
        // reads a1 only: f's a3 is unread (g never takes it) and g's a2 is
        // unread too (kept by nothing after it). `f`'s only caller passes
        // a value at a1, nothing at a2: f's a2 (not read: g drops it) is
        // unread; so the garbage rule has nothing left of f to drop.
        let mut caller = function(0, &[]);
        caller.undeclared.insert(0x200);
        caller
            .passes
            .insert(0x200, BTreeMap::from([(RegisterId(7), value())]));
        let mut f = function(3, &[7]);
        passes_on(&mut f, 0x300, &[6, 2]);
        let g = function(2, &[7]);
        // `h(a1, a2)` reads a1, passes a2 to an import (read), and its
        // only caller `f2` leaves garbage at a2: the garbage rule drops it.
        let mut f2 = function(0, &[]);
        f2.undeclared.insert(0x500);
        f2.passes.insert(
            0x500,
            BTreeMap::from([(RegisterId(7), value()), (RegisterId(6), Passed::default())]),
        );
        let mut h = function(2, &[7]);
        h.opaque.insert(RegisterId(6));
        let found = BTreeMap::from([
            (0x100, caller),
            (0x200, f),
            (0x300, g),
            (0x400, f2),
            (0x500, h),
        ]);
        let convention = convention();
        let unread = unread_parameters(&convention, &found, false);
        assert_eq!(
            unread,
            BTreeMap::from([
                (0x200, vec![RegisterId(6), RegisterId(2)]),
                (0x300, vec![RegisterId(6)])
            ])
        );
        let whole = BTreeSet::from([0x100, 0x400]);
        let garbage = garbage(&convention, &whole, &found, &unread);
        assert_eq!(garbage, BTreeMap::from([(0x500, vec![RegisterId(6)])]));
        assert_eq!(
            dropped(&found, &unread, &garbage),
            BTreeMap::from([
                (0x200, vec![RegisterId(6), RegisterId(2)]),
                (0x300, vec![RegisterId(6)]),
                (0x500, vec![RegisterId(6)])
            ])
        );
    }
}

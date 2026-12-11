//! Every function of a program in L1, handed over callees first with the
//! interfaces of the program's functions ([`stream`]), and what is done
//! with each then on worker threads ([`stream_parallel`]); each function's
//! L1 kept from finding the interfaces to decompiling it ([`Lifted`]).

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use binbun_decompile::data::Data;
use binbun_decompile::lower::{self as lowering, Context, Facts, Found, Interface};
use binbun_decompile::prototype::Prototypes;
use binbun_decompile::typing::Summary;
use binbun_loader::Image;
use binbun_semantics::core::pass::PassStats;
use binbun_ssa::constant::Constants;
use binbun_ssa::graph::Dominators;
use binbun_ssa::ir::Function;
use binbun_ssa::jump::Switches;
use binbun_ssa::stack::Stack;

use super::callers::Callers;
use super::pool::Pool;
use super::{Prepared, decompile_l1, with_context, with_context_reading};
use crate::cfg::{FunctionId, Program};
use crate::summary::{Summaries, callees_first};

/// What lowering knows about the functions of a program ([`stream`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interfaces {
    /// Each function's parameters and return value, by entry.
    pub interfaces: BTreeMap<u64, Interface>,
    /// Every function's entry.
    pub functions: BTreeSet<u64>,
    /// What callers read of each function ([`Callers`]): a function's own
    /// lowering drops a return value no caller reads.
    pub callers: Callers,
}

impl Interfaces {
    /// The interfaces of the functions of `program` `callers` found
    /// ([`Callers::interfaces`]), whose callers read what it says.
    pub(crate) fn of(program: &Program, callers: &Callers) -> Self {
        Self {
            interfaces: callers.interfaces.clone(),
            functions: program.functions.iter().map(|(_, f)| f.entry).collect(),
            callers: callers.clone(),
        }
    }
}

/// Every function of `program` (recovered from `image`, with `summaries`
/// and what its callers `read` of it) in L1 as decompilation starts from
/// it ([`decompile_l1`], but the passes `disabled`), or why it is not,
/// handed to `ready` once, callees first ([`callees_first`]), with the
/// interfaces of the program's functions: those `read` found for the whole
/// program ([`Callers::interfaces`]), the one each function's definition
/// and every call to it take. Each function is lifted once, as it is
/// handed over.
pub fn stream(
    image: &Image<'_>,
    program: &Program,
    summaries: &Summaries,
    read: &Callers,
    disabled: &[String],
    ready: impl FnMut(FunctionId, Result<Prepared, String>, &Interfaces),
) {
    let known = Interfaces::of(program, read);
    let lifted = Lifted::default();
    stream_kept(image, program, summaries, &known, disabled, &lifted, ready);
}

/// [`stream`] with the interfaces `known`, each function's L1 taken from
/// `lifted` where it is kept there.
pub(crate) fn stream_kept(
    image: &Image<'_>,
    program: &Program,
    summaries: &Summaries,
    known: &Interfaces,
    disabled: &[String],
    lifted: &Lifted,
    mut ready: impl FnMut(FunctionId, Result<Prepared, String>, &Interfaces),
) {
    for id in callees_first(program) {
        let prepared = lifted.lift(image, program, id, summaries, disabled);
        ready(id, prepared, known);
    }
}

/// [`stream`], with `work` done on each function handed over on `threads`
/// worker threads, and its results handed to `ready` in the order
/// [`stream`] hands the functions over; with one thread (or none), `work`
/// is done as each is handed over, on this thread, as [`stream`] does.
/// Every worker reads the one set of interfaces, so each function's work
/// sees exactly what [`stream`] would give it.
#[expect(
    clippy::too_many_arguments,
    reason = "what decompilation reads of the program, and how to share the work"
)]
pub fn stream_parallel<T: Send>(
    image: &Image<'_>,
    program: &Program,
    summaries: &Summaries,
    read: &Callers,
    disabled: &[String],
    threads: usize,
    work: impl Fn(FunctionId, Result<Prepared, String>, &Interfaces) -> T + Sync,
    mut ready: impl FnMut(T),
) {
    if threads <= 1 {
        stream(
            image,
            program,
            summaries,
            read,
            disabled,
            |id, prepared, known| {
                ready(work(id, prepared, known));
            },
        );
        return;
    }
    let lifted = Lifted::default();
    Pool::scope(threads, |pool| {
        stream_on(
            pool,
            image,
            program,
            summaries,
            Arc::new(Interfaces::of(program, read)),
            disabled,
            &lifted,
            &work,
            ready,
        );
    });
}

/// [`stream_parallel`] on `pool`, with the interfaces `known`, each
/// function's L1 taken from `lifted` where it is kept there (else lifted
/// by the worker doing its `work`): every function queued at its place
/// in the order, so the earliest are done first and few results wait for
/// those before them.
#[expect(
    clippy::too_many_arguments,
    reason = "what decompilation reads of the program, and how to share the work"
)]
pub(crate) fn stream_on<'s, T: Send + 's>(
    pool: &Pool<'s>,
    image: &'s Image<'s>,
    program: &'s Program,
    summaries: &'s Summaries,
    known: Arc<Interfaces>,
    disabled: &'s [String],
    lifted: &'s Lifted,
    work: &'s (impl Fn(FunctionId, Result<Prepared, String>, &Interfaces) -> T + Sync),
    mut ready: impl FnMut(T),
) {
    let order = callees_first(program);
    let (done, results) = mpsc::channel();
    for (at, &id) in order.iter().enumerate() {
        let (done, known) = (done.clone(), Arc::clone(&known));
        pool.spawn(at, move |pool| {
            let prepared = lifted.lift(image, program, id, summaries, disabled);
            pool.post(&done, (at, work(id, prepared, &known)));
        });
    }
    drop(done);
    let mut in_order = InOrder::default();
    for _ in 0..order.len() {
        // The pool stopped (a task panicked): its scope reports it.
        let Some((at, result)) = pool.receive(&results) else {
            return;
        };
        in_order.add(at, result, &mut ready);
    }
}

/// The functions' L1 ([`Prepared`]) one whole-program pass keeps for the
/// next ([`Self::lift`]), by function: each function is lifted once,
/// whatever finds its interface and then decompiles it. Taken from any
/// thread.
#[derive(Default)]
pub(crate) struct Lifted {
    kept: Mutex<BTreeMap<FunctionId, Result<Moved, String>>>,
}

impl Lifted {
    /// The kept L1s, whatever thread panicked holding them.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<FunctionId, Result<Moved, String>>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps function `id`'s L1 `prepared` (or why it has none).
    pub(super) fn keep(&self, id: FunctionId, prepared: Result<Prepared, String>) {
        self.keep_moved(id, prepared.map(Moved::new));
    }

    /// Keeps function `id`'s L1 as it moves (or why it has none).
    pub(super) fn keep_moved(&self, id: FunctionId, moved: Result<Moved, String>) {
        self.lock().insert(id, moved);
    }

    /// Function `id`'s L1 as it moves, taken out, if kept.
    pub(super) fn take(&self, id: FunctionId) -> Option<Result<Moved, String>> {
        self.lock().remove(&id)
    }

    /// Function `id` of `program` (recovered from `image`, with
    /// `summaries`) in L1, the passes `disabled`: taken out if kept, else
    /// lifted ([`decompile_l1`]).
    pub(super) fn lift(
        &self,
        image: &Image<'_>,
        program: &Program,
        id: FunctionId,
        summaries: &Summaries,
        disabled: &[String],
    ) -> Result<Prepared, String> {
        match self.take(id) {
            Some(moved) => moved.map(Moved::prepared),
            None => decompile_l1(image, program, id, summaries, disabled),
        }
    }
}

/// A function's [`Prepared`] L1 as it moves to a worker thread: its
/// analyses ([`Facts`]) out of the [`Rc`]s one thread shares them in.
pub(super) struct Moved {
    /// The L1 function after the L1 passes.
    l1: Function,
    /// The counts of the L1 passes, by name.
    passes: Vec<(&'static str, PassStats)>,
    /// How many times each L1 analysis was computed, by type name.
    analyses: Vec<(&'static str, usize)>,
    /// Its constant propagation.
    constants: Constants,
    /// Its stack.
    stack: Stack,
    /// Its dominator tree.
    dominators: Dominators,
    /// Its computed jumps read as switches.
    switches: Switches,
}

impl Moved {
    /// `prepared`, its analyses taken out of their [`Rc`]s (copied only
    /// where something else still holds one).
    pub(super) fn new(prepared: Prepared) -> Self {
        let Prepared {
            l1,
            facts,
            passes,
            analyses,
        } = prepared;
        let Facts {
            constants,
            stack,
            dominators,
            switches,
            ..
        } = facts;
        Self {
            l1,
            passes,
            analyses,
            constants: Rc::unwrap_or_clone(constants),
            stack: Rc::unwrap_or_clone(stack),
            dominators: Rc::unwrap_or_clone(dominators),
            switches: Rc::unwrap_or_clone(switches),
        }
    }

    /// The function as it was [`Prepared`].
    pub(super) fn prepared(self) -> Prepared {
        Prepared {
            l1: self.l1,
            facts: Facts::new(
                Rc::new(self.constants),
                Rc::new(self.stack),
                Rc::new(self.dominators),
                Rc::new(self.switches),
            ),
            passes: self.passes,
            analyses: self.analyses,
        }
    }
}

/// Results put back in order: each handed on once those before it are.
struct InOrder<T> {
    /// The place of the next result to hand on.
    next: usize,
    /// Results that came before those ahead of them, by place.
    waiting: BTreeMap<usize, T>,
}

impl<T> Default for InOrder<T> {
    fn default() -> Self {
        Self {
            next: 0,
            waiting: BTreeMap::new(),
        }
    }
}

impl<T> InOrder<T> {
    /// Takes `result`, at place `at`, and hands to `ready` every result now
    /// in order.
    fn add(&mut self, at: usize, result: T, ready: &mut impl FnMut(T)) {
        self.waiting.insert(at, result);
        while let Some(result) = self.waiting.remove(&self.next) {
            ready(result);
            self.next += 1;
        }
    }
}

/// The interface and callees of a function `prepared` in L1
/// ([`lowering::interface`]), with the interfaces of its callees `read`
/// (the rest of `known`).
///
/// # Errors
///
/// Lowering fails.
pub(super) fn interface(
    image: &Image<'_>,
    prepared: &Prepared,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    read: &BTreeMap<u64, Interface>,
    known: &Interfaces,
) -> Result<Found, String> {
    with_context_reading(
        image,
        prepared.l1.entry,
        read,
        known,
        prototypes,
        data,
        |context| {
            lowering::interface(&prepared.l1, &prepared.facts, context).map_err(|e| e.to_string())
        },
    )
}

/// [`interface`], and the function's scheme ([`lowering::summarise`])
/// up to solving its types ([`lowering::lower_ahead`]), with the
/// interfaces of its callees `read` (the rest of `known`); where it makes
/// a `futex` call its code does not settle, or its frame is all memory
/// only because a stack address may step back from where it points, its
/// interface under the reading view's assumptions too
/// ([`Found::assumed`](lowering::Found::assumed)). To finish with
/// [`lowering::solve_ahead`] and [`round_ahead`].
///
/// # Errors
///
/// Lowering fails.
pub(super) fn lower_ahead(
    image: &Image<'_>,
    prepared: &Prepared,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    read: &BTreeMap<u64, Interface>,
    known: &Interfaces,
) -> Result<lowering::Ahead, String> {
    with_context_reading(
        image,
        prepared.l1.entry,
        read,
        known,
        prototypes,
        data,
        |context| {
            let mut ahead = lowering::lower_ahead(&prepared.l1, &prepared.facts, context)
                .map_err(|e| e.to_string())?;
            let found = &mut ahead.found;
            let reading = context.assume_futex
                && context.assume_forward_reach
                && context.assume_arguments_in_order;
            if (found.unsettled_futex || found.steps_back || found.gapped_arguments) && !reading {
                let assumed = Context {
                    assume_futex: true,
                    assume_forward_reach: true,
                    assume_arguments_in_order: true,
                    ..*context
                };
                found.assumed = lowering::interface(&prepared.l1, &prepared.facts, &assumed)
                    .ok()
                    .map(Box::new);
            }
            Ok(ahead)
        },
    )
}

/// The rest of [`lower_ahead`]'s function `prepared`, its types `solved`
/// ([`lowering::solve_ahead`]): rounded under the interfaces and structs
/// `known` ([`lowering::round_ahead`]), which has the same interfaces of
/// its callees as lowering it read.
///
/// # Errors
///
/// The image's code is not lifted.
pub(super) fn round_ahead(
    image: &Image<'_>,
    prepared: &Prepared,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    known: &Interfaces,
    solved: lowering::SolvedAhead,
) -> Result<(Found, Option<Summary>), String> {
    with_context(
        image,
        prepared.l1.entry,
        known,
        prototypes,
        data,
        |context| {
            Ok(lowering::round_ahead(
                &prepared.l1,
                &prepared.facts,
                context,
                solved,
            ))
        },
    )
}

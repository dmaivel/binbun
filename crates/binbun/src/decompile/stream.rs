//! Every function of a program in L1, handed over callees first with the
//! interfaces of the program's functions ([`stream`]), and what is done
//! with each then on worker threads ([`stream_parallel`]); each function's
//! L1 kept from finding the interfaces to decompiling it ([`Lifted`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use binbun_decompile::data::Data;
use binbun_decompile::lower::{self as lowering, Context, Found, Interface, SendFacts, Started};
use binbun_decompile::prototype::Prototypes;
use binbun_decompile::typing::Summary;
use binbun_loader::Image;
use binbun_semantics::core::pass::PassStats;
use binbun_ssa::constant::Constants;
use binbun_ssa::graph::Dominators;
use binbun_ssa::ir::Function;
use binbun_ssa::jump::Switches;
use binbun_ssa::pack::{Packed, Reader, Writer};
use binbun_ssa::stack::Stack;

use super::callers::Callers;
use super::pool::Pool;
use super::{
    Analysed, Assumption, Assumptions, Bare, L1, Prepared, decompile_l1, with_context,
    with_context_reading,
};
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
    mut ready: impl FnMut(FunctionId, Result<Prepared, String>, &Interfaces),
) {
    let known = Interfaces::of(program, read);
    let lifted = Lifted::default();
    stream_kept(
        image,
        program,
        summaries,
        &known,
        disabled,
        &lifted,
        |id, l1, known| ready(id, l1.and_then(|l1| l1.prepared(image)), known),
    );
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
    mut ready: impl FnMut(FunctionId, Result<L1, String>, &Interfaces),
) {
    for id in callees_first(program) {
        let l1 = lifted.l1(image, program, id, summaries, disabled);
        ready(id, l1, known);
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
    let work = |id, l1: Result<L1, String>, known: &Interfaces| {
        work(id, l1.and_then(|l1| l1.prepared(image)), known)
    };
    let lifted = Lifted::default();
    Pool::scope(threads, |pool| {
        stream_on(
            pool,
            image,
            program,
            summaries,
            &Arc::new(Interfaces::of(program, read)),
            disabled,
            &lifted,
            &work,
            ready,
        );
    });
}

/// [`stream_parallel`] on `pool`, with the interfaces `known`, each
/// function's L1 taken from `lifted` where it is kept there (else lifted
/// by the worker doing its `work`): every function queued at once, the
/// largest (by blocks) first, and the results handed on in the order.
#[expect(
    clippy::too_many_arguments,
    reason = "what decompilation reads of the program, and how to share the work"
)]
pub(crate) fn stream_on<'s, T: Send + 's>(
    pool: &Pool<'s>,
    image: &'s Image<'s>,
    program: &'s Program,
    summaries: &'s Summaries,
    known: &Arc<Interfaces>,
    disabled: &'s [String],
    lifted: &'s Lifted,
    work: &'s (impl Fn(FunctionId, Result<L1, String>, &Interfaces) -> T + Sync),
    mut ready: impl FnMut(T),
) {
    let order = callees_first(program);
    // The largest functions first, so none is left running alone at the
    // end.
    let mut largest: Vec<usize> = (0..order.len()).collect();
    largest.sort_by_key(|&at| {
        let blocks = order
            .get(at)
            .and_then(|&id| program.functions.get(id))
            .map_or(0, |function| function.blocks.len());
        core::cmp::Reverse(blocks)
    });
    let (done, results) = mpsc::channel();
    for (rank, at) in largest.into_iter().enumerate() {
        let Some(&id) = order.get(at) else {
            continue;
        };
        let (done, known) = (done.clone(), Arc::clone(known));
        pool.spawn(rank, move |pool| {
            let l1 = lifted.l1(image, program, id, summaries, disabled);
            pool.post(&done, (at, work(id, l1, &known)));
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

/// The functions' L1 one whole-program pass keeps for the next, by
/// function, as [`Bare`] with the L1 and its analyses packed ([`Kept`]):
/// each function is lifted once, whatever finds its interface and then
/// decompiles it. Taken from any thread.
#[derive(Default)]
pub(crate) struct Lifted {
    kept: Mutex<BTreeMap<FunctionId, Result<Kept, String>>>,
}

/// A function's [`Bare`] L1 as [`Lifted`] keeps it: the function
/// ([`Packed`]), its analyses and what lowering found of it packed, a
/// tenth of their memory, shared by its copies; unpacked when lifted.
#[derive(Clone)]
pub(crate) struct Kept {
    /// What is packed.
    packed: Arc<Packing>,
    /// The counts of the L1 passes, by name.
    passes: Vec<(&'static str, PassStats)>,
    /// How many times each L1 analysis was computed, by type name.
    analyses: Vec<(&'static str, usize)>,
}

/// What [`Kept`] packs.
struct Packing {
    /// The L1 function after the L1 passes.
    l1: Packed,
    /// Its analyses ([`Analysed`]) where it has them: its constants, stack
    /// and dominators packed, and its switches.
    analysed: Option<(Box<[u8]>, Switches)>,
    /// What lowering found of it before reading its context
    /// ([`Started`]), packed.
    started: Box<[u8]>,
}

impl Kept {
    /// `bare`, packed.
    fn of(bare: Bare) -> Self {
        let Bare {
            l1,
            passes,
            analyses,
            started,
            kept,
        } = bare;
        let l1 = Packed::new(l1);
        let analysed = kept.map(|analysed| {
            let Analysed {
                constants,
                stack,
                dominators,
                switches,
            } = *analysed;
            let mut out = Writer::default();
            constants.pack(&mut out);
            stack.pack(&mut out);
            dominators.pack(&mut out);
            (out.bytes.into_boxed_slice(), switches)
        });
        let mut out = Writer::default();
        started.pack(&mut out);
        let started = out.bytes.into_boxed_slice();
        Self {
            packed: Arc::new(Packing {
                l1,
                analysed,
                started,
            }),
            passes,
            analyses,
        }
    }

    /// The [`Bare`] L1 it keeps.
    ///
    /// # Errors
    ///
    /// What it packed does not unpack (it always does).
    fn bare(self) -> Result<Bare, String> {
        let unpacked = || "the kept L1 does not unpack".to_owned();
        let l1 = self.packed.l1.unpack().ok_or_else(unpacked)?;
        let kept = match &self.packed.analysed {
            Some((bytes, switches)) => {
                let from = &mut Reader::new(bytes);
                let analysed = Constants::unpack(from).and_then(|constants| {
                    Some(Analysed {
                        constants,
                        stack: Stack::unpack(from)?,
                        dominators: Dominators::unpack(from)?,
                        switches: switches.clone(),
                    })
                });
                Some(Box::new(analysed.ok_or_else(unpacked)?))
            }
            None => None,
        };
        let started =
            Started::unpack(&mut Reader::new(&self.packed.started)).ok_or_else(unpacked)?;
        Ok(Bare {
            l1,
            passes: self.passes,
            analyses: self.analyses,
            started,
            kept,
        })
    }
}

impl Lifted {
    /// The kept L1s, whatever thread panicked holding them.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<FunctionId, Result<Kept, String>>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps function `id`'s L1 `prepared` (or why it has none), packed,
    /// with the analyses that were its alone ([`Bare::of`]); where it is
    /// kept already (it was lifted from there, to read), that stays.
    pub(super) fn keep(&self, id: FunctionId, prepared: Result<Prepared, String>) {
        if self.lock().contains_key(&id) {
            return;
        }
        let kept = prepared.map(|prepared| Kept::of(Bare::of(prepared)));
        self.lock().insert(id, kept);
    }

    /// Function `id` of `program` (recovered from `image`, with
    /// `summaries`) in L1, the passes `disabled`: unpacked if kept (and
    /// kept: [`Self::keep`] keeps it as it was), else lifted
    /// ([`decompile_l1`]).
    pub(super) fn lift(
        &self,
        image: &Image<'_>,
        program: &Program,
        id: FunctionId,
        summaries: &Summaries,
        disabled: &[String],
    ) -> Result<Prepared, String> {
        let kept = self.lock().get(&id).cloned();
        match kept {
            Some(kept) => kept?.bare()?.prepared(image),
            None => decompile_l1(image, program, id, summaries, disabled),
        }
    }

    /// [`Self::lift`], a kept L1 taken out (nothing lifts it again) and left
    /// bare.
    fn l1(
        &self,
        image: &Image<'_>,
        program: &Program,
        id: FunctionId,
        summaries: &Summaries,
        disabled: &[String],
    ) -> Result<L1, String> {
        let kept = self.lock().remove(&id);
        match kept {
            Some(kept) => kept.and_then(Kept::bare).map(L1::Bare),
            None => decompile_l1(image, program, id, summaries, disabled).map(L1::Prepared),
        }
    }
}

/// A function's [`Prepared`] L1 as it moves to a worker thread: its
/// analyses ([`Facts`]) out of the [`Rc`](std::rc::Rc)s one thread shares
/// them in, with what lowering found of it once ([`SendFacts`]).
pub(super) struct Moved {
    /// The L1 function after the L1 passes.
    l1: Function,
    /// The counts of the L1 passes, by name.
    passes: Vec<(&'static str, PassStats)>,
    /// How many times each L1 analysis was computed, by type name.
    analyses: Vec<(&'static str, usize)>,
    /// Its analyses.
    facts: SendFacts,
}

impl Moved {
    /// `prepared`, its analyses taken out of their [`Rc`](std::rc::Rc)s
    /// (copied only where something else still holds one).
    pub(super) fn new(prepared: Prepared) -> Self {
        let Prepared {
            l1,
            facts,
            passes,
            analyses,
        } = prepared;
        Self {
            l1,
            passes,
            analyses,
            facts: facts.into_send(),
        }
    }

    /// The function as it was [`Prepared`].
    pub(super) fn prepared(self) -> Prepared {
        Prepared {
            l1: self.l1,
            facts: self.facts.into_facts(),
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
/// a `futex` call its code does not settle, its frame is all memory only
/// because a stack address may step back from where it points, or its
/// calls leave a gap in their arguments, and `assume` has the assumption
/// that settles that, its interface under the assumptions of `assume`
/// lowering takes too ([`Found::assumed`](lowering::Found::assumed)). To
/// finish with [`lowering::solve_ahead`] and [`round_ahead`].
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
    assume: Assumptions,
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
            let futex = assume.contains(Assumption::Futex);
            let reach = assume.contains(Assumption::FrameReach);
            let in_order = assume.contains(Assumption::ArgumentsInOrder);
            let changes = (found.unsettled_futex && futex && !context.assume_futex)
                || (found.steps_back && reach && !context.assume_forward_reach)
                || (found.gapped_arguments && in_order && !context.assume_arguments_in_order);
            if changes {
                let assumed = Context {
                    assume_futex: futex,
                    assume_forward_reach: reach,
                    assume_arguments_in_order: in_order,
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
/// its callees as lowering it read; with the lowering it is through with
/// ([`lowering::Spent`]).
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
) -> Result<(Found, Option<Summary>, lowering::Spent), String> {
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

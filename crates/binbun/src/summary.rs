//! What functions do to registers and the stack ([`summarize`]), each
//! computed after the functions it calls ([`callees_first`]) so that its
//! calls take their callees' effects.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;

use binbun_loader::Image;
use binbun_semantics::RegisterId;
use binbun_semantics::core::Id as _;
use binbun_ssa::Function;
use binbun_ssa::constant::{Constants, propagate};
use binbun_ssa::ir::{Op, Terminator};
use binbun_ssa::stack::{Stack, top_byte_view};
use binbun_ssa::summary::{Summary, summarize};

use crate::cfg::{Destination, Exit, FunctionId, Program};
use crate::lift::{ImageEnvironment, SsaError, lift_to_summarize};
use crate::memory::ImageMemory;

/// What the functions of a program do to their callers ([`summaries`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Summaries {
    /// The effect of each function that has one ([`summarize`]), by entry.
    pub effects: BTreeMap<u64, Summary>,
    /// What each function may read of its caller's registers, once every
    /// function is lifted ([`Inputs`]); `None` before.
    pub inputs: Option<Inputs>,
}

/// The registers each function of a program may read of what its caller
/// leaves in them: those its own code reads ([`Function::reads`]) and
/// those of the functions its L1 calls or jumps to (a constant target that
/// is a function's entry), transitively; every register for a function
/// that does not lift. Its parameters (in registers) are among them: a
/// caller's lowering reads no other register of its state at a call to
/// it, beyond the convention's own argument registers.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Inputs {
    /// What each function may read, by entry, in register order.
    pub functions: BTreeMap<u64, Vec<RegisterId>>,
    /// What the functions each function calls or jumps to may read (their
    /// [`functions`](Self::functions)' together), by entry, in register
    /// order: the registers its calls' lowering may read beyond the
    /// convention's.
    pub callees: BTreeMap<u64, Vec<RegisterId>>,
}

/// What lifting a function for its summary found of its reach: the
/// registers its code reads ([`Function::reads`]), and the entries of the
/// functions it calls or jumps to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// The registers its code reads.
    pub reads: Vec<RegisterId>,
    /// The functions it calls or jumps to, by entry.
    pub callees: Vec<u64>,
}

impl Reach {
    /// What `function` (its constants `constants`) reaches of the
    /// functions of `program`: the targets of its calls, tail jumps and
    /// computed jumps that are constant and a function's entry (seen
    /// through AArch64's branch-target view, as lowering sees them).
    fn of(program: &Program, function: &Function, constants: &Constants) -> Self {
        let target = |value| {
            let value = top_byte_view(function, value).unwrap_or(value);
            let address = constants.constant(value)?.low_u64();
            program.function_at(address).map(|_| address)
        };
        let calls = function.insts.iter().filter_map(|inst| {
            if let Op::Call { target: to, .. } = inst.op {
                target(to)
            } else {
                None
            }
        });
        let jumps = function
            .blocks
            .iter()
            .filter_map(|block| match block.terminator {
                Terminator::Leave { address, .. } | Terminator::IndirectJump { address, .. } => {
                    target(address)
                }
                Terminator::Jump(_)
                | Terminator::Branch { .. }
                | Terminator::Return { .. }
                | Terminator::Trap(_)
                | Terminator::Stop
                | Terminator::Invoke { .. }
                | Terminator::Open => None,
            });
        let mut callees: Vec<u64> = calls
            .chain(jumps)
            .filter(|&callee| callee != function.entry)
            .collect();
        callees.sort_unstable();
        callees.dedup();
        Self {
            reads: function.reads.clone(),
            callees,
        }
    }
}

impl Inputs {
    /// The inputs of the functions of `program`, each of which reaches
    /// what `reached` says (by entry; one missing reads all of the
    /// `registers` there are), as [`Inputs`] states.
    pub fn of(program: &Program, reached: &BTreeMap<u64, Reach>, registers: usize) -> Self {
        let words = registers.div_ceil(64);
        let entries: Vec<u64> = program.functions.iter().map(|(_, f)| f.entry).collect();
        let place: BTreeMap<u64, usize> = entries
            .iter()
            .enumerate()
            .map(|(at, &entry)| (entry, at))
            .collect();
        let mark = |row: &mut [u64], index: usize| {
            if let Some(word) = row.get_mut(index / 64) {
                *word |= 1 << (index % 64);
            }
        };
        let mut sets = vec![0u64; entries.len() * words];
        let mut callers: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
        for (at, entry) in entries.iter().enumerate() {
            let row = sets
                .get_mut(at * words..(at + 1) * words)
                .unwrap_or_default();
            let Some(reach) = reached.get(entry) else {
                (0..registers).for_each(|index| mark(row, index));
                continue;
            };
            for register in &reach.reads {
                mark(row, usize::from(register.0));
            }
            for callee in &reach.callees {
                if let Some(list) = place
                    .get(callee)
                    .and_then(|&callee| callers.get_mut(callee))
                {
                    list.push(at);
                }
            }
        }
        // Each caller takes its callees' inputs, to a fixed point.
        let mut work: Vec<usize> = (0..entries.len()).collect();
        while let Some(callee) = work.pop() {
            for &caller in callers.get(callee).into_iter().flatten() {
                let mut grew = false;
                for word in 0..words {
                    let bits = sets.get(callee * words + word).copied().unwrap_or(0);
                    if let Some(slot) = sets.get_mut(caller * words + word)
                        && *slot | bits != *slot
                    {
                        *slot |= bits;
                        grew = true;
                    }
                }
                if grew {
                    work.push(caller);
                }
            }
        }
        let list = |row: &[u64]| -> Vec<RegisterId> {
            (0..registers)
                .filter(|&index| {
                    row.get(index / 64)
                        .is_some_and(|word| word & (1 << (index % 64)) != 0)
                })
                .map(|index| RegisterId(u16::try_from(index).unwrap_or(u16::MAX)))
                .collect()
        };
        let row = |at: usize| sets.get(at * words..(at + 1) * words).unwrap_or_default();
        let functions = entries
            .iter()
            .enumerate()
            .map(|(at, &entry)| (entry, list(row(at))))
            .collect();
        let reaching = reached
            .iter()
            .map(|(&entry, reach)| {
                let mut union = vec![0u64; words];
                for callee in &reach.callees {
                    match place.get(callee) {
                        Some(&at) => {
                            for (slot, bits) in union.iter_mut().zip(row(at)) {
                                *slot |= bits;
                            }
                        }
                        None => (0..registers).for_each(|index| mark(&mut union, index)),
                    }
                }
                (entry, list(&union))
            })
            .collect();
        Self {
            functions,
            callees: reaching,
        }
    }
}

/// The effects of the functions of `program` (recovered from `image`) that
/// have one ([`summarize`]), callees first so that callers use them; in a
/// cycle of calls, the first reached takes the calling convention for the
/// others; and what each may read of its caller's registers ([`Inputs`]).
pub fn summaries(image: &Image<'_>, program: &Program) -> Summaries {
    let mut summaries = Summaries::default();
    let reads = summarize_each(image, program, callees_first(program), &mut summaries);
    summaries.inputs = Some(Inputs::of(program, &reads, registers(image)));
    summaries
}

/// How many registers the architecture of `image`'s code has (none if it
/// is not lifted).
pub(crate) fn registers(image: &Image<'_>) -> usize {
    ImageEnvironment::new(image, &[])
        .map_or(0, |environment| environment.declarations().registers.len())
}

/// Adds the effect of each of `functions` of `program` (recovered from
/// `image`) that has one to `summaries`, in order, each built with the
/// effects in `summaries` by then; what each that lifts reaches
/// ([`Reach`]), by entry.
pub fn summarize_each(
    image: &Image<'_>,
    program: &Program,
    functions: impl IntoIterator<Item = FunctionId>,
    summaries: &mut Summaries,
) -> BTreeMap<u64, Reach> {
    summarize_each_with(image, program, functions, summaries, |_, _| {})
}

/// [`summarize_each`], handing each function to `visit` as it is visited:
/// its L1 (built with the effects in `summaries` by then, for the
/// summaries: [`lift_to_summarize`]) and constant propagation over it, or
/// why it does not lift. So a whole-program analysis over L1 lifts each
/// function once, with the summaries.
pub fn summarize_each_with(
    image: &Image<'_>,
    program: &Program,
    functions: impl IntoIterator<Item = FunctionId>,
    summaries: &mut Summaries,
    mut visit: impl FnMut(FunctionId, Result<(&Function, &Constants), SsaError>),
) -> BTreeMap<u64, Reach> {
    let mut reads = BTreeMap::new();
    let memory = ImageMemory::new(image);
    let Ok(convention) = ImageEnvironment::new(image, &[]) else {
        return reads;
    };
    for function in functions {
        let (_, effect, reach) = summarize_one(
            image,
            program,
            &memory,
            &convention,
            function,
            summaries,
            &mut visit,
        );
        if let Some((entry, summary)) = effect {
            summaries.effects.insert(entry, summary);
        }
        if let Some((entry, reach)) = reach {
            reads.insert(entry, reach);
        }
    }
    reads
}

/// What [`summarize_one`] found of a function: what `visit` made of it,
/// its entry with its effect, and its entry with what it reaches.
type Summarized<T> = (Option<T>, Option<(u64, Summary)>, Option<(u64, Reach)>);

/// Function `function` of `program` (recovered from `image`, read through
/// `memory`, under `convention`) lifted with the effects in `summaries`
/// ([`lift_to_summarize`]), handed to `visit` with its constant
/// propagation (or why it does not lift; not at all if it is no function
/// of `program`), its entry with its effect, if it has one, and with what
/// it reaches, if it lifts ([`Reach`]).
fn summarize_one<T>(
    image: &Image<'_>,
    program: &Program,
    memory: &ImageMemory<'_>,
    convention: &ImageEnvironment,
    function: FunctionId,
    summaries: &Summaries,
    visit: impl FnOnce(FunctionId, Result<(&Function, &Constants), SsaError>) -> T,
) -> Summarized<T> {
    let built = match lift_to_summarize(image, program, function, summaries) {
        Ok(built) => built,
        Err(error) => return (Some(visit(function, Err(error))), None, None),
    };
    let Some(entry) = program.functions.get(function).map(|f| f.entry) else {
        return (None, None, None);
    };
    let (declarations, stack_pointer) = (convention.declarations(), convention.stack_pointer());
    let constants = propagate(&built, memory);
    let visited = visit(function, Ok((&built, &constants)));
    let stack = Stack::new(
        &built,
        declarations,
        &constants,
        stack_pointer,
        &convention.arguments(),
    );
    let effect = summarize(&built, declarations, &constants, &stack, stack_pointer);
    (
        Some(visited),
        effect.map(|summary| (entry, summary)),
        Some((entry, Reach::of(program, &built, &constants))),
    )
}

/// The effects of the functions of `program` (recovered from `image`), as
/// [`summaries`] finds them, with what `visit` makes of each function's L1
/// (as [`summarize_each_with`] hands it over) handed to `collect` in the
/// order of [`callees_first`]; on `threads` threads.
///
/// Lifting a function reads only the effects of the functions it calls
/// directly ([`calls`]) that come before it in that order (one after it
/// is in a cycle with it, and takes the convention's effect), so each
/// function is lifted once those are known, with those alone: the
/// effects, and `visit`'s results, are those of one thread, whatever the
/// threads.
pub fn summarize_all<T: Send>(
    image: &Image<'_>,
    program: &Program,
    threads: usize,
    visit: impl Fn(FunctionId, Result<(&Function, &Constants), SsaError>) -> T + Sync,
    mut collect: impl FnMut(FunctionId, T),
) -> Summaries {
    let order = callees_first(program);
    let mut summaries = Summaries::default();
    if threads <= 1 {
        let reads = summarize_each_with(image, program, order, &mut summaries, |id, built| {
            collect(id, visit(id, built));
        });
        summaries.inputs = Some(Inputs::of(program, &reads, registers(image)));
        return summaries;
    }
    let Ok(convention) = ImageEnvironment::new(image, &[]) else {
        return summaries;
    };
    let schedule = Schedule::new(program, &order);
    let (done, results) = mpsc::channel();
    thread::scope(|scope| {
        for _ in 0..threads {
            let (schedule, done, visit, convention) =
                (&schedule, done.clone(), &visit, &convention);
            let order = &order;
            scope.spawn(move || {
                let _stop = Stop(schedule);
                let memory = ImageMemory::new(image);
                while let Some((at, known)) = schedule.next() {
                    let Some(&function) = order.get(at) else {
                        break;
                    };
                    let (visited, effect, reads) =
                        summarize_one(image, program, &memory, convention, function, &known, visit);
                    schedule.finish(at, effect, reads);
                    if done.send((at, visited)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(done);
        let _stop = Stop(&schedule);
        let mut waiting = BTreeMap::new();
        for (at, &function) in order.iter().enumerate() {
            let visited = loop {
                if let Some(visited) = waiting.remove(&at) {
                    break visited;
                }
                // Every worker stopped before it: one panicked, which the
                // scope's end reports.
                let Ok((place, visited)) = results.recv() else {
                    return;
                };
                waiting.insert(place, visited);
            };
            if let Some(visited) = visited {
                collect(function, visited);
            }
        }
    });
    let (effects, reads) = schedule.into_found();
    Summaries {
        effects,
        inputs: Some(Inputs::of(program, &reads, registers(image))),
    }
}

/// Which functions [`summarize_all`] may lift next: those whose earlier
/// callees' effects are known.
struct Schedule {
    /// Per place in the order: the places of its callees before it.
    earlier: Vec<Vec<usize>>,
    /// Per place in the order: the places of the functions after it that
    /// call it.
    later: Vec<Vec<usize>>,
    /// The entry of the function at each place.
    entries: Vec<Option<u64>>,
    /// What changes as functions are lifted.
    state: Mutex<Progress>,
    /// Signalled when a function is ready or lifting stops.
    changed: Condvar,
}

/// [`Schedule`]'s state.
struct Progress {
    /// The places whose earlier callees are all known, smallest first.
    ready: BinaryHeap<Reverse<usize>>,
    /// Per place: how many of its earlier callees are not known yet.
    waiting: Vec<usize>,
    /// How many functions are not taken yet.
    left: usize,
    /// The effects known, by entry.
    summaries: BTreeMap<u64, Summary>,
    /// What each function lifted reaches, by entry.
    reads: BTreeMap<u64, Reach>,
    /// Whether lifting stopped (a thread panicked).
    stopped: bool,
}

impl Schedule {
    /// The schedule of the functions of `program` in `order`.
    fn new(program: &Program, order: &[FunctionId]) -> Self {
        let mut place = vec![usize::MAX; program.functions.len()];
        for (at, id) in order.iter().enumerate() {
            if let Some(slot) = place.get_mut(id.index()) {
                *slot = at;
            }
        }
        let mut earlier = Vec::with_capacity(order.len());
        let mut later = vec![Vec::new(); order.len()];
        for (at, &id) in order.iter().enumerate() {
            let mut before: Vec<usize> = calls(program, id)
                .into_iter()
                .filter_map(|callee| place.get(callee.index()).copied())
                .filter(|&callee| callee < at)
                .collect();
            before.sort_unstable();
            before.dedup();
            for &callee in &before {
                if let Some(list) = later.get_mut(callee) {
                    list.push(at);
                }
            }
            earlier.push(before);
        }
        let waiting: Vec<usize> = earlier.iter().map(Vec::len).collect();
        let ready = waiting
            .iter()
            .enumerate()
            .filter(|&(_, &count)| count == 0)
            .map(|(at, _)| Reverse(at))
            .collect();
        Self {
            earlier,
            later,
            entries: order
                .iter()
                .map(|&id| program.functions.get(id).map(|f| f.entry))
                .collect(),
            state: Mutex::new(Progress {
                ready,
                waiting,
                left: order.len(),
                summaries: BTreeMap::new(),
                reads: BTreeMap::new(),
                stopped: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// The next function to lift (its place), with the effects of its
    /// earlier callees; none once every function is taken or lifting
    /// stopped.
    fn next(&self) -> Option<(usize, Summaries)> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if state.stopped || state.left == 0 {
                return None;
            }
            if let Some(Reverse(at)) = state.ready.pop() {
                state.left -= 1;
                let effects = self
                    .earlier
                    .get(at)
                    .into_iter()
                    .flatten()
                    .filter_map(|&callee| {
                        let entry = (*self.entries.get(callee)?)?;
                        Some((entry, state.summaries.get(&entry)?.clone()))
                    })
                    .collect();
                return Some((
                    at,
                    Summaries {
                        effects,
                        inputs: None,
                    },
                ));
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The function at `at` is lifted, with `effect` (its entry and
    /// effect, if it has one) and what it reaches, if it lifts.
    fn finish(&self, at: usize, effect: Option<(u64, Summary)>, reach: Option<(u64, Reach)>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((entry, summary)) = effect {
            state.summaries.insert(entry, summary);
        }
        if let Some((entry, reach)) = reach {
            state.reads.insert(entry, reach);
        }
        for &caller in self.later.get(at).into_iter().flatten() {
            let Some(count) = state.waiting.get_mut(caller) else {
                continue;
            };
            *count -= 1;
            if *count == 0 {
                state.ready.push(Reverse(caller));
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The effects found, and what each function lifted reaches.
    fn into_found(self) -> (BTreeMap<u64, Summary>, BTreeMap<u64, Reach>) {
        let state = self
            .state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        (state.summaries, state.reads)
    }
}

/// Stops [`summarize_all`]'s workers if the thread holding it panics, so
/// none waits for a function that will not be ready.
struct Stop<'s>(&'s Schedule);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .stopped = true;
            self.0.changed.notify_all();
        }
    }
}

/// The functions of `program` that function `id` calls directly, in the
/// order of its blocks: those whose effects its L1 takes.
pub fn calls(program: &Program, id: FunctionId) -> Vec<FunctionId> {
    let Some(function) = program.functions.get(id) else {
        return Vec::new();
    };
    function
        .blocks
        .iter()
        .filter_map(|&block| match program.blocks.get(block)?.exit {
            Exit::Call {
                callee: Destination::Address(target),
                ..
            } => program.function_at(target),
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

/// The functions of `program`, each after the functions it calls directly
/// ([`calls`]; but in cycles), without recursion.
pub fn callees_first(program: &Program) -> Vec<FunctionId> {
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    for (root, _) in &program.functions {
        if !seen.insert(root) {
            continue;
        }
        let mut stack = vec![(root, calls(program, root), 0usize)];
        while let Some((id, list, next)) = stack.last_mut() {
            if let Some(&callee) = list.get(*next) {
                *next += 1;
                if seen.insert(callee) {
                    let list = calls(program, callee);
                    stack.push((callee, list, 0));
                }
            } else {
                order.push(*id);
                stack.pop();
            }
        }
    }
    order
}

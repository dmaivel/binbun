//! Structuring passes on L2: a goto-only function (as [`crate::lower`]
//! makes it) to `if`/`else`, loops with `break`/`continue`, and `switch`,
//! with `goto`s only where nothing else fits.
//!
//! [`regions`] is the region graph of any L2 function (one node per L1
//! block its code stands for) with its dominators, post-dominators,
//! natural loops and irreducible edges. The pass [`Structure`] (`structure`, under
//! [`binbun_semantics::core::pass`]'s manager) runs:
//!
//! 1. *Schemas* (always): the goto-only body is read as a graph of blocks
//!    (one per label; each edge carries the copies on it) and laid out
//!    again along its dominator tree (Ramsey's "Beyond Relooper"
//!    translation, in C's terms). A block with one forward in-edge is
//!    placed at that edge (an arm, or after a `goto`); a block where
//!    forward edges join is placed after its immediate dominator's
//!    terminator, joins in reverse post-order, so an `if`'s follow is its
//!    immediate post-dominator when it dominates it. A loop header
//!    becomes `while (1)`; edges back to it are `continue`, edges to the
//!    code after the loop `break`. Of the blocks leaving a loop, its main
//!    exit is one whose code goes on to the rest of the function, then
//!    (by count, [`Choices::loop_follow`], where that leaves fewer
//!    `goto`s) the one most of the loop's `break`s go to, then one on
//!    its header's or a latch's edge, then the one with the most code:
//!    it follows the loop. Other joins leaving it follow it too,
//!    unless their code only leaves the function or goes to the main exit
//!    (a local exit path, placed after its dominator inside the loop). An
//!    `if` whose one arm is code and other never goes on gets the code
//!    after it, not nested. A switch arm's block that the previous arm's
//!    code also reaches is placed in its arm, the previous arm falling
//!    through (not the switch's post-dominator or a last default's: that
//!    follows the switch). A switch's follow, where its `break` goes, is
//!    chosen by count ([`Options::follow`]): the first join placed after
//!    it, or with the first few sunk into its arms (each after the arm
//!    most of its entries come from, the others `goto` it) the next one
//!    or the code after it, whichever leaves the fewest `goto`s over the
//!    edges to them. An edge to anything else is a `goto` (the
//!    input's own, kept with its provenance): a join no fall-through
//!    reaches, an exit of a loop with several, an edge of an irreducible
//!    graph (a retreating edge to a block that does not dominate its
//!    source), a block nested deeper than [`Options::depth`] (placed at
//!    the end of the body). Blocks are never copied. Work: linear in the
//!    blocks and edges, but for loop discovery and exits (the loop nesting
//!    depth per block or edge) and the dominator iteration, all charged
//!    to the [`Budget`].
//! 2. *Refinement* ([`Options::refine`]): an `if` with an arm that
//!    never falls through is turned (negating its condition if needed) so
//!    that the other arm follows it; `while (1) { l: if (c) break; … }`
//!    becomes `l: while (!c) { … }`, and a loop ending in
//!    `if (c) break;` with no `continue` a `do`-`while` (a `goto` to a
//!    label ending its body then being a `continue`).
//!
//! Further passes (short circuits, duplication, SAILR, loop rules) are
//! tree rewrites like refinement, each its own [`Pass`] after
//! [`Structure`]: [`ShortCircuit`] and [`Loops`] (de-inversion, `for`,
//! exit conditions), with [`ArrayLoops`] before it (pointer loops as
//! array loops), [`LoopHeads`] before both (`while (1)` tests
//! simplification uncovered) and [`CommonArms`] first (the code both arms of an
//! `if` begin or end with, before or after it), [`Switches`] (comparison
//! chains on one value as
//! `switch`), [`Exits`] (a `goto` to a small exit replaced by a copy of
//! it, and forward `goto`s folded into `if` arms without copying the
//! skipped code), [`Conditions`] (assignments into the conditions that read
//! them) and [`Forward`] (that fold again, after the others). The schemas
//! give them the shape to work on: every loop a
//! `while (1)` or the `while`/`do`-`while` refinement made, every exit a
//! `break`, `continue` or the input's `goto`.
//!
//! Every `goto` the schemas write has a [`GotoReason`], kept by the pass
//! ([`Structure::into_reasons`]) by its statement: later passes remove `goto`s
//! and move them but make none, so the table read against the final
//! function says why each one left is there.
//!
//! Before the schemas lay a function out for good, they may lay it out
//! again with its graph changed ([`Options::rewrites`]), each change
//! kept only where C will have fewer `goto`s (those to an exit
//! [`Exits`] copies aside), each for few statements more ([`PRICE`]),
//! none more into a block, statements at most
//! two levels deeper and the graph no more irreducible: the `goto`s
//! (and `break`s of an outer statement) to a small acyclic region
//! become copies of it, or the joins placed before their target are
//! copied onto every edge to them so that control falls into it
//! ([`Rewrites::joins`]). A copy runs exactly the blocks the `goto` ran
//! (each statement copied with its provenance), its temporaries renamed.
//!
//! First of all, the tests the compiler duplicated into each path to
//! them ([`duplicated_tests`], [`Rewrites::tests`]) may become one `if`
//! standing for each of their blocks (a block of the graph of its own,
//! each of theirs going to it after its own code), which the structure
//! check takes as each block in turn: the function is laid out both
//! ways, the joined one kept where it leaves no more `goto`s. A set of
//! them a way of which passes blocks of its own (L1 blocks, which the
//! check compares by what they do) is joined only where
//! [`Rewrites::passing`] says so.
//!
//! The input's blocks are its labels (each block's code after its label),
//! but the output keeps only the labels a `goto` goes to: L1's blocks are
//! known by their statements' and decisions' provenance
//! (`Origin::Block`), and the function's control graph through them
//! ([`crate::validate::graph`]) is unchanged: the input's statements are
//! reused (keeping their provenance), new nodes are only loops (a
//! `while (c)` or `do`-`while` taking its `if`'s provenance), `break`,
//! `continue`, negated conditions and the `return` of a body that ended
//! without one.

mod analysis;
mod arms;
mod arrays;
mod cfg;
mod conditions;
mod duplicates;
mod exits;
mod flow;
mod forward;
mod guards;
mod heads;
mod joins;
mod loops;
mod plan;
mod refine;
mod retarget;
mod schemas;
mod short;
mod switches;

use core::fmt;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use binbun_ast::ir::{Function, LabelId, Origin, Stmt, StmtId};
use binbun_semantics::core::pass::{self, Changed, Cx, Pass};

use crate::pass::{L2Env, size};

pub use analysis::{Loop, PostDominator, Regions, regions};
pub use arms::CommonArms;
pub use arrays::ArrayLoops;
pub use conditions::Conditions;
pub use duplicates::{Duplicates, duplicated_tests};
pub use exits::Exits;
pub use forward::Forward;
pub use heads::LoopHeads;
pub use loops::{Loops, Rotated};
pub(crate) use refine::always;
pub use short::ShortCircuit;
pub use switches::Switches;

/// What structuring may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Work allowed per block, edge and statement of the function (the
    /// [`Budget`]): dominator iterations, loop discovery and exits cost
    /// one unit per step. 256 by default.
    pub work: u64,
    /// The deepest nesting of statements the schemas build; a block
    /// placed deeper becomes a `goto` to it, placed at the end of the
    /// body. 48 by default; at least 1 (a loop placed at the end of the
    /// body is laid out there, at depth 0: with no depth at all it would
    /// be placed at the end again, for ever).
    pub depth: usize,
    /// Whether to run refinement (conditions turned to un-nest code,
    /// `while (c)` and `do`-`while` loops).
    pub refine: bool,
    /// Whether a switch's follow (where its `break` goes) is chosen by
    /// the `goto`s each choice leaves, joins after it sunk into its arms,
    /// instead of being the first join after it.
    pub follow: bool,
    /// The changes to the graph tried, each kept where it leaves fewer
    /// `goto`s.
    pub rewrites: Rewrites,
    /// The placements chosen by count.
    pub choices: Choices,
}

/// The placements the planner chooses by count ([`Options::choices`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choices {
    /// Whether a loop's follow (where its `break` goes) is, of its exits
    /// whose code goes on, the one most `break`s go to, rather than the
    /// one on its header's or a latch's edge, or the largest.
    pub loop_follow: bool,
}

impl Default for Choices {
    fn default() -> Self {
        Self { loop_follow: true }
    }
}

/// The changes to the graph structuring tries ([`Options::rewrites`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rewrites {
    /// Whether the `goto`s to a small region (at most sixteen statements
    /// that will remain, calls, loads and stores included, decisions
    /// counted) become copies of it, within twice the function's
    /// statements (at least 96).
    pub joins: bool,
    /// Whether the tests a compiler duplicated into each path to them
    /// ([`duplicated_tests`]) become one `if` standing for all of them
    /// where the structure check takes it.
    pub tests: bool,
    /// Whether such tests are joined too where a way of theirs passes
    /// blocks of its own (L1 blocks: the structure check compares what
    /// each way's do, and a set it cannot prove does the same on each
    /// is to be structured again without).
    pub passing: bool,
}

impl Default for Rewrites {
    fn default() -> Self {
        Self {
            joins: true,
            tests: true,
            passing: true,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            work: 256,
            depth: 48,
            refine: true,
            follow: true,
            rewrites: Rewrites::default(),
            choices: Choices::default(),
        }
    }
}

/// The work left for a function: [`Options::work`] per unit of its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    left: u64,
}

impl Budget {
    /// The budget of a function of `size` units under `options`.
    pub fn new(options: &Options, size: u64) -> Self {
        Self {
            left: options.work.saturating_mul(size.max(1)),
        }
    }

    /// Spends `work` units.
    ///
    /// # Errors
    ///
    /// [`Refusal::Budget`] if less is left.
    pub fn charge(&mut self, work: u64) -> Result<(), Refusal> {
        self.left = self.left.checked_sub(work).ok_or(Refusal::Budget)?;
        Ok(())
    }
}

/// Why a function was not structured (it is unchanged, in goto form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The input is not what the pass takes (goto-only L2, a graph
    /// [`regions`] can build).
    Malformed {
        /// The statement concerned, if one.
        stmt: Option<StmtId>,
        /// What is wrong.
        reason: &'static str,
    },
    /// The work exceeded the [`Budget`].
    Budget,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed {
                stmt: Some(stmt),
                reason,
            } => write!(f, "s{}: {reason}", stmt.0),
            Self::Malformed { stmt: None, reason } => f.write_str(reason),
            Self::Budget => f.write_str("structuring needs more work than its budget"),
        }
    }
}

impl core::error::Error for Refusal {}

/// What structuring did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// `goto`s in the input.
    pub gotos_before: usize,
    /// `goto`s left.
    pub gotos_after: usize,
    /// `break`s and `continue`s naming a statement other than the
    /// innermost one they could (printed as `goto`s).
    pub exits: usize,
    /// Loops made.
    pub loops: usize,
    /// `if`s in the output.
    pub ifs: usize,
    /// `switch`es in the output.
    pub switches: usize,
    /// Edges that make the graph irreducible.
    pub irreducible: usize,
    /// Blocks placed at the end of the body for depth ([`Options::depth`]).
    pub deferred: usize,
    /// `goto`s replaced by a copy of the small region they went to
    /// ([`Rewrites::joins`]).
    pub copies: usize,
    /// The statements those copies have (those that will remain, and
    /// their jumps).
    pub copied: usize,
    /// Sets of duplicated tests joined a way of which passes blocks of
    /// its own ([`Rewrites::passing`]).
    pub passing: usize,
}

/// Why a `goto` is in the C. The schemas give each `goto` they write one
/// of those but the outer ones and unstructured; a `break` or `continue`
/// C must say with a `goto` is an outer one; a `goto` of a function
/// structuring left alone is unstructured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GotoReason {
    /// To a join (a block entered from more than one place) that no
    /// fall-through reaches from here.
    Join,
    /// To a join laid in a switch's arm ([`Options::follow`]), from
    /// another arm or from code its arm's fall-through does not reach.
    Arm,
    /// To a block leaving a loop placed after it, other than its first
    /// (the one its `break` goes to).
    LoopExit,
    /// A `break` of a statement other than the innermost loop or switch.
    OuterBreak,
    /// A `continue` of a loop other than the innermost one.
    OuterContinue,
    /// A retreating edge to a block that does not dominate its source (an
    /// irreducible graph).
    Retreating,
    /// To a block placed at the end of the body for depth
    /// ([`Options::depth`]).
    Depth,
    /// A `Try`'s handler edge, an edge to a landing pad placed in another
    /// `Try`'s handler, or out of a handler (which never falls off).
    Try,
    /// Any other: an edge from a block not reached from the entry, or one
    /// back to a loop's header outside the loop's statement.
    Other,
    /// The input's own, the function not structured (the pass refused it,
    /// or did not run).
    Unstructured,
}

impl fmt::Display for GotoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Join => "join",
            Self::Arm => "arm",
            Self::LoopExit => "loop exit",
            Self::OuterBreak => "outer break",
            Self::OuterContinue => "outer continue",
            Self::Retreating => "retreating",
            Self::Depth => "depth",
            Self::Try => "try",
            Self::Other => "other",
            Self::Unstructured => "unstructured",
        })
    }
}

/// The pass `structure`: structures a goto-only body (see the module
/// documentation) under its [`Options`], keeping the [`Stats`] of its last
/// run and why it wrote each `goto` ([`Self::into_reasons`]). It refuses,
/// leaving the function in goto form (as correct), where
/// the body is not goto-only ([`Refusal::Malformed`], as the manager's
/// `Malformed`) or structuring needs more work than [`Options::work`]
/// allows ([`Refusal::Budget`], as `OutOfFuel`). Fuel: a unit per
/// statement and expression, on top of its own budget.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Structure {
    /// What it may do.
    pub options: Options,
    stats: Option<Stats>,
    reasons: BTreeMap<StmtId, GotoReason>,
}

impl Structure {
    /// The pass under `options`.
    pub fn new(options: Options) -> Self {
        Self {
            options,
            stats: None,
            reasons: BTreeMap::new(),
        }
    }

    /// What its last run did, if it structured the function.
    pub fn stats(&self) -> Option<Stats> {
        self.stats
    }

    /// Why its last run wrote each `goto`, by the statement (empty if it
    /// did not structure the function). The statements may be other
    /// statements or none in the function the later passes leave.
    pub fn into_reasons(self) -> BTreeMap<StmtId, GotoReason> {
        self.reasons
    }
}

impl<'e> Pass<Function, L2Env<'e>> for Structure {
    fn name(&self) -> &'static str {
        "structure"
    }

    fn run(
        &mut self,
        function: &mut Function,
        cx: &mut Cx<'_, Function, L2Env<'e>>,
    ) -> Result<Changed, pass::Refusal> {
        self.stats = None;
        self.reasons.clear();
        cx.fuel.spend(size(function))?;
        let (stats, reasons) =
            structure(function, &self.options).map_err(|refusal| match refusal {
                Refusal::Budget => pass::Refusal::OutOfFuel,
                Refusal::Malformed { .. } => pass::Refusal::Malformed(refusal.to_string()),
            })?;
        self.stats = Some(stats);
        self.reasons = reasons;
        Ok(Changed::Yes)
    }
}

/// [`Structure`]: work is bounded by `options.work` per block, edge and
/// statement; on a refusal the function is unchanged. With the stats, why
/// each `goto` was written. Where the function has duplicated tests
/// ([`Rewrites::tests`]) it is laid out with them joined too, kept if
/// that leaves no more `goto`s ([`Laid::gotos`], then all of them).
fn structure(
    function: &mut Function,
    options: &Options,
) -> Result<(Stats, BTreeMap<StmtId, GotoReason>), Refusal> {
    let graph = cfg::Cfg::of(function)?;
    let gotos_before = graph.gotos;
    let mut joined = None;
    if options.rewrites.tests {
        let mut with = function.clone();
        let mut placed = graph.clone();
        let (sets, passing) = duplicates::join(&mut with, &mut placed, options.rewrites.passing);
        if sets > 0 {
            joined = Some((with, placed, passing));
        }
    }
    let plain = |function: &mut Function, graph| {
        layout(function, graph, options, gotos_before)
            .map(|(stats, laid)| (stats, laid.emitted.reasons))
    };
    let Some((mut with, placed, passing)) = joined else {
        return plain(function, graph);
    };
    let Ok(mut tried) = layout(&mut with, placed, options, gotos_before) else {
        return plain(function, graph);
    };
    tried.0.passing = passing;
    let Ok(plain) = layout(function, graph, options, gotos_before) else {
        *function = with;
        return Ok((tried.0, tried.1.emitted.reasons));
    };
    let count = |(stats, laid): &(Stats, Laid)| (laid.gotos(), stats.gotos_after + stats.exits);
    if count(&tried) <= count(&plain) {
        *function = with;
        Ok((tried.0, tried.1.emitted.reasons))
    } else {
        Ok((plain.0, plain.1.emitted.reasons))
    }
}

/// [`structure`] of `function`, whose graph is `graph` (of `gotos_before`
/// `goto`s as the pass took it): its stats and layout.
fn layout(
    function: &mut Function,
    graph: cfg::Cfg,
    options: &Options,
    gotos_before: usize,
) -> Result<(Stats, Laid), Refusal> {
    let (successors, exits) = graph.graph();
    let edges: usize = successors.iter().map(Vec::len).sum();
    let size = successors.len() + edges + function.stmts.len();
    let mut budget = Budget::new(options, size as u64);
    let analysis = analysis::Analysis::new(&successors, &exits, &mut budget)?;
    let (plan, choices, laid_out) = choose(function, (&graph, &analysis), options, &mut budget)?;
    let chosen = Options {
        choices,
        ..*options
    };
    let options = &chosen;
    let mut stats = Stats {
        gotos_before,
        irreducible: analysis.irreducible.len(),
        ..Stats::default()
    };
    let laid = if options.rewrites.joins {
        rewritten(
            function,
            graph,
            (&analysis, plan),
            options,
            &mut budget,
            laid_out,
        )
    } else if let Some((out, laid)) = laid_out {
        *function = out;
        laid
    } else {
        lay(function, (&graph, &analysis), &plan, options)
    };
    stats.deferred = laid.emitted.deferred;
    stats.copies = laid.copies;
    stats.copied = laid.copied;
    stats.gotos_after = laid.stats.gotos_after;
    stats.exits = laid.stats.exits;
    stats.loops = laid.stats.loops;
    stats.ifs = laid.stats.ifs;
    stats.switches = laid.stats.switches;
    Ok((stats, laid))
}

/// The plan of `graph` (and its `analysis`, of `function`) under the
/// choices by count `options` allows ([`Choices`]) if it leaves C fewer
/// `goto`s laid out ([`Laid::gotos`], those to an exit aside) with no
/// more into a block and statements at most one level deeper than the
/// rules' plan, else the rules' plan: two more layouts where the choices
/// place a block otherwise, charged to `budget` (if it cannot pay, the
/// rules' plan). With them, the function laid out by the plan chosen
/// ([`lay`] under `options` with the choices chosen).
fn choose(
    function: &Function,
    (graph, analysis): (&cfg::Cfg, &analysis::Analysis),
    options: &Options,
    budget: &mut Budget,
) -> Result<(plan::Plan, Choices, Option<LaidOut>), Refusal> {
    let rules = Choices { loop_follow: false };
    let plan = plan::Plan::new(graph, analysis, budget, rules)?;
    let wanted = options.choices;
    if wanted == rules {
        return Ok((plan, rules, None));
    }
    let chosen = plan::Plan::new(graph, analysis, budget, wanted)?;
    let work = function.stmts.len() as u64;
    if chosen.chosen == 0 || budget.charge(work.saturating_mul(2)).is_err() {
        return Ok((plan, rules, None));
    }
    let lay_out = |plan: &plan::Plan, choices: Choices| {
        let mut out = function.clone();
        let laid = lay(
            &mut out,
            (graph, analysis),
            plan,
            &Options {
                choices,
                ..*options
            },
        );
        (out, laid)
    };
    let (base, laid) = (lay_out(&plan, rules), lay_out(&chosen, wanted));
    if laid.1.gotos() < base.1.gotos()
        && laid.1.shape.entering <= base.1.shape.entering
        && laid.1.shape.depth <= base.1.shape.depth + 1
    {
        Ok((chosen, wanted, Some(laid)))
    } else {
        Ok((plan, rules, Some(base)))
    }
}

/// A function laid out, with how ([`lay`]).
type LaidOut = (Function, Laid);

/// A function laid out ([`lay`]).
struct Laid {
    /// What the emitter did.
    emitted: schemas::Emitted,
    /// The statements counted ([`count`]).
    stats: Stats,
    /// How it looks.
    shape: Shape,
    /// `goto`s replaced by copies, and the statements copied.
    copies: usize,
    copied: usize,
}

impl Laid {
    /// The `goto`s C will have: `goto`s, and `break`s and `continue`s
    /// naming a statement other than the innermost one, but those to a
    /// small exit, which [`Exits`] replaces by copies.
    fn gotos(&self) -> usize {
        (self.stats.gotos_after + self.stats.exits).saturating_sub(self.shape.to_exits)
    }
}

/// Lays `function` out by `plan` (of `graph` and its `analysis`), notes
/// the `goto`s a copy may replace, refines it (under `options`) and
/// counts its statements.
fn lay(
    function: &mut Function,
    (graph, analysis): (&cfg::Cfg, &analysis::Analysis),
    plan: &plan::Plan,
    options: &Options,
) -> Laid {
    let emitted = schemas::emit(function, (graph, analysis), plan, options);
    // Labels no `goto` names first: refinement reads a loop's first and
    // last statements, which they would hide; then those whose `goto`s
    // refinement made `continue`s.
    drop_labels(function);
    if options.refine {
        refine::refine(function);
        drop_labels(function);
    }
    let mut stats = Stats::default();
    count(function, &mut stats);
    Laid {
        emitted,
        stats,
        shape: shape(function),
        copies: 0,
        copied: 0,
    }
}

/// How a laid-out function looks ([`shape`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Shape {
    /// Its `goto`s into a block (an `if`'s arm, a loop's body or a
    /// `switch`) they are outside of, crossing between the arms of one
    /// `switch` aside.
    entering: usize,
    /// How deep its statements nest.
    depth: usize,
    /// Its `goto`s to a small exit ([`exit`]), which [`Exits`] copies.
    to_exits: usize,
}

/// How `function` looks.
fn shape(function: &Function) -> Shape {
    // Where a statement is: the blocks holding it, outermost first, each
    // as (statement, which of its blocks).
    type Place = Vec<(StmtId, usize)>;
    let mut labels: BTreeMap<LabelId, (Place, bool)> = BTreeMap::new();
    let mut gotos: Vec<(LabelId, Place)> = Vec::new();
    let mut depth = 0;
    let mut work: Vec<(&[StmtId], Place)> = vec![(&function.body, Vec::new())];
    while let Some((block, path)) = work.pop() {
        depth = depth.max(path.len());
        for (at, &id) in block.iter().enumerate() {
            match function.stmt(id) {
                Some(&Stmt::Label(label)) => {
                    let code = block.get(at + 1..).unwrap_or_default();
                    labels.insert(label, (path.clone(), exit(function, code)));
                }
                Some(&Stmt::Goto(label)) => gotos.push((label, path.clone())),
                Some(stmt) => {
                    for (index, inner) in stmt.blocks().enumerate() {
                        let mut inside = path.clone();
                        inside.push((id, index));
                        work.push((inner, inside));
                    }
                }
                None => {}
            }
        }
    }
    let switch = |id: StmtId| matches!(function.stmt(id), Some(Stmt::Switch { .. }));
    let mut shape = Shape {
        depth,
        ..Shape::default()
    };
    for (label, from) in &gotos {
        let Some((to, exits)) = labels.get(label) else {
            continue;
        };
        shape.to_exits += usize::from(*exits);
        let common = from.iter().zip(to).take_while(|(a, b)| a == b).count();
        let rest = to.get(common..).unwrap_or_default();
        // Into another arm of a switch the goto is in.
        let across = rest
            .first()
            .zip(from.get(common))
            .is_some_and(|(&(into, _), &(out, _))| into == out && switch(into));
        shape.entering += usize::from(rest.len() > usize::from(across));
    }
    shape
}

/// Whether `code` (after a label) is an exit [`Exits`] will copy once
/// simplified: straight-line statements ending in one that never goes
/// on, at most [`EXIT`] of them other than assignments to variables in
/// no memory (which simplification mostly removes), and at most twice
/// that in all.
fn exit(function: &Function, code: &[StmtId]) -> bool {
    let (mut kept, mut all) = (0, 0);
    for &id in code {
        let Some(stmt) = function.stmt(id) else {
            return false;
        };
        let register = match *stmt {
            Stmt::Label(_) => continue,
            Stmt::Assign {
                place: binbun_ast::ir::Place::Var(var),
                ..
            } => function.var(var).is_some_and(|variable| {
                matches!(
                    variable.kind,
                    binbun_ast::ir::VarKind::Parameter | binbun_ast::ir::VarKind::Local
                )
            }),
            Stmt::Assign { .. }
            | Stmt::Call { .. }
            | Stmt::Intrinsic { .. }
            | Stmt::Expr(_)
            | Stmt::Return(_)
            | Stmt::Trap(_)
            | Stmt::Unreachable => false,
            Stmt::If { .. }
            | Stmt::While { .. }
            | Stmt::DoWhile { .. }
            | Stmt::For { .. }
            | Stmt::Switch { .. }
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::Goto(_)
            | Stmt::Escape { .. }
            | Stmt::Try { .. }
            | Stmt::VaStart { .. } => return false,
        };
        kept += usize::from(!register);
        all += 1;
        if kept > EXIT || all > 2 * EXIT {
            return false;
        }
        if !refine::falls(function, &[id], &BTreeSet::new()) {
            return true;
        }
    }
    false
}

/// The statements a small exit has at most ([`exit`]): [`Exits`]'s
/// default.
const EXIT: usize = 8;

/// A trial of [`rewritten`]: the `goto`s whose copy's way on is free,
/// those of them to a block, the joins placed before a block, or a block
/// an irreducible edge goes to.
#[derive(Clone, Copy, Debug)]
enum Trial {
    Free,
    Target(u32),
    Blockers(u32),
    /// Every join between a block's dominator and it ([`Trial::Blockers`]
    /// of the nested `if`s a `goto` from inside skips), in small
    /// functions.
    Between(u32),
    /// The target of an irreducible edge copied onto its other edges in,
    /// so that the cycle has one entry.
    Split(u32),
}

/// The blocks a function has at most for [`Trial::Between`].
const SMALL: usize = 512;

/// The statements a function may grow by for each `goto` a trial saves:
/// more repeat more code than the `goto` hides. Over gzip, tar, make,
/// bash, liblua and libc, copies at any price take 20 statements for each
/// `goto` they save beyond those this allows; those between 8 and this,
/// about 10.
const PRICE: usize = 12;

/// [`PRICE`] for a trial that leaves the function no `goto`.
const LAST: usize = 24;

/// How many times [`rewritten`] lays a function out again at most.
const TRIALS: usize = 256;

/// Lays `function` (its `graph` placed by `plan`) out with the copies of
/// the small regions [`joins::region`] allows ([`Rewrites::joins`],
/// within [`joins::cap`] of its statements) that leave fewer `goto`s.
/// Laid out once (`laid_out`, where [`choose`] laid it out by `plan`);
/// then each trial copies the regions of one set of
/// `goto`s onto them, places the graph again and lays it out on a
/// scratch copy, kept if C will have fewer `goto`s ([`Laid::gotos`], then
/// all of them), each for at most [`PRICE`] statements more in the whole
/// function ([`joins::Costs::total`]: code whose every way in took a copy
/// is gone), no more into a block nor statements more than two levels
/// deeper than without copies, and the graph no more irreducible edges.
/// The trials: the `goto`s whose copy's way on would be free (it only
/// leaves the function, or goes where control after the `goto` goes),
/// then the `goto`s to each block with `goto`s to it in the layout kept
/// whose copy's way on is free (copies whose way on is a `goto` again
/// seldom leave fewer), in order; at most [`TRIALS`], each charged to `budget` (one it cannot
/// pay is not made).
#[allow(
    clippy::too_many_lines,
    reason = "the trials, each laid out and weighed in turn"
)]
fn rewritten(
    function: &mut Function,
    mut graph: cfg::Cfg,
    (analysis, mut plan): (&analysis::Analysis, plan::Plan),
    options: &Options,
    budget: &mut Budget,
    laid_out: Option<LaidOut>,
) -> Laid {
    let irreducible = analysis.irreducible.len();
    let work = function.stmts.len() as u64;
    // The function as structuring takes it, with the changes kept; laid
    // out by `plan` (as `laid_out` has it, where it is).
    let (mut base, mut best) = if let Some((out, laid)) = laid_out {
        (core::mem::replace(function, out), laid)
    } else {
        let base = function.clone();
        (base, lay(function, (&graph, analysis), &plan, options))
    };
    if best.emitted.small_gotos.is_empty() && analysis.irreducible.is_empty() {
        return best;
    }
    let mut current = analysis.clone();
    let mut costs = joins::Costs::new(&base, &graph);
    let mut size = costs.total(&base, &graph);
    let cap = joins::cap(size);
    let mut simple = joins::simple(&base, &graph, analysis);
    // The edges to each block, once a trial needs them.
    let mut incoming = None;
    // Whether a trial was kept: `base` is then the function as laid out
    // last (the copies' code is as it was; what a layout rewrites, a
    // block's decision and jumps, copies take from the graph).
    let mut kept = false;
    // Changes make no `goto` go into a block, nor statements nest more
    // than two levels deeper, than without them.
    let first = best.shape;
    let mut tried = BTreeSet::new();
    let mut pending: Vec<Trial> = analysis
        .irreducible
        .iter()
        .map(|&(_, to)| to)
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .map(Trial::Split)
        .collect();
    pending.push(Trial::Free);
    for _ in 0..TRIALS {
        let trial = if let Some(trial) = pending.pop() {
            trial
        } else {
            let Some(target) = best
                .emitted
                .small_gotos
                .iter()
                .map(|&(_, target, _)| target)
                .find(|target| !tried.contains(target))
            else {
                break;
            };
            tried.insert(target);
            if graph.nodes.len() <= SMALL {
                pending.push(Trial::Between(target));
            }
            pending.push(Trial::Blockers(target));
            Trial::Target(target)
        };
        let region = |target: u32, stops: &[u32]| {
            joins::region((&base, &graph, &current), (&simple, &costs), target, stops)
        };
        if matches!(
            trial,
            Trial::Split(_) | Trial::Between(_) | Trial::Blockers(_)
        ) && incoming.is_none()
        {
            incoming = Some(joins::incoming(&graph));
        }
        let edges_in: &[Vec<(u32, u32)>] = incoming.as_deref().unwrap_or_default();
        let copies: Vec<((u32, u32), joins::Join)> = match trial {
            Trial::Free => best
                .emitted
                .small_gotos
                .iter()
                .filter_map(|(edge, target, stops)| {
                    let join = region(*target, stops)?;
                    join.free(stops).then_some((*edge, join))
                })
                .collect(),
            Trial::Target(target) => best
                .emitted
                .small_gotos
                .iter()
                .filter(|&&(_, to, _)| to == target)
                .filter_map(|(edge, _, stops)| {
                    let join = region(target, stops).filter(|join| join.free(stops))?;
                    Some((*edge, join))
                })
                .collect(),
            Trial::Split(target) => {
                // Its edges in but the retreating ones (those from blocks
                // it does not come before).
                let position = current.position(target);
                match joins::chain(&base, &graph, &costs, target) {
                    Some(found) => joins::into(edges_in, target)
                        .iter()
                        .copied()
                        .filter(|&(source, _)| current.position(source) < position)
                        .map(|edge| (edge, found.clone()))
                        .collect(),
                    None => Vec::new(),
                }
            }
            Trial::Between(target) => {
                let anchor = current.idom(target);
                let (from, to) = (current.position(anchor), current.position(target));
                let mut copies = Vec::new();
                if anchor != analysis::NONE && to != analysis::NONE {
                    let between = current
                        .order()
                        .get(from as usize + 1..to as usize)
                        .unwrap_or_default();
                    for &join in between {
                        if !current.dominates(anchor, join) {
                            continue;
                        }
                        let into = joins::into(edges_in, join);
                        if into.len() < 2 {
                            continue;
                        }
                        // Only those going on to `target` (tails no `goto`
                        // reaches cost copies and change nothing).
                        let Some(found) = region(join, &[target])
                            .filter(|found| found.ends.as_slice() == [target])
                        else {
                            continue;
                        };
                        copies.extend(into.iter().map(|&edge| (edge, found.clone())));
                    }
                }
                copies
            }
            Trial::Blockers(target) => {
                // The joins placed before `target` after the same block,
                // and those control after a `goto` to it goes on to, each
                // copied onto every edge to it if it goes on only to
                // `target`: then control falls into `target`.
                let mut blockers: Vec<u32> = plan
                    .after
                    .iter()
                    .find_map(|after| {
                        let at = after.iter().position(|&node| node == target)?;
                        after.get(..at)
                    })
                    .unwrap_or_default()
                    .to_vec();
                for (_, to, stops) in &best.emitted.small_gotos {
                    if *to == target {
                        blockers.extend(stops.iter().filter(|&&stop| stop != target));
                    }
                }
                let mut copies = Vec::new();
                let mut seen = BTreeSet::new();
                for join in blockers {
                    if !seen.insert(join) {
                        continue;
                    }
                    let into = joins::into(edges_in, join);
                    if into.len() < 2 {
                        continue;
                    }
                    let Some(found) = region(join, &[target]).filter(|join| join.free(&[target]))
                    else {
                        continue;
                    };
                    for &edge in into {
                        copies.push((edge, found.clone()));
                    }
                }
                copies
            }
        };
        if copies.is_empty() {
            continue;
        }
        if budget.charge(work).is_err() {
            break;
        }
        let mut with = base.clone();
        let mut placed = graph.clone();
        let (taken, statements) = joins::copy(
            &mut with,
            &mut placed,
            &copies,
            (&costs, cap.saturating_sub(best.copied)),
        );
        if taken == 0 {
            continue;
        }
        let (successors, exits) = placed.graph();
        let Ok(again) = analysis::Analysis::new(&successors, &exits, budget) else {
            break;
        };
        if again.irreducible.len() > irreducible {
            continue;
        }
        // Joins copied into a loop's exits leave stubs: placed by count
        // ([`Choices`]), the loop then has no follow.
        let choices = if matches!(trial, Trial::Blockers(_) | Trial::Between(_)) {
            Choices::default()
        } else {
            options.choices
        };
        let Ok(placing) = plan::Plan::new(&placed, &again, budget, choices) else {
            break;
        };
        let mut laid = lay(&mut with, (&placed, &again), &placing, options);
        let fewer = (laid.gotos(), laid.stats.gotos_after + laid.stats.exits)
            < (best.gotos(), best.stats.gotos_after + best.stats.exits);
        // Statements two levels deeper only where that leaves no `goto`.
        let deeper = if laid.gotos() == 0 { 2 } else { 1 };
        if !(fewer
            && laid.shape.entering <= first.entering
            && laid.shape.depth <= first.depth + deeper)
        {
            continue;
        }
        let weighed = joins::Costs::new(&with, &placed);
        let grown = weighed.total(&with, &placed);
        let saved = match best.gotos() - laid.gotos() {
            0 => {
                (best.stats.gotos_after + best.stats.exits)
                    - (laid.stats.gotos_after + laid.stats.exits)
            }
            saved => saved,
        };
        let price = if laid.gotos() == 0 { LAST } else { PRICE };
        if grown <= size + price * saved {
            size = grown;
            laid.copies = best.copies + taken;
            laid.copied = best.copied + statements;
            best = laid;
            costs = weighed;
            simple = joins::simple(&with, &placed, &again);
            incoming = None;
            current = again;
            plan = placing;
            base = with;
            graph = placed;
            kept = true;
        }
    }
    if kept {
        *function = base;
    }
    best
}

/// Whether statement `id` names several L1 blocks: a joined test
/// ([`duplicated_tests`]), which stands for each of them in turn and is
/// no one block's decision (no loop's, nor part of another's condition).
pub(crate) fn joined(function: &Function, id: StmtId) -> bool {
    let mut blocks = function.provenance.stmt(id).iter().filter_map(|origin| {
        if let Origin::Block(block) = *origin {
            Some(block)
        } else {
            None
        }
    });
    blocks
        .next()
        .is_some_and(|first| blocks.any(|other| other != first))
}

/// Drops the labels no `goto` goes to.
pub(super) fn drop_labels(function: &mut Function) {
    let count = function.labels as usize;
    let mut targets = vec![false; count];
    // Each label statement, with the statement whose block holds it
    // (`None`: the body).
    let mut labels: Vec<(StmtId, LabelId, Option<StmtId>)> = Vec::new();
    let mut work: Vec<(StmtId, Option<StmtId>)> =
        function.body.iter().map(|&id| (id, None)).collect();
    while let Some((id, holder)) = work.pop() {
        let Some(stmt) = function.stmt(id) else {
            continue;
        };
        match *stmt {
            Stmt::Goto(label) => {
                if let Some(slot) = targets.get_mut(label.0 as usize) {
                    *slot = true;
                }
            }
            Stmt::Label(label) => labels.push((id, label, holder)),
            Stmt::Assign { .. }
            | Stmt::Call { .. }
            | Stmt::Intrinsic { .. }
            | Stmt::Expr(_)
            | Stmt::If { .. }
            | Stmt::While { .. }
            | Stmt::DoWhile { .. }
            | Stmt::For { .. }
            | Stmt::Switch { .. }
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::Return(_)
            | Stmt::Trap(_)
            | Stmt::Unreachable
            | Stmt::Escape { .. }
            | Stmt::Try { .. }
            | Stmt::VaStart { .. } => {
                for inner in stmt.blocks() {
                    work.extend(inner.iter().map(|&inner| (inner, Some(id))));
                }
            }
        }
    }
    let unused = |label: LabelId| !targets.get(label.0 as usize).copied().unwrap_or(false);
    labels.retain(|&(_, label, _)| unused(label));
    if labels.is_empty() {
        return;
    }
    let mut dropped = vec![false; function.stmts.len()];
    for &(id, _, _) in &labels {
        if let Some(slot) = dropped.get_mut(id.0 as usize) {
            *slot = true;
        }
    }
    let gone = |id: &StmtId| dropped.get(id.0 as usize).copied().unwrap_or(false);
    let mut holders: Vec<Option<StmtId>> = labels.iter().map(|&(_, _, holder)| holder).collect();
    holders.sort_unstable();
    holders.dedup();
    for holder in holders {
        match holder {
            None => function.body.retain(|id| !gone(id)),
            Some(holder) => {
                if let Some(stmt) = function.stmts.get_mut(holder.0 as usize) {
                    for block in stmt.blocks_mut() {
                        block.retain(|id| !gone(id));
                    }
                }
            }
        }
    }
}

/// Counts the output's statements into `stats`.
fn count(function: &Function, stats: &mut Stats) {
    // Enclosing breakable statements, innermost last: (statement, loop?).
    fn walk(
        function: &Function,
        block: &[StmtId],
        around: &mut Vec<(StmtId, bool)>,
        stats: &mut Stats,
    ) {
        for &id in block {
            let Some(stmt) = function.stmt(id) else {
                continue;
            };
            match stmt {
                Stmt::Goto(_) => stats.gotos_after += 1,
                Stmt::Break(target) => {
                    if around.last().map(|&(inner, _)| inner) != Some(*target) {
                        stats.exits += 1;
                    }
                }
                Stmt::Continue(target) => {
                    let inner = around.iter().rev().find(|&&(_, is_loop)| is_loop);
                    if inner.map(|&(inner, _)| inner) != Some(*target) {
                        stats.exits += 1;
                    }
                }
                Stmt::If { .. } => stats.ifs += 1,
                Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::For { .. } => stats.loops += 1,
                Stmt::Switch { .. } => stats.switches += 1,
                Stmt::Assign { .. }
                | Stmt::Call { .. }
                | Stmt::Intrinsic { .. }
                | Stmt::Expr(_)
                | Stmt::Label(_)
                | Stmt::Return(_)
                | Stmt::Trap(_)
                | Stmt::Unreachable
                | Stmt::Escape { .. }
                | Stmt::Try { .. }
                | Stmt::VaStart { .. } => {}
            }
            let breakable = stmt.is_loop() || matches!(stmt, Stmt::Switch { .. });
            if breakable {
                around.push((id, stmt.is_loop()));
            }
            for inner in stmt.blocks() {
                walk(function, inner, around, stats);
            }
            if breakable {
                around.pop();
            }
        }
    }
    walk(function, &function.body, &mut Vec::new(), stats);
}

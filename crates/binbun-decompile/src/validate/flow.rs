//! The control flow of an L2 function equals its L1's CFG.
//!
//! L2's graph ([`Graph`]) gives, by the `Origin::Block` of its
//! statements and decisions, where control enters each L1 block's code and
//! where it goes from there ([`Graph::flow`]: through the block's code and
//! at most one decision of its own, `&&` and `||` split into one decision
//! per block as C evaluates them). Over the blocks reached from the start:
//! the start is L1's entry, the blocks are L1's blocks reached from it,
//! and each entry into a block goes where L1's block goes (L1 blocks,
//! "exit" for a return, a leave, a trap, a stop, and the unknown targets
//! of a computed jump): to each of its successors, and nowhere else. A
//! block may be entered at more than one place (a loop's code entered at
//! its top and after its decision; an exit copied at each `goto` to it,
//! [`crate::structure::Exits`]): each entry is checked against all of the
//! block's successors, so L2's entries unfold L1's CFG, every path of one
//! a path of the other.
//!
//! One contraction, on L1's side only, per entry: a block that ends in a
//! jump and has no node in L2 where control goes from an entry (no
//! statement or decision stands for it there: its code all folded away or
//! none, and no copies on its edge) is replaced, as a successor, by its
//! jump's target (a loop of such blocks by "spin", as L2 has a loop of
//! joins alone): an entry may go to the block or, past it, to where it
//! jumps. This cannot hide a wrong edge: such a block does nothing but go
//! to its one target, so L1 going through it and L2 going straight to the
//! target are the same flow (what its code computes is the differential
//! check's); a block ending otherwise (a branch, a return…) must be in
//! L2; and an edge of L2 to anything but the block or the target is still
//! L1's or not. A block with a node in one copy of an exit may have none
//! in another, where simplification folded its code into its neighbours'.
//! Likewise a block that ends in a branch both of whose ways go, through
//! such blocks alone, to one same block, and has no node in L2 where
//! control goes from an entry (the `if` had nothing in either arm, and
//! structuring dropped it: [`crate::structure`]; or, in one copy of a
//! region, its arms became the same code and `common-arms` moved it out
//! of them): it too does nothing but go to that one place, whichever way
//! its condition says. Such a branch L2 has a node of elsewhere is a way
//! an entry may go, or past it, that place.
//!
//! Exceptions: an invoke goes to its normal and its unwind targets; one
//! whose call resumes unwinding ([`Exceptions::resume`], which never
//! returns) only to its unwind target, as L2's graph has it. A block a
//! `Try`'s dispatch absorbed ([`Graph::absorbed`]: a landing pad's
//! selector test, which L2 says as the choice among the handlers) has no
//! node in L2 and is contracted through all its targets: this cannot hide
//! a wrong edge either, since the dispatch must then go to each of them.
//! An absorbed block whose call resumes unwinding (which the language
//! does implicitly) is contracted to where the exception goes: its unwind
//! target, else the exit.
//! So is a block L2 keeps (other code reaches it) that a dispatch's
//! decision leads to and that does nothing but resume unwinding: the
//! compiler shared the pad's resume with a cleanup's, and the dispatch
//! going there is the exception propagating.
//!
//! `va_start` ([`Stmt::VaStart`](binbun_ast::ir::Stmt::VaStart)) absorbs
//! the prologue's spill of the vector argument registers: the branch on
//! the caller's count of them and the blocks of the spill, contracted
//! through all their targets as a dispatch's are, but for the blocks
//! that trap on a misaligned save area (lowering proves the ABI's stack
//! alignment rules them out), which are contracted to nothing.
//!
//! Which way a decision goes (`then` or `else`) is not compared: a
//! condition may be negated by structuring; the differential check
//! catches a swapped branch.
//!
//! A joined test ([`Graph::joined`](super::graph::Graph::joined): one
//! `if` standing for several blocks that test the same thing, a test the
//! compiler duplicated into each path to it) is each of its blocks in
//! turn, as the path into it says:
//!
//! - Each entry into it from another block's code (or a decision) goes
//!   to some of its blocks in L1: it enters it as each of them that a
//!   successor of the entry's block no other node the entry goes to
//!   stands for reaches, else as each of them a successor reaches (an
//!   entry whose block goes to none of them is refused). Every block so
//!   entered goes on as the test does (below), so whichever of them a
//!   path through the entry is in L1, the test's ways are its. A way of a
//!   joined test into another (a test the compiler duplicated after
//!   one) enters it, for each block, as the one block of it that block's
//!   way goes to in L1 (none or several is refused), and that one is
//!   checked too. The code of one of its blocks running into it is that
//!   block's own decision.
//! - Every block so entered branches, and its ways, contracted as above,
//!   are the test's ways **in order**: where it goes if its condition
//!   holds, then if not; crossed for a block the statement's provenance
//!   records as standing for it crossed
//!   ([`Provenance::crossed`](binbun_ast::ir::Provenance::crossed): it
//!   decides the complement, so its `then` is the test's `else`). All of
//!   the blocks so mapped go one way round (the test's condition, or all
//!   of them its negation, as structuring may negate the `if`); a block
//!   whose two targets are the other way round from what its record says
//!   is refused, since one condition cannot be both.
//! - The code on each way is the same for every block: the blocks L2 has
//!   no node of that a way passes on its way (contracted) and that do
//!   something are the same blocks for each. A passed block does nothing
//!   when every instruction of it computes a value alone (no load,
//!   store, call, system call, intrinsic or landing) and none of those
//!   values is used anywhere else (no other block's instruction, no
//!   decision, no argument passed on, no exit state): the no-assumption C's
//!   check that a constant jump target is canonical, its trap branch
//!   folded, which each duplicated path has a copy of; a block with no
//!   instructions. A block that loads, stores, calls, or decides on a
//!   value (a branch L2 has no node of whose ways meet) does something.
//!   The values each block passes its target (block arguments) are not
//!   compared: one block's are not another's, and whether L2's copies on
//!   the shared way are each block's is the differential check's.
//!
//!   Or the ways do the same, each passing blocks of its own (the
//!   compiler copied the code with the test, a spill on each path): each
//!   block either way passes ends in a jump (no decision), and both come
//!   to one block L2 has a node of; their instructions compute values, or load
//!   and store slots of the stack ([`Stack::offset`]: one address on
//!   every path, the stack pointer's entry value plus a constant), one
//!   memory threaded through them (no call, system call, intrinsic,
//!   landing, atomic access or other address); their stores that change
//!   memory are the same, in order: each of one slot, as many bytes, of
//!   the same value. A store changes nothing when it writes back what a
//!   load of the slot, whole, read from a memory it comes from through
//!   stores to other bytes of the stack alone (a reload stored again on
//!   one path: no other writer can come between). What each way hands
//!   the block it comes to is the same too where the way computes it.
//!   Two values are the same when they are one value from before both
//!   ways; values from before each that the ways hand their block in the
//!   same places and no other (what those places hold: the way's code
//!   reads the same register or slot, whatever it holds on each path, as
//!   the block arguments above); one constant; the same operation on the same
//!   values; loads of one slot, as many bytes, after the same stores
//!   (from the memory at each way's start: the slot as it is there). So
//!   the ways write the same slots with the same values in the same
//!   order, and nothing else of memory: no store is lost or reordered on
//!   one path by the one way L2 has for all, whatever the differential
//!   reaches (it stops at a function's first call). Anything else is
//!   refused.
//!
//! This proves that every path of L2 through the test is a path of L1
//! through the block it stands for there, with that block's targets in
//! the order its record says. It does not prove the blocks test the same
//! thing, nor that a crossed block tests the complement: which value a
//! decision tests is not control flow, and the test's one condition is
//! each block's (or its complement, crossed) only if the differential
//! check, running paths through each, finds no difference.
//!
//! A computed jump read back from its table as a switch whose cases are
//! every value it is reached with
//! ([`Switch::exhaustive`](binbun_ssa::jump::Switch::exhaustive)) has no
//! unknown target: it goes to its targets, and to the exit only if L2
//! says so (a default that cannot run, `Unreachable`), not where L2's
//! default is one of its targets.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};

use binbun_ast::ir::Function as Ast;
use binbun_ssa::graph;
use binbun_ssa::ir::{
    BlockId, Definition, Function, Inst, InstId, Op, Target, Terminator, Type, Value,
};
use binbun_ssa::jump::Switches;
use binbun_ssa::stack::Stack;

use super::Mismatch;
use super::graph::{Flow, Graph, Joined, NodeId, Region, Successor, Way};
use crate::itanium::Exceptions;

/// Checks that `l2`'s control flow is `l1`'s CFG, block by block, through
/// the blocks of its provenance; `exceptions` say which calls resume
/// unwinding, `switches` which computed jumps have no unknown target,
/// `stack` which addresses are slots of the stack (the code on a joined
/// test's ways compared by the slots it stores to).
///
/// # Errors
///
/// The first difference: L2's graph cannot be built, the start differs,
/// the blocks reached differ, or a block's successors differ.
pub fn structure(
    l1: &Function,
    l2: &Ast,
    exceptions: &Exceptions,
    switches: &Switches,
    stack: &Stack,
) -> Result<(), Mismatch> {
    let fail = |message| Mismatch {
        block: None,
        message,
    };
    let graph = Graph::of(l2, exceptions).map_err(fail)?;
    let flow = graph.flow().map_err(fail)?;
    let present = graph.blocks();
    let cfg = L1 {
        function: l1,
        present: &present,
        absorbed: &graph.absorbed,
        exceptions,
        switches,
        stack,
        meets: RefCell::new(BTreeMap::new()),
        predecessors: OnceCell::new(),
    };
    let start = cfg.contract(BlockId(0))?;
    let [start] = &start[..] else {
        return Err(fail("L1's start is not one block".to_string()));
    };
    if !start.contains(&flow.start) {
        return Err(fail(format!(
            "L2 starts at {} where L1 starts at {}",
            describe(flow.start),
            describe_any(start)
        )));
    }
    let expected = cfg.successors(start)?;
    // The blocks each joined test is entered as.
    let mut entered: BTreeMap<NodeId, BTreeSet<BlockId>> = BTreeMap::new();
    let mut found: BTreeSet<BlockId> = BTreeSet::new();
    for region in &flow.regions {
        // A joined test entered alone: as each block it is entered as.
        if region.decision == Some(region.entry) {
            continue;
        }
        let Some(own) = expected.get(&region.block) else {
            return Err(Mismatch {
                block: Some(region.block),
                message: "reached in L2, not in L1".to_string(),
            });
        };
        found.insert(region.block);
        let successors = enter(&flow, region, own, &mut entered)?;
        if let Some(extra) = successors.iter().find(|&successor| {
            let allowed = own.iter().any(|ways| ways.contains(successor))
                || (*successor == Successor::Exit && exhaustive(switches, region.block));
            !allowed
        }) {
            return Err(Mismatch {
                block: Some(region.block),
                message: format!("L2 goes to {} where L1 does not", describe(*extra)),
            });
        }
        if let Some(missing) = own
            .iter()
            .find(|ways| ways.is_disjoint(&successors) && ways.is_disjoint(&region.optional))
        {
            return Err(Mismatch {
                block: Some(region.block),
                message: format!(
                    "L1 goes to {} where L2 does not from node {}",
                    describe_any(missing),
                    region.entry.0
                ),
            });
        }
    }
    // Each joined test as the blocks it is entered as, again where a way
    // of another enters it as more.
    let mut checked: BTreeMap<NodeId, BTreeSet<BlockId>> = BTreeMap::new();
    let mut work: Vec<NodeId> = entered.keys().copied().collect();
    while let Some(node) = work.pop() {
        let (Some(joined), Some(blocks)) = (flow.joined.get(&node), entered.get(&node)) else {
            continue;
        };
        if checked.get(&node) == Some(blocks) {
            continue;
        }
        checked.insert(node, blocks.clone());
        found.extend(blocks);
        for (into, block) in cfg.joined(&flow.joined, joined, blocks)? {
            if entered.entry(into).or_default().insert(block) {
                work.push(into);
            }
        }
    }
    if let Some(block) = expected.keys().find(|block| !found.contains(block)) {
        return Err(Mismatch {
            block: Some(*block),
            message: "reached in L1, not in L2".to_string(),
        });
    }
    Ok(())
}

fn describe(successor: Successor) -> String {
    match successor {
        Successor::Block(block) => format!("block {}", block.0),
        Successor::Exit => "the exit".to_string(),
        Successor::Spin => "a loop of no block".to_string(),
    }
}

/// Where a joined test's `way` goes.
fn describe_way(way: Way) -> String {
    match way {
        Way::To(successor) => describe(successor),
        Way::Joined(node) => format!("the joined test {}", node.0),
    }
}

/// Whether L1 going to `ways` (one successor's) goes where a joined
/// test's `way` does; into another joined test (of `tests`), to exactly
/// one of its blocks, added to `entries` with the test.
fn reaches(
    tests: &BTreeMap<NodeId, Joined>,
    ways: &BTreeSet<Successor>,
    way: Way,
    entries: &mut Vec<(NodeId, BlockId)>,
) -> bool {
    match way {
        Way::To(successor) => ways.contains(&successor),
        Way::Joined(node) => {
            let Some(into) = tests.get(&node) else {
                return false;
            };
            let mut members = into
                .blocks
                .iter()
                .filter(|&&member| ways.contains(&Successor::Block(member)));
            match (members.next(), members.next()) {
                (Some(&member), None) => {
                    entries.push((node, member));
                    true
                }
                (None, _) | (Some(_), Some(_)) => false,
            }
        }
    }
}

/// `region`'s successors (its block's successors in L1 are `own`), each
/// joined test it goes to ([`Region::joined`]) as the one block of it L1
/// goes to; the blocks each joined test is so entered as, and the one its
/// own block's code runs into it as, added to `entered`.
///
/// # Errors
///
/// L1 goes to none of a joined test's blocks, or to more than one.
fn enter(
    flow: &Flow,
    region: &Region,
    own: &[BTreeSet<Successor>],
    entered: &mut BTreeMap<NodeId, BTreeSet<BlockId>>,
) -> Result<BTreeSet<Successor>, Mismatch> {
    let mut successors = region.successors.clone();
    for node in &region.joined {
        let blocks = flow
            .joined
            .get(node)
            .map_or(&[][..], |joined| joined.blocks.as_slice());
        // The blocks of the test L1's successors (`own`, those of them
        // no other successor of the region stands for if `open`) go to.
        let reached = |open: bool| -> Vec<BlockId> {
            blocks
                .iter()
                .copied()
                .filter(|&block| {
                    own.iter().any(|ways| {
                        ways.contains(&Successor::Block(block))
                            && !(open && ways.iter().any(|way| region.successors.contains(way)))
                    })
                })
                .collect()
        };
        let open = reached(true);
        let chosen = if open.is_empty() {
            reached(false)
        } else {
            open
        };
        if chosen.is_empty() {
            return Err(Mismatch {
                block: Some(region.block),
                message: format!(
                    "L2 goes to the test of blocks {} where L1 goes to none of them",
                    list(blocks)
                ),
            });
        }
        for block in chosen {
            successors.insert(Successor::Block(block));
            entered.entry(*node).or_default().insert(block);
        }
    }
    if let Some(node) = region.decision {
        entered.entry(node).or_default().insert(region.block);
    }
    Ok(successors)
}

/// `blocks`' numbers, `, `-separated.
fn list(blocks: &[BlockId]) -> String {
    let numbers: Vec<String> = blocks.iter().map(|block| block.0.to_string()).collect();
    numbers.join(", ")
}

/// Whether `block` ends in a computed jump whose switch has every value it
/// is reached with among its cases.
fn exhaustive(switches: &Switches, block: BlockId) -> bool {
    switches.get(block).is_some_and(|switch| switch.exhaustive)
}

/// One of `ways`, which an entry may go to for one L1 successor.
fn describe_any(ways: &BTreeSet<Successor>) -> String {
    let mut text = String::new();
    for (index, &way) in ways.iter().enumerate() {
        if index > 0 {
            text.push_str(" or ");
        }
        text.push_str(&describe(way));
    }
    text
}

/// How many blocks that only jump [`L1::meet`] follows each way.
const MEET: usize = 64;

/// How many branches with no node in L2 [`L1::meet`] goes through, one
/// inside the other.
const NESTED: usize = 4;

/// How many memories [`L1::rewrites`] goes back through.
const REWRITES: usize = 64;

/// How many pairs of values [`L1::alike`] compares.
const SAME: usize = 1024;

/// The code on one way of a block a joined test stands for
/// ([`L1::code_on`]).
struct Code<'t> {
    /// The way's edge, out of the block.
    edge: &'t Target,
    /// The blocks it passes, in order.
    passed: Vec<BlockId>,
    /// Whether it comes to a block L2 has a node of (past the last of
    /// `passed`), not stopped short.
    arrives: bool,
    /// Those of `passed` that do something ([`L1::inert`]).
    doing: Vec<BlockId>,
}

/// A way's code as [`L1::alike`] compares it ([`L1::course`]).
struct Course<'t> {
    /// Each passed block's place in the way.
    at: BTreeMap<BlockId, usize>,
    /// The jump into each passed block, in order, then into the block it
    /// comes to.
    into: Vec<&'t Target>,
    /// The instructions of the passed blocks.
    insts: BTreeSet<InstId>,
    /// The memory its first access takes: the memory at its start.
    entry: Option<Value>,
    /// Its stores that change memory, in order: each slot's offset and
    /// bytes, and the value stored.
    stores: Vec<(i64, u16, Value)>,
    /// How many of those each memory one of its stores leaves comes after.
    after: BTreeMap<Value, usize>,
    /// The places among the arguments of its jump into the block it
    /// comes to of each value from before it that it hands on there.
    places: BTreeMap<Value, Vec<usize>>,
}

impl Course<'_> {
    /// What `value` is on the way: a passed block's parameter is what
    /// the jump into it passes.
    fn resolve(&self, l1: &Function, mut value: Value) -> Value {
        for _ in 0..self.into.len() {
            let Some(Definition::Parameter { block, index }) =
                l1.value(value).map(|info| info.definition)
            else {
                break;
            };
            let argument = self
                .at
                .get(&block)
                .and_then(|&at| self.into.get(at))
                .and_then(|target| target.arguments.get(index as usize));
            match argument {
                Some(&argument) => value = argument,
                None => break,
            }
        }
        value
    }

    /// The instruction of a passed block `value` (resolved) is a result
    /// of, with its place among the results; `None` for a value from
    /// before the way.
    fn inner<'f>(&self, l1: &'f Function, value: Value) -> Option<(&'f Inst, u32)> {
        match l1.value(value)?.definition {
            Definition::Result { inst, index } if self.insts.contains(&inst) => {
                Some((l1.inst(inst)?, index))
            }
            Definition::Result { .. } | Definition::Parameter { .. } => None,
        }
    }

    /// How many of its stores the memory `value` (resolved) comes after:
    /// one a store leaves, or the memory at its start (none); `None` for
    /// another.
    fn memory(&self, l1: &Function, value: Value) -> Option<usize> {
        if let Some(&after) = self.after.get(&value) {
            return Some(after);
        }
        (self.inner(l1, value).is_none() && self.entry.is_none_or(|entry| entry == value))
            .then_some(0)
    }

    /// Takes an access of `memory`, the memory now being `current`: it
    /// must be that memory (the first access's, the memory at the start).
    fn access(&mut self, l1: &Function, memory: Value, current: &mut Option<Value>) -> Option<()> {
        let memory = self.resolve(l1, memory);
        if let Some(now) = *current {
            return (now == memory).then_some(());
        }
        self.entry = Some(memory);
        *current = Some(memory);
        Some(())
    }
}

/// `op` with each value it uses the same: its operation alone.
fn shape(op: &Op) -> Op {
    let mut shape = op.clone();
    shape.map_values(&mut |_| Value(0));
    shape
}

/// How many bytes `value` is, if a whole number.
fn bytes_of(l1: &Function, value: Value) -> Option<u16> {
    match l1.ty(value)? {
        Type::Bits(width) if width % 8 == 0 => Some(width / 8),
        Type::Bits(_) | Type::Memory => None,
    }
}

/// L1's CFG, the blocks L2 has no node of that only jump contracted.
struct L1<'a> {
    function: &'a Function,
    present: &'a BTreeSet<BlockId>,
    /// Blocks a `Try`'s dispatch stands for: contracted through all their
    /// targets.
    absorbed: &'a BTreeSet<BlockId>,
    exceptions: &'a Exceptions,
    switches: &'a Switches,
    /// Which addresses are slots of the stack.
    stack: &'a Stack,
    /// Where each branch's ways meet ([`Self::passes_on`]), once found.
    meets: RefCell<BTreeMap<BlockId, Option<BlockId>>>,
    /// Each block's predecessors, once asked for ([`Self::rewrites`]).
    predecessors: OnceCell<Vec<Vec<(BlockId, usize)>>>,
}

impl<'a> L1<'a> {
    /// Checks the blocks a joined test is entered as (`blocks`, of
    /// `joined`'s) against its ways, by the rules of
    /// [the module](self): each branches to them in order, all one way
    /// round, and the code on each way is the same. A way to another
    /// joined test (of `tests`) goes, for each block, to the one of its
    /// blocks L1 goes to: returned, each with the test, as an entry into
    /// it.
    #[allow(
        clippy::too_many_lines,
        reason = "each block's ways, then the code on them, in turn"
    )]
    fn joined(
        &self,
        tests: &BTreeMap<NodeId, Joined>,
        joined: &Joined,
        blocks: &BTreeSet<BlockId>,
    ) -> Result<Vec<(NodeId, BlockId)>, Mismatch> {
        let [then, otherwise] = joined.ways;
        // Whether the blocks go the test's way round (false) or the other
        // (true), as each allows.
        let mut rounds = BTreeSet::from([false, true]);
        // Each block's two targets, and the entries into other joined
        // tests its ways make each way round.
        let mut targets = Vec::new();
        let mut entries: [Vec<(NodeId, BlockId)>; 2] = [Vec::new(), Vec::new()];
        for &block in blocks {
            let Terminator::Branch {
                then: yes,
                otherwise: no,
                ..
            } = self.terminator(block)?
            else {
                return Err(Mismatch {
                    block: Some(block),
                    message: "a joined test stands for it, and it does not branch".to_string(),
                });
            };
            // A block standing crossed goes where its condition fails as
            // the test goes where its condition holds.
            let (yes, no) = if joined.crossed.contains(&block) {
                (no, yes)
            } else {
                (yes, no)
            };
            let ways = |target: BlockId| -> Result<BTreeSet<Successor>, Mismatch> {
                match &self.contract(target)?[..] {
                    [ways] => Ok(ways.clone()),
                    _ => Err(Mismatch {
                        block: Some(block),
                        message: format!("its way to block {} is no one block", target.0),
                    }),
                }
            };
            let (holds, fails) = (ways(yes.block)?, ways(no.block)?);
            let mut own = BTreeSet::new();
            for (round, [first, second]) in [(false, [then, otherwise]), (true, [otherwise, then])]
            {
                let mut found = Vec::new();
                if reaches(tests, &holds, first, &mut found)
                    && reaches(tests, &fails, second, &mut found)
                {
                    own.insert(round);
                    if let Some(slot) = entries.get_mut(usize::from(round)) {
                        slot.extend(found);
                    }
                }
            }
            if own.is_empty() {
                return Err(Mismatch {
                    block: Some(block),
                    message: format!(
                        "its joined test goes to {} and {} where L1 goes to {} and {}",
                        describe_way(then),
                        describe_way(otherwise),
                        describe_any(&holds),
                        describe_any(&fails)
                    ),
                });
            }
            rounds.retain(|round| own.contains(round));
            if rounds.is_empty() {
                return Err(Mismatch {
                    block: Some(block),
                    message: format!(
                        "goes the other way round from the other blocks of its joined test ({})",
                        list(&joined.blocks)
                    ),
                });
            }
            targets.push((block, yes, no));
        }
        // The code on each of the test's ways, for each block, as each
        // way round allows: the same for all.
        let codes = |round: bool| -> Vec<(BlockId, [Code<'_>; 2])> {
            targets
                .iter()
                .map(|&(block, yes, no)| {
                    let (first, second) = if round { (no, yes) } else { (yes, no) };
                    (block, [self.code_on(first), self.code_on(second)])
                })
                .collect()
        };
        // The first block whose code is not the first block's, with the
        // blocks that do something one of them passes and the other not.
        let differing = |codes: &[(BlockId, [Code<'_>; 2])]| {
            let (_, model) = codes.first()?;
            let (block, code) = codes.iter().find(|(_, code)| {
                !code
                    .iter()
                    .zip(model)
                    .all(|(code, model)| code.doing == model.doing || self.alike(model, code))
            })?;
            let own: BTreeSet<BlockId> = code.iter().flat_map(|code| code.doing.clone()).collect();
            let other: BTreeSet<BlockId> =
                model.iter().flat_map(|code| code.doing.clone()).collect();
            let passed: Vec<BlockId> = own.symmetric_difference(&other).copied().collect();
            Some((*block, passed))
        };
        if let Some(&round) = rounds
            .iter()
            .find(|&&round| differing(&codes(round)).is_none())
        {
            let [straight, other] = entries;
            return Ok(if round { other } else { straight });
        }
        let round = rounds.first().copied().unwrap_or(false);
        let Some((block, passed)) = differing(&codes(round)) else {
            return Ok(Vec::new());
        };
        Err(Mismatch {
            block: Some(block),
            message: format!(
                "a way of its joined test passes block {} where another block's does not do the same",
                list(&passed)
            ),
        })
    }

    /// The code on `edge`: the blocks control going along it passes, in
    /// order, before it comes to one L2 has a node of: those that only
    /// pass it on ([`Self::passes_on`]), at most [`MEET`].
    fn code_on<'t>(&'t self, edge: &'t Target) -> Code<'t> {
        let mut passed = Vec::new();
        let mut arrives = false;
        let mut at = edge.block;
        for _ in 0..MEET {
            if self.present.contains(&at) {
                arrives = true;
                break;
            }
            if passed.contains(&at) {
                break;
            }
            let Some(own) = self.function.block(at) else {
                break;
            };
            passed.push(at);
            match self.passes_on(at, &own.terminator) {
                Some(next) => at = next,
                None => break,
            }
        }
        let doing = passed
            .iter()
            .copied()
            .filter(|&block| !self.inert(block))
            .collect();
        Code {
            edge,
            passed,
            arrives,
            doing,
        }
    }

    /// Whether ways `first` and `second` (of different blocks of a joined
    /// test) do the same, by the rules of [the module](self): each passes blocks
    /// that only jump, to one same block L2 has a node of, accessing
    /// memory only at slots of the stack; their stores that change memory
    /// are the same (slots, sizes and values, in order) and so are the
    /// values each hands that block that it computes.
    fn alike(&self, first: &Code<'_>, second: &Code<'_>) -> bool {
        let (Some(ours), Some(theirs)) = (self.course(first), self.course(second)) else {
            return false;
        };
        let (Some(to), Some(other)) = (ours.into.last(), theirs.into.last()) else {
            return false;
        };
        if to.block != other.block
            || to.arguments.len() != other.arguments.len()
            || ours.stores.len() != theirs.stores.len()
        {
            return false;
        }
        let l1 = self.function;
        let mut budget = SAME;
        let mut same =
            |one: Value, another: Value| self.same((&ours, one), (&theirs, another), &mut budget);
        ours.stores
            .iter()
            .zip(&theirs.stores)
            .all(|(&(slot, bytes, one), &(at, size, another))| {
                slot == at && bytes == size && same(one, another)
            })
            && to
                .arguments
                .iter()
                .zip(&other.arguments)
                .all(|(&one, &another)| {
                    // What each hands on from before it, as the block
                    // arguments of a block passing nothing, is not compared.
                    let (one, another) = (ours.resolve(l1, one), theirs.resolve(l1, another));
                    let handed = ours.inner(l1, one).is_none()
                        && theirs.inner(l1, another).is_none()
                        && l1.ty(one) != Some(Type::Memory);
                    handed || same(one, another)
                })
    }

    /// `code`'s [`Course`]: `None` unless it comes to a block L2 has a
    /// node of through blocks that only jump, whose instructions compute
    /// values or load and store slots of the stack (not atomically) from
    /// one memory on.
    fn course<'t>(&self, code: &Code<'t>) -> Option<Course<'t>>
    where
        'a: 't,
    {
        let l1 = self.function;
        if !code.arrives {
            return None;
        }
        let mut course = Course {
            at: BTreeMap::new(),
            into: vec![code.edge],
            insts: BTreeSet::new(),
            entry: None,
            stores: Vec::new(),
            after: BTreeMap::new(),
            places: BTreeMap::new(),
        };
        for (index, &block) in code.passed.iter().enumerate() {
            let own = l1.block(block)?;
            let Terminator::Jump(next) = &own.terminator else {
                return None;
            };
            course.at.insert(block, index);
            course.insts.extend(own.insts.iter().copied());
            course.into.push(next);
        }
        // The memory now.
        let mut current = None;
        for &block in &code.passed {
            for &id in &l1.block(block)?.insts {
                let inst = l1.inst(id)?;
                match inst.op {
                    Op::Const(_)
                    | Op::Undefined(..)
                    | Op::Unary(..)
                    | Op::Binary(..)
                    | Op::Flag(..)
                    | Op::Extract { .. }
                    | Op::Concat { .. }
                    | Op::Extend { .. }
                    | Op::Select { .. }
                    | Op::Lanes { .. }
                    | Op::Float { .. } => {}
                    Op::Load {
                        memory,
                        address,
                        atomic: None,
                        ..
                    } => {
                        self.stack.offset(address)?;
                        course.access(l1, memory, &mut current)?;
                    }
                    Op::Store {
                        memory,
                        address,
                        value,
                        atomic: None,
                    } => {
                        let slot = (self.stack.offset(address)?, bytes_of(l1, value)?);
                        course.access(l1, memory, &mut current)?;
                        if !self.rewrites(&course, memory, slot, value) {
                            course.stores.push((slot.0, slot.1, value));
                        }
                        let result = *inst.results.first()?;
                        course.after.insert(result, course.stores.len());
                        current = Some(result);
                    }
                    Op::Load { .. }
                    | Op::Store { .. }
                    | Op::Intrinsic { .. }
                    | Op::Call { .. }
                    | Op::SystemCall { .. }
                    | Op::Landing { .. } => return None,
                }
            }
        }
        let to = *course.into.last()?;
        for (place, &argument) in to.arguments.iter().enumerate() {
            let argument = course.resolve(l1, argument);
            if course.inner(l1, argument).is_none() {
                course.places.entry(argument).or_default().push(place);
            }
        }
        Some(course)
    }

    /// Whether the store of `value` into `slot` (its offset and bytes) of
    /// `memory`, on `course`, writes what the slot holds: `value` is a
    /// load of the slot, whole, from a memory `memory` comes from through
    /// stores to other bytes of the stack alone (back through blocks of
    /// one predecessor, the course's on the way): it changes nothing.
    fn rewrites(&self, course: &Course<'_>, memory: Value, slot: (i64, u16), value: Value) -> bool {
        let l1 = self.function;
        let (offset, size) = (slot.0, i64::from(slot.1));
        let value = course.resolve(l1, value);
        let Some(Definition::Result { inst, .. }) = l1.value(value).map(|info| info.definition)
        else {
            return false;
        };
        let Some(&Op::Load {
            memory: read,
            address,
            bytes,
            atomic: None,
        }) = l1.inst(inst).map(|inst| &inst.op)
        else {
            return false;
        };
        if self.stack.offset(address) != Some(offset) || bytes != slot.1 {
            return false;
        }
        let read = course.resolve(l1, read);
        let mut at = course.resolve(l1, memory);
        for _ in 0..REWRITES {
            if at == read {
                return true;
            }
            at = match l1.value(at).map(|info| info.definition) {
                Some(Definition::Result { inst, .. }) => {
                    let Some(&Op::Store {
                        memory,
                        address,
                        value,
                        atomic: None,
                    }) = l1.inst(inst).map(|inst| &inst.op)
                    else {
                        return false;
                    };
                    let (Some(other), Some(width)) =
                        (self.stack.offset(address), bytes_of(l1, value))
                    else {
                        return false;
                    };
                    let width = i64::from(width);
                    if other.saturating_add(width) > offset && offset.saturating_add(size) > other {
                        return false;
                    }
                    course.resolve(l1, memory)
                }
                Some(Definition::Parameter { block, index }) => {
                    let predecessors = self.predecessors.get_or_init(|| graph::predecessors(l1));
                    let Some(&[(from, edge)]) =
                        predecessors.get(block.0 as usize).map(Vec::as_slice)
                    else {
                        return false;
                    };
                    let argument = l1
                        .block(from)
                        .and_then(|own| own.terminator.targets().nth(edge))
                        .and_then(|target| target.arguments.get(index as usize));
                    match argument {
                        Some(&argument) => argument,
                        None => return false,
                    }
                }
                None => return false,
            };
        }
        false
    }

    /// Whether `one` on course `ours` and `another` on course `theirs`
    /// are the same value: one value from before both; values from before each that
    /// the ways hand their block in the same places (each in no other:
    /// what those places hold, on either); the same operation (but
    /// a memory access) on the same values; loads of one slot, as many
    /// bytes, after the same stores; memory after as many of them. At
    /// most `budget` pairs looked at.
    fn same(
        &self,
        (ours, one): (&Course<'_>, Value),
        (theirs, another): (&Course<'_>, Value),
        budget: &mut usize,
    ) -> bool {
        let Some(left) = budget.checked_sub(1) else {
            return false;
        };
        *budget = left;
        let l1 = self.function;
        let (one, another) = (ours.resolve(l1, one), theirs.resolve(l1, another));
        let ty = l1.ty(one);
        if ty.is_none() || ty != l1.ty(another) {
            return false;
        }
        if ty == Some(Type::Memory) {
            let after = ours.memory(l1, one);
            return after.is_some() && after == theirs.memory(l1, another);
        }
        match (ours.inner(l1, one), theirs.inner(l1, another)) {
            (None, None) => {
                one == another
                    || ours
                        .places
                        .get(&one)
                        .is_some_and(|places| theirs.places.get(&another) == Some(places))
            }
            (Some((inst, result)), Some((other, other_result))) => {
                if result != other_result {
                    return false;
                }
                match (&inst.op, &other.op) {
                    (
                        &Op::Load {
                            memory,
                            address,
                            bytes,
                            ..
                        },
                        &Op::Load {
                            memory: other_memory,
                            address: other_address,
                            bytes: other_bytes,
                            ..
                        },
                    ) => {
                        let slot = self.stack.offset(address);
                        let after = ours.memory(l1, ours.resolve(l1, memory));
                        bytes == other_bytes
                            && slot.is_some()
                            && slot == self.stack.offset(other_address)
                            && after.is_some()
                            && after == theirs.memory(l1, theirs.resolve(l1, other_memory))
                    }
                    (
                        Op::Const(_)
                        | Op::Undefined(..)
                        | Op::Unary(..)
                        | Op::Binary(..)
                        | Op::Flag(..)
                        | Op::Extract { .. }
                        | Op::Concat { .. }
                        | Op::Extend { .. }
                        | Op::Select { .. }
                        | Op::Lanes { .. }
                        | Op::Float { .. },
                        _,
                    ) => {
                        let (operands, others) = (inst.op.operands(), other.op.operands());
                        shape(&inst.op) == shape(&other.op)
                            && operands.len() == others.len()
                            && operands
                                .iter()
                                .zip(others.iter())
                                .all(|(&operand, &other)| {
                                    self.same((ours, operand), (theirs, other), budget)
                                })
                    }
                    (
                        Op::Load { .. }
                        | Op::Store { .. }
                        | Op::Intrinsic { .. }
                        | Op::Call { .. }
                        | Op::SystemCall { .. }
                        | Op::Landing { .. },
                        _,
                    ) => false,
                }
            }
            (Some(_), None) | (None, Some(_)) => false,
        }
    }

    /// Whether block `id` does nothing: every instruction of it computes a
    /// value alone (no load, store, call, system call, intrinsic or
    /// landing), and none of those values is used past its instructions:
    /// by no other block's instruction, no terminator (its own included:
    /// no decision on them, no argument passed on) and no exit state. What
    /// such a block computes reaches nothing, whichever way it is passed
    /// (the no-assumption C's check that a constant jump target is canonical,
    /// its trap branch folded; a block of no instructions).
    fn inert(&self, id: BlockId) -> bool {
        let l1 = self.function;
        let Some(block) = l1.block(id) else {
            return false;
        };
        let mut results = BTreeSet::new();
        for inst in block.insts.iter().filter_map(|&inst| l1.inst(inst)) {
            match inst.op {
                Op::Const(_)
                | Op::Undefined(..)
                | Op::Unary(..)
                | Op::Binary(..)
                | Op::Flag(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Select { .. }
                | Op::Lanes { .. }
                | Op::Float { .. } => results.extend(inst.results.iter().copied()),
                Op::Load { .. }
                | Op::Store { .. }
                | Op::Intrinsic { .. }
                | Op::Call { .. }
                | Op::SystemCall { .. }
                | Op::Landing { .. } => return false,
            }
        }
        if results.is_empty() {
            return true;
        }
        let own: BTreeSet<InstId> = block.insts.iter().copied().collect();
        let used_by_insts = (0..l1.insts.len()).any(|index| {
            let inst = InstId(u32::try_from(index).unwrap_or(u32::MAX));
            !own.contains(&inst)
                && l1.inst(inst).is_some_and(|inst| {
                    inst.op
                        .operands()
                        .iter()
                        .chain(inst.op.inputs())
                        .any(|value| results.contains(value))
                })
        });
        let used_by_terminators = l1.blocks.iter().any(|block| {
            let terminator = &block.terminator;
            terminator
                .operands()
                .chain(
                    terminator
                        .targets()
                        .flat_map(|target| target.arguments.iter().copied()),
                )
                .any(|value| results.contains(&value))
        });
        !used_by_insts && !used_by_terminators
    }

    fn terminator(&self, id: BlockId) -> Result<&Terminator, Mismatch> {
        self.function
            .block(id)
            .map(|block| &block.terminator)
            .ok_or_else(|| Mismatch {
                block: Some(id),
                message: "not in L1".to_string(),
            })
    }

    /// Where control going to `block` really goes: past the blocks that
    /// only jump and that L2 has no node of, and through every target of
    /// those a dispatch absorbed. One set per place it goes, of the ways
    /// an entry into L2 may go there: a block that only jumps and has a
    /// node, or past it (where that entry has none) its target.
    #[allow(
        clippy::too_many_lines,
        reason = "one walk with each terminator's case in turn"
    )]
    fn contract(&self, block: BlockId) -> Result<Vec<BTreeSet<Successor>>, Mismatch> {
        let mut found = Vec::new();
        // The absorbed branches gone through (each once).
        let mut branches = BTreeSet::new();
        // Each start, and whether a dispatch's decision leads there.
        let mut work = vec![(block, false)];
        while let Some((start, decided)) = work.pop() {
            // A chain of blocks that only jump; `ways` holds those of it
            // L2 has a node of, where an entry may go instead of past them.
            let mut at = start;
            let mut passed = BTreeSet::new();
            let mut ways = BTreeSet::new();
            loop {
                let terminator = self.terminator(at)?;
                if !ways.is_empty() && passed.contains(&at) {
                    ways.insert(Successor::Spin);
                    break;
                }
                if self.present.contains(&at) {
                    match terminator {
                        // A resume the dispatch shares with other code:
                        // going there propagates the exception.
                        Terminator::Stop if ways.is_empty() && decided && self.only_resumes(at) => {
                            ways.insert(Successor::Exit);
                        }
                        Terminator::Invoke { unwind, .. }
                            if ways.is_empty() && decided && self.only_resumes(at) =>
                        {
                            work.push((unwind.block, false));
                        }
                        Terminator::Jump(target) => {
                            ways.insert(Successor::Block(at));
                            passed.insert(at);
                            at = target.block;
                            continue;
                        }
                        Terminator::Branch { .. } => {
                            ways.insert(Successor::Block(at));
                            if let Some(next) = self.passes_on(at, terminator)
                                && passed.insert(at)
                            {
                                at = next;
                                continue;
                            }
                        }
                        Terminator::Invoke { .. }
                        | Terminator::IndirectJump { .. }
                        | Terminator::Return { .. }
                        | Terminator::Leave { .. }
                        | Terminator::Trap(_)
                        | Terminator::Stop
                        | Terminator::Open => {
                            ways.insert(Successor::Block(at));
                        }
                    }
                    break;
                }
                if let Some(next) = self.passes_on(at, terminator) {
                    if !passed.insert(at) {
                        ways.insert(Successor::Spin);
                        break;
                    }
                    at = next;
                    continue;
                }
                match terminator {
                    // Past a block L2 has a node of, only a plain chain:
                    // an entry going past it goes to one block.
                    Terminator::Branch { .. }
                    | Terminator::Invoke { .. }
                    | Terminator::Stop
                    | Terminator::Trap(_)
                        if !ways.is_empty() && self.absorbed.contains(&at) =>
                    {
                        break;
                    }
                    Terminator::Branch { .. } if self.absorbed.contains(&at) => {
                        if branches.insert(at) {
                            work.extend(terminator.targets().map(|target| (target.block, true)));
                        }
                        break;
                    }
                    Terminator::Invoke { unwind, .. }
                        if self.absorbed.contains(&at) && self.resumes(at) =>
                    {
                        if branches.insert(at) {
                            work.push((unwind.block, false));
                        }
                        break;
                    }
                    Terminator::Stop if self.absorbed.contains(&at) && self.resumes(at) => {
                        ways.insert(Successor::Exit);
                        break;
                    }
                    Terminator::Trap(_) if self.absorbed.contains(&at) => break,
                    Terminator::Jump(_)
                    | Terminator::Branch { .. }
                    | Terminator::Invoke { .. }
                    | Terminator::IndirectJump { .. }
                    | Terminator::Return { .. }
                    | Terminator::Leave { .. }
                    | Terminator::Trap(_)
                    | Terminator::Stop
                    | Terminator::Open => {
                        ways.insert(Successor::Block(at));
                        break;
                    }
                }
            }
            if !ways.is_empty() {
                found.push(ways);
            }
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    /// Where block `at`, which L2 has no node of and which ends in
    /// `terminator`, sends control if it does nothing but pass it on: its
    /// jump's target; of a branch no dispatch absorbed, the block both
    /// its ways come to ([`Self::meet`]: a decision L2 may have dropped).
    fn passes_on(&self, at: BlockId, terminator: &Terminator) -> Option<BlockId> {
        match terminator {
            Terminator::Jump(target) => Some(target.block),
            Terminator::Branch {
                then, otherwise, ..
            } if !self.absorbed.contains(&at) => {
                if let Some(&found) = self.meets.borrow().get(&at) {
                    return found;
                }
                let found = self.meet(then.block, otherwise.block, NESTED);
                self.meets.borrow_mut().insert(at, found);
                found
            }
            Terminator::Branch { .. }
            | Terminator::Invoke { .. }
            | Terminator::IndirectJump { .. }
            | Terminator::Return { .. }
            | Terminator::Leave { .. }
            | Terminator::Trap(_)
            | Terminator::Stop
            | Terminator::Open => None,
        }
    }

    /// The first block control going to `a` and control going to `b`
    /// both come to through blocks that only jump (at most [`MEET`] each;
    /// one L2 has a node of elsewhere may have none on this way: an
    /// entry with code of one of them on one way only is no `if` with
    /// two empty arms) and branches no dispatch absorbed whose own ways
    /// meet (`if (a && b) {}` is two, `depth` deep at most; one L2 has a
    /// node of elsewhere may have none on this way, as a jump), if they
    /// do.
    fn meet(&self, a: BlockId, b: BlockId, depth: usize) -> Option<BlockId> {
        // Each chain in place: this runs for every branch the check
        // passes on.
        let chain = |start: BlockId| {
            let mut blocks = [start; MEET + 1];
            let mut length = 1;
            let mut at = start;
            for _ in 0..MEET {
                let next = match self.function.block(at).map(|block| &block.terminator) {
                    Some(Terminator::Jump(target)) => Some(target.block),
                    Some(Terminator::Branch {
                        then, otherwise, ..
                    }) if depth > 0 && !self.absorbed.contains(&at) => {
                        self.meet(then.block, otherwise.block, depth - 1)
                    }
                    Some(_) | None => None,
                };
                match next {
                    Some(next) if !blocks.get(..length).unwrap_or(&[]).contains(&next) => {
                        at = next;
                        if let Some(slot) = blocks.get_mut(length) {
                            *slot = at;
                            length += 1;
                        }
                    }
                    Some(_) | None => break,
                }
            }
            (blocks, length)
        };
        let (other, others) = chain(b);
        let (blocks, length) = chain(a);
        let other = other.get(..others).unwrap_or(&[]);
        blocks
            .get(..length)
            .unwrap_or(&[])
            .iter()
            .copied()
            .find(|block| other.contains(block))
    }

    /// Whether block `id`'s last call (what follows it computes the
    /// state after it) calls a function that resumes unwinding (it never
    /// returns).
    fn resumes(&self, id: BlockId) -> bool {
        self.last_call(id)
            .is_some_and(|target| self.resume_target(target))
    }

    /// Whether block `id`'s last call calls a function that never throws
    /// (a constant address of [`Exceptions::nothrow`]).
    fn never_throws(&self, id: BlockId) -> bool {
        self.last_call(id)
            .and_then(|target| self.constant(target))
            .is_some_and(|address| self.exceptions.nothrow.contains(&address))
    }

    /// Whether block `id` does nothing but resume unwinding: computes
    /// values (no memory access, no other call) for one call, which
    /// resumes.
    fn only_resumes(&self, id: BlockId) -> bool {
        let l1 = self.function;
        let Some(block) = l1.block(id) else {
            return false;
        };
        let mut calls = 0;
        for inst in block.insts.iter().filter_map(|&inst| l1.inst(inst)) {
            match inst.op {
                Op::Call { target, .. } if self.resume_target(target) => calls += 1,
                Op::Const(_)
                | Op::Undefined(..)
                | Op::Unary(..)
                | Op::Binary(..)
                | Op::Flag(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Select { .. }
                | Op::Lanes { .. }
                | Op::Float { .. } => {}
                Op::Call { .. }
                | Op::Load { .. }
                | Op::Store { .. }
                | Op::Intrinsic { .. }
                | Op::SystemCall { .. }
                | Op::Landing { .. } => return false,
            }
        }
        calls == 1
    }

    /// The target of block `id`'s last call, if it has one.
    fn last_call(&self, id: BlockId) -> Option<Value> {
        let l1 = self.function;
        l1.block(id)
            .into_iter()
            .flat_map(|block| block.insts.iter().rev())
            .filter_map(|&inst| l1.inst(inst))
            .find_map(|inst| match inst.op {
                Op::Call { target, .. } => Some(target),
                Op::Const(_)
                | Op::Undefined(..)
                | Op::Unary(..)
                | Op::Binary(..)
                | Op::Flag(..)
                | Op::Extract { .. }
                | Op::Concat { .. }
                | Op::Extend { .. }
                | Op::Select { .. }
                | Op::Lanes { .. }
                | Op::Float { .. }
                | Op::Load { .. }
                | Op::Store { .. }
                | Op::Intrinsic { .. }
                | Op::SystemCall { .. }
                | Op::Landing { .. } => None,
            })
    }

    /// Whether a call to `target` resumes unwinding: a constant address
    /// of [`Exceptions::resume`].
    fn resume_target(&self, target: Value) -> bool {
        self.constant(target)
            .is_some_and(|address| self.exceptions.resume.contains(&address))
    }

    /// The address `target` is, if a constant.
    fn constant(&self, target: Value) -> Option<u64> {
        let l1 = self.function;
        let inst = match l1.value(target)?.definition {
            Definition::Result { inst, .. } => l1.inst(inst)?,
            Definition::Parameter { .. } => return None,
        };
        let Op::Const(bits) = inst.op else {
            return None;
        };
        Some(bits.low_u64())
    }

    /// The successors of each block reached from `start` (any of its
    /// ways), as [`L1::contract`] gives them.
    fn successors(
        &self,
        start: &BTreeSet<Successor>,
    ) -> Result<BTreeMap<BlockId, Vec<BTreeSet<Successor>>>, Mismatch> {
        let mut successors = BTreeMap::new();
        let mut work: Vec<BlockId> = start
            .iter()
            .filter_map(|successor| match successor {
                Successor::Block(block) => Some(*block),
                Successor::Exit | Successor::Spin => None,
            })
            .collect();
        while let Some(id) = work.pop() {
            if successors.contains_key(&id) {
                continue;
            }
            let terminator = self.terminator(id)?;
            let mut own = Vec::new();
            for (index, target) in terminator.targets().enumerate() {
                // A call that resumes unwinding never returns.
                if index == 0 && matches!(terminator, Terminator::Invoke { .. }) && self.resumes(id)
                {
                    continue;
                }
                // A call of a function that never throws never unwinds
                // (an exception table's range may still cover it), as L2
                // has it ([`itanium::unwinds`](crate::itanium::unwinds)).
                if index == 1
                    && matches!(terminator, Terminator::Invoke { .. })
                    && self.never_throws(id)
                {
                    continue;
                }
                own.extend(self.contract(target.block)?);
            }
            match terminator {
                Terminator::IndirectJump { .. } if exhaustive(self.switches, id) => {}
                Terminator::IndirectJump { .. }
                | Terminator::Return { .. }
                | Terminator::Leave { .. }
                | Terminator::Trap(_)
                | Terminator::Stop => {
                    own.push(BTreeSet::from([Successor::Exit]));
                }
                Terminator::Jump(_) | Terminator::Branch { .. } | Terminator::Invoke { .. } => {}
                Terminator::Open => {
                    return Err(Mismatch {
                        block: Some(id),
                        message: "L1 block is not terminated".to_string(),
                    });
                }
            }
            work.extend(
                own.iter()
                    .flatten()
                    .filter_map(|successor| match successor {
                        Successor::Block(block) => Some(*block),
                        Successor::Exit | Successor::Spin => None,
                    }),
            );
            successors.insert(id, own);
        }
        Ok(successors)
    }
}

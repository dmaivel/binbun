//! The planner: where each block goes ([`Plan`]), which the emitter
//! ([`super::schemas`]) lays out. See the module documentation of
//! [`super`].

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use super::analysis::{Analysis, NONE, at, list, number, put};
use super::cfg::{Arm, Cfg, Term, To};
use super::{Budget, Refusal};

/// Where each block goes.
#[derive(Clone, Debug)]
pub(super) struct Plan {
    /// The edge (source, index in its terminator's edges) each block is
    /// placed at, if one.
    pub(super) inline: Vec<(u32, u32)>,
    /// The blocks placed after each block's terminator, in order.
    pub(super) after: Vec<Vec<u32>>,
    /// The loop each block heads ([`NONE`]: none).
    pub(super) heads: Vec<u32>,
    /// The blocks placed after each loop, in order.
    pub(super) after_loop: Vec<Vec<u32>>,
    /// Blocks placed in a switch arm that the arm before falls into.
    pub(super) falls_into: Vec<bool>,
    /// Blocks not reached from the entry, in order.
    pub(super) dead: Vec<u32>,
    /// How many blocks each block dominates (itself included).
    pub(super) size: Vec<u32>,
    /// Where control goes from the blocks each block dominates to blocks
    /// it does not ([`outside`]).
    pub(super) outside: Vec<u32>,
    /// Each block's first edge slot: edge `(source, index)` is slot
    /// `slots[source] + index`, the last entry the number of slots (for
    /// the emitter's check that it writes each edge once).
    #[cfg(debug_assertions)]
    pub(super) slots: Vec<u32>,
}

impl Plan {
    /// Places every block of `cfg`.
    pub(super) fn new(
        cfg: &Cfg,
        analysis: &Analysis,
        budget: &mut Budget,
    ) -> Result<Self, Refusal> {
        let count = cfg.nodes.len();
        // Each block's forward in-edges.
        let mut forward: Vec<Vec<(u32, u32)>> = vec![Vec::new(); count];
        for &node in analysis.order() {
            let Some(block) = cfg.node(node) else {
                continue;
            };
            for (index, edge) in block.term.edges().into_iter().enumerate() {
                if let To::Node(target) = edge.target
                    && analysis.position(node) < analysis.position(target)
                    && let Some(slot) = forward.get_mut(target as usize)
                {
                    slot.push((node, number(index)));
                }
            }
        }
        let mut plan = Self {
            inline: vec![(NONE, NONE); count],
            after: vec![Vec::new(); count],
            heads: vec![NONE; count],
            after_loop: vec![Vec::new(); analysis.loops.len()],
            falls_into: vec![false; count],
            dead: (0..number(count))
                .filter(|&node| analysis.position(node) == NONE)
                .collect(),
            size: vec![1; count],
            outside: outside(cfg, analysis),
            #[cfg(debug_assertions)]
            slots: cfg
                .nodes
                .iter()
                .map(|block| number(block.term.edges().len()))
                .chain([0])
                .scan(0, |next, edges| {
                    let first = *next;
                    *next += edges;
                    Some(first)
                })
                .collect(),
        };
        for &node in analysis.order().iter().rev() {
            let parent = analysis.idom(node);
            let own = at(&plan.size, node);
            if let Some(slot) = plan.size.get_mut(parent as usize) {
                *slot = slot.saturating_add(own);
            }
        }
        for (l, found) in analysis.loops.iter().enumerate() {
            put(&mut plan.heads, found.header, number(l));
        }
        // The blocks that leave each loop (the outermost they leave).
        let mut exits = vec![Vec::new(); analysis.loops.len()];
        for &node in analysis.order().iter().skip(1) {
            let into = forward.get(node as usize).map_or(&[][..], Vec::as_slice);
            // Code only exceptions enter (a landing pad): in the handler
            // of the first `Try` that unwinds to it; the others jump there.
            if let [first, ..] = into
                && into.iter().all(|&edge| handler_edge(cfg, edge))
            {
                if let Some(slot) = plan.inline.get_mut(node as usize) {
                    *slot = *first;
                }
                continue;
            }
            let anchor = if let [edge] = into {
                if let Some(slot) = plan.inline.get_mut(node as usize) {
                    *slot = *edge;
                }
                edge.0
            } else {
                analysis.idom(node)
            };
            match left(analysis, anchor, node, budget)? {
                Some(l) => {
                    if let Some(slot) = exits.get_mut(l as usize) {
                        slot.push(node);
                    }
                }
                None if into.len() > 1 => {
                    if let Some(slot) = plan.after.get_mut(anchor as usize) {
                        slot.push(node);
                    }
                }
                None => {}
            }
        }
        plan.exits(analysis, &forward, &exits);
        plan.fall_through(cfg, analysis, &forward);
        Ok(plan)
    }

    /// The slot of edge `(source, index)`.
    #[cfg(debug_assertions)]
    pub(super) fn slot(&self, (source, index): (u32, u32)) -> usize {
        at(&self.slots, source).saturating_add(index) as usize
    }

    /// Places the blocks that leave each loop. Its main exit: one whose
    /// code comes back to the rest of the function if any, then one on
    /// the header's or a latch's edge, then the one dominating the most
    /// blocks. A join goes after the loop, unless it is not the main exit,
    /// its code never comes back and its dominator is inside the loop (a
    /// local exit path): then after that dominator. A single exit stays at
    /// its edge, unless it is the main exit and no join follows the loop.
    fn exits(&mut self, analysis: &Analysis, forward: &[Vec<(u32, u32)>], exits: &[Vec<u32>]) {
        let outside = core::mem::take(&mut self.outside);
        let size = core::mem::take(&mut self.size);
        for (l, found) in analysis.loops.iter().enumerate() {
            let leaving = list(exits, number(l));
            // Whether a block's code goes on to the rest of the function
            // (not only out of it, or to another block leaving the loop).
            let escaping = |node: u32| {
                let only = at(&outside, node);
                only != NONE
                    && leaving
                        .binary_search_by_key(&analysis.position(only), |&other| {
                            analysis.position(other)
                        })
                        .is_err()
            };
            let main = leaving.iter().copied().max_by_key(|&node| {
                let tested = list_of(forward, node)
                    .iter()
                    .any(|edge| edge.0 == found.header || found.latches.contains(&edge.0));
                (
                    escaping(node),
                    tested,
                    at(&size, node),
                    analysis.position(node),
                )
            });
            let mut after = Vec::new();
            // Latest first: a join may lead to a later local one.
            let mut local = BTreeSet::new();
            for &node in leaving.iter().rev() {
                if list_of(forward, node).len() < 2 {
                    continue;
                }
                let anchor = analysis.idom(node);
                let only = at(&outside, node);
                let stays = (only == NONE && anchor != found.header)
                    || main == Some(only)
                    || local.contains(&only);
                if Some(node) != main && stays {
                    local.insert(node);
                    if let Some(slot) = self.after.get_mut(anchor as usize) {
                        slot.push(node);
                    }
                } else {
                    after.push(node);
                }
            }
            after.reverse();
            if after.is_empty()
                && let Some(main) = main
            {
                after.push(main);
                if let Some(slot) = self.inline.get_mut(main as usize) {
                    *slot = (NONE, NONE);
                }
            }
            if let Some(slot) = self.after_loop.get_mut(l) {
                *slot = after;
            }
        }
        for after in &mut self.after {
            after.sort_unstable_by_key(|&node| analysis.position(node));
        }
        self.outside = outside;
        self.size = size;
    }

    /// Places in its switch arm a join of the switch that the previous
    /// arm's block (placed in its arm) also reaches, and only it, unless
    /// it is the switch's immediate post-dominator or the target of a last
    /// default arm (then it is the code after the switch).
    fn fall_through(&mut self, cfg: &Cfg, analysis: &Analysis, forward: &[Vec<(u32, u32)>]) {
        for (switch, block) in cfg.nodes.iter().enumerate() {
            let switch = number(switch);
            let Term::Switch { cases, .. } = &block.term else {
                continue;
            };
            let follow = analysis.ipdom(switch);
            let mut previous: Option<u32> = None;
            let mut index = 0;
            for (position, case) in cases.iter().enumerate() {
                let Arm::Edge(edge) = &case.arm else {
                    previous = None;
                    continue;
                };
                let target = match edge.target {
                    To::Node(target) => target,
                    To::End | To::Next => NONE,
                };
                let into = list_of(forward, target);
                let last_default = case.default && position + 1 == cases.len();
                let placed = previous.is_some_and(|before| {
                    follow != Some(target)
                        && !last_default
                        && into.iter().filter(|edge| edge.0 == switch).count() == 1
                        && list(&self.after, switch).contains(&target)
                        && into
                            .iter()
                            .all(|edge| edge.0 == switch || analysis.dominates(before, edge.0))
                });
                if placed {
                    if let Some(after) = self.after.get_mut(switch as usize) {
                        after.retain(|&node| node != target);
                    }
                    if let Some(slot) = self.inline.get_mut(target as usize) {
                        *slot = (switch, index);
                    }
                    if let Some(slot) = self.falls_into.get_mut(target as usize) {
                        *slot = true;
                    }
                }
                let inline = self.inline.get(target as usize) == Some(&(switch, index));
                previous = inline.then_some(target);
                index += 1;
            }
        }
    }
}

fn list_of<T>(lists: &[Vec<T>], index: u32) -> &[T] {
    lists.get(index as usize).map_or(&[], Vec::as_slice)
}

/// Whether edge `(source, index)` is a `Try`'s handler edge.
pub(super) fn handler_edge(cfg: &Cfg, (source, index): (u32, u32)) -> bool {
    let Some(Term::Try { handlers, .. }) = cfg.node(source).map(|block| &block.term) else {
        return false;
    };
    let edges = handlers
        .iter()
        .filter(|arm| matches!(arm, Arm::Edge(_)))
        .count();
    (index as usize) < edges
}

/// Several blocks ([`outside`]).
const MANY: u32 = NONE - 1;

/// Where control goes from the blocks each block dominates to a block it
/// does not dominate: [`NONE`] (they only leave the function), the one
/// block, or [`MANY`]. Gathered bottom-up over the dominator tree.
fn outside(cfg: &Cfg, analysis: &Analysis) -> Vec<u32> {
    let count = cfg.nodes.len();
    let inside = |node: u32, target: u32| {
        let (enter, exit) = analysis.interval(node);
        let (at, _) = analysis.interval(target);
        enter <= at && at <= exit
    };
    // Up to two targets each (`[MANY, _]`: more).
    let add = |set: &mut [u32; 2], target: u32| {
        *set = match *set {
            [NONE, _] => [target, NONE],
            [first, _] if first == target || first == MANY => *set,
            [first, NONE] => [first, target],
            [_, second] if second == target => *set,
            [_, _] => [MANY, MANY],
        };
    };
    let mut out = vec![[NONE; 2]; count];
    for &node in analysis.order() {
        let Some(set) = out.get_mut(node as usize) else {
            continue;
        };
        for edge in cfg
            .node(node)
            .map_or_else(Vec::new, |block| block.term.edges())
        {
            if let To::Node(target) = edge.target
                && !inside(node, target)
            {
                add(set, target);
            }
        }
    }
    for &node in analysis.order().iter().rev() {
        let parent = analysis.idom(node);
        let own = out.get(node as usize).copied().unwrap_or([NONE; 2]);
        let Some(set) = out.get_mut(parent as usize) else {
            continue;
        };
        for target in own {
            if target == MANY || (target != NONE && !inside(parent, target)) {
                add(set, target);
            }
        }
    }
    out.into_iter()
        .map(|set| match set {
            [only, NONE] => only,
            [_, _] => MANY,
        })
        .collect()
}

/// The outermost loop around `anchor` that `node` is outside of (the
/// loops `node`'s code leaves), if any.
fn left(
    analysis: &Analysis,
    anchor: u32,
    node: u32,
    budget: &mut Budget,
) -> Result<Option<u32>, Refusal> {
    let mut l = at(&analysis.loop_of, anchor);
    let mut outermost = None;
    while let Some(found) = analysis.loop_at(l) {
        budget.charge(1)?;
        if analysis.in_loop(node, l) {
            break;
        }
        outermost = Some(l);
        l = found.parent.unwrap_or(NONE);
    }
    Ok(outermost)
}

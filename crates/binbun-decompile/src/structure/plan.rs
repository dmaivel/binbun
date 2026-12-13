//! The planner: where each block goes ([`Plan`]), which the emitter
//! ([`super::schemas`]) lays out. See the module documentation of
//! [`super`].

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use super::analysis::{Analysis, NONE, at, list, number, put};
use super::cfg::{Arm, Case, Cfg, Term, To};
use super::{Budget, Choices, Refusal};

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
    /// Each block's forward in-edges.
    forward: Vec<Vec<(u32, u32)>>,
    /// The switch whose statement holds each block outside any switch
    /// inside it, with the block its arm starts with (`(NONE, NONE)`:
    /// none).
    home: Vec<(u32, u32)>,
    /// The switch and the join after it whose code each block is, outside
    /// any switch inside that code (`(NONE, NONE)`: none).
    joined: Vec<(u32, u32)>,
    /// Each block's first edge slot: edge `(source, index)` is slot
    /// `slots[source] + index`, the last entry the number of slots (for
    /// the emitter's check that it writes each edge once).
    #[cfg(debug_assertions)]
    pub(super) slots: Vec<u32>,
    /// How many placements the choices by count ([`Choices`]) made
    /// otherwise than the rules before them.
    pub(super) chosen: usize,
}

impl Plan {
    /// Places every block of `cfg`, the choices by count `choices` says
    /// made so.
    pub(super) fn new(
        cfg: &Cfg,
        analysis: &Analysis,
        budget: &mut Budget,
        choices: Choices,
    ) -> Result<Self, Refusal> {
        let count = cfg.nodes.len();
        // Each block's forward in-edges.
        let mut forward: Vec<Vec<(u32, u32)>> = vec![Vec::new(); count];
        for &node in analysis.order() {
            let Some(block) = cfg.node(node) else {
                continue;
            };
            for (index, edge) in block.term.edges().enumerate() {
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
            forward: Vec::new(),
            home: vec![(NONE, NONE); count],
            joined: vec![(NONE, NONE); count],
            chosen: 0,
            #[cfg(debug_assertions)]
            slots: cfg
                .nodes
                .iter()
                .map(|block| number(block.term.edges().count()))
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
        plan.exits(analysis, &forward, &exits, choices.loop_follow);
        plan.fall_through(cfg, analysis, &forward);
        plan.forward = forward;
        plan.homes(cfg, analysis);
        Ok(plan)
    }

    /// Where each block stands among the switches ([`Self::home`],
    /// [`Self::joined`]), down the dominator tree.
    fn homes(&mut self, cfg: &Cfg, analysis: &Analysis) {
        let mut anchors = vec![NONE; cfg.nodes.len()];
        for (anchor, after) in self.after.iter().enumerate() {
            for &node in after {
                put(&mut anchors, node, number(anchor));
            }
        }
        for &node in analysis.order().iter().skip(1) {
            let parent = analysis.idom(node);
            let switch = cfg
                .node(parent)
                .is_some_and(|block| matches!(block.term, Term::Switch { .. }));
            let up = |table: &[(u32, u32)]| table.get(parent as usize).copied();
            let (home, joined) =
                if switch && self.inline.get(node as usize).map(|e| e.0) == Some(parent) {
                    ((parent, node), (NONE, NONE))
                } else if switch && at(&anchors, node) == parent {
                    (up(&self.home).unwrap_or((NONE, NONE)), (parent, node))
                } else {
                    (
                        up(&self.home).unwrap_or((NONE, NONE)),
                        up(&self.joined).unwrap_or((NONE, NONE)),
                    )
                };
            if let Some(slot) = self.home.get_mut(node as usize) {
                *slot = home;
            }
            if let Some(slot) = self.joined.get_mut(node as usize) {
                *slot = joined;
            }
        }
    }

    /// The joins placed after switch `node` (its `cases`) to lay in its
    /// arms instead, in order, each with the position of the case it
    /// follows; the code after the switch is block `falloff` (if a block)
    /// and the statements around it go on at blocks `exits`. Candidates
    /// for its follow, the block its `break` goes to: the joins placed
    /// after it (in its loop, every entry in that loop), in order, then
    /// `falloff`. Sinking the first *k* joins makes the next candidate
    /// the follow: each join goes after the arm (or the join sunk in it)
    /// most of its entries come from, the others `goto` it, and its edges
    /// to `exits` become `goto`s. The `goto`s of each *k* are counted
    /// over the edges to the candidates and to `exits` from the switch's
    /// arms and the joins' code (outside inner loops and switches); the
    /// fewest wins, ties to the smaller *k* (0: today's layout).
    pub(super) fn follow(
        &self,
        cfg: &Cfg,
        analysis: &Analysis,
        node: u32,
        cases: &[Case],
        falloff: Option<u32>,
        exits: &[u32],
    ) -> Vec<(u32, usize)> {
        let l = at(&analysis.loop_of, node);
        let after = list(&self.after, node);
        let joins: Vec<u32> = after
            .iter()
            .copied()
            .take_while(|&join| {
                at(&analysis.loop_of, join) == l
                    && !tail(cfg, analysis, l, join)
                    && list_of(&self.forward, join)
                        .iter()
                        .all(|&(from, _)| l == NONE || analysis.in_loop(from, l))
            })
            .take(JOINS)
            .collect();
        if joins.is_empty() {
            return Vec::new();
        }
        let mut candidates = joins.clone();
        // The code after the switch follows the last join only if all are
        // weighed.
        if joins.len() == after.len() {
            candidates.extend(falloff.filter(|block| !joins.contains(block)));
        }
        // Each edge index's case position (the unmatched edge's: none).
        let positions: Vec<Option<usize>> = cases
            .iter()
            .enumerate()
            .filter(|(_, case)| matches!(case.arm, Arm::Edge(_)))
            .map(|(position, _)| Some(position))
            .chain([None])
            .collect();
        // The edges that count: (from, to a candidate (its index) or an
        // exit).
        let mut edges = Vec::new();
        for (target, candidate) in candidates
            .iter()
            .enumerate()
            .map(|(i, &block)| (block, Some(i)))
            .chain(
                exits
                    .iter()
                    .filter(|exit| !candidates.contains(exit))
                    .map(|&exit| (exit, None)),
            )
        {
            if tail(cfg, analysis, l, target) {
                continue;
            }
            for &edge in list_of(&self.forward, target) {
                let source = self.source(analysis, (node, &positions, &joins), edge);
                if source != From::Other {
                    edges.push((source, candidate));
                }
            }
        }
        let sunk = self.sinks(cases, &joins, &edges);
        let mut best = (cost(0, &edges, &sunk), 0);
        for k in 1..=sunk.len() {
            let goto = cost(k, &edges, &sunk);
            if goto < best.0 {
                best = (goto, k);
            }
        }
        sunk.iter()
            .take(best.1)
            .map(|&(join, at, _)| (join, at))
            .collect()
    }

    /// Where edge `(source, index)` comes from, for switch `node` whose
    /// edges have case `positions` and whose weighed joins are `joins`.
    fn source(
        &self,
        analysis: &Analysis,
        (node, positions, joins): (u32, &[Option<usize>], &[u32]),
        (source, index): (u32, u32),
    ) -> From {
        let arm = |index: u32| From::Arm(positions.get(index as usize).copied().flatten());
        if source == node {
            return arm(index);
        }
        if at(&analysis.loop_of, source) != at(&analysis.loop_of, node) {
            return From::Other;
        }
        let (home, root) = self
            .home
            .get(source as usize)
            .copied()
            .unwrap_or((NONE, NONE));
        if home == node {
            return match self.inline.get(root as usize) {
                Some(&(switch, index)) if switch == node => arm(index),
                Some(_) | None => From::Other,
            };
        }
        let (switch, join) = self
            .joined
            .get(source as usize)
            .copied()
            .unwrap_or((NONE, NONE));
        match joins.iter().position(|&other| other == join) {
            Some(j) if switch == node => From::Join(j),
            Some(_) | None => From::Other,
        }
    }

    /// Where each of `joins` would be sunk, in order, as long as one can
    /// be: after the case (of `cases`) whose arm, or the join last sunk
    /// in it, most of its entries among `edges` come from (not an arm that
    /// falls into the next); with what it follows there.
    fn sinks(
        &self,
        cases: &[Case],
        joins: &[u32],
        edges: &[(From, Option<usize>)],
    ) -> Vec<(u32, usize, From)> {
        let open: Vec<usize> = cases
            .iter()
            .enumerate()
            .filter(|&(position, case)| {
                matches!(case.arm, Arm::Edge(_))
                    && !cases.get(position + 1).is_some_and(|next| match &next.arm {
                        Arm::Edge(edge) => match edge.target {
                            To::Node(target) => at_bool(&self.falls_into, target),
                            To::End | To::Next => false,
                        },
                        Arm::Stop(_) => false,
                    })
            })
            .map(|(position, _)| position)
            .collect();
        // What a join sunk after case `position` follows in its arm.
        let last = |sunk: &[(u32, usize, From)], position: usize| {
            sunk.iter()
                .rposition(|&(_, at, _)| at == position)
                .map_or(From::Arm(Some(position)), From::Join)
        };
        let mut sunk = Vec::new();
        for (j, &join) in joins.iter().enumerate() {
            let best = open.iter().copied().max_by_key(|&position| {
                let before = last(&sunk, position);
                let entries = edges
                    .iter()
                    .filter(|&&(source, to)| to == Some(j) && source == before)
                    .count();
                (entries, core::cmp::Reverse(position))
            });
            let Some(position) = best else {
                break;
            };
            let before = last(&sunk, position);
            sunk.push((join, position, before));
        }
        sunk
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
    /// By count (`by_count`, [`Choices::loop_follow`]), of the exits whose
    /// code goes on the main one is first that most edges from the loop's
    /// own blocks (where a `break` of it stands) go to.
    fn exits(
        &mut self,
        analysis: &Analysis,
        forward: &[Vec<(u32, u32)>],
        exits: &[Vec<u32>],
        by_count: bool,
    ) {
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
            // The edges to a block from the loop's own blocks: `break`s.
            let breaks = |node: u32| {
                list_of(forward, node)
                    .iter()
                    .filter(|edge| at(&analysis.loop_of, edge.0) == number(l))
                    .count()
            };
            let main_by = |counted: bool| {
                leaving.iter().copied().max_by_key(|&node| {
                    let tested = list_of(forward, node)
                        .iter()
                        .any(|edge| edge.0 == found.header || found.latches.contains(&edge.0));
                    let goes_on = escaping(node);
                    (
                        goes_on,
                        if counted && goes_on { breaks(node) } else { 0 },
                        tested,
                        at(&size, node),
                        analysis.position(node),
                    )
                })
            };
            let main = main_by(by_count);
            if by_count && main != main_by(false) {
                self.chosen += 1;
            }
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
            // By count: where every block leaving the loop is a stub at its
            // edge going on to one same block (or only leaving the
            // function), none follows the loop: its `break` goes where
            // control after it goes, and the stubs `break` too where that
            // is their block (the loop's follow is then the first block
            // after the loop that all its exits come to).
            let stubs = by_count && {
                let mut common = NONE;
                leaving.iter().all(|&node| {
                    let only = at(&outside, node);
                    let single = list_of(forward, node).len() < 2;
                    let agrees = only == NONE || common == NONE || common == only;
                    if only != NONE && only != MANY {
                        common = only;
                    }
                    single && only != MANY && agrees
                }) && common != NONE
            };
            if stubs {
                self.chosen += 1;
            }
            if after.is_empty()
                && !stubs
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
    /// default arm (then it is the code after the switch), or the switch's
    /// edge to it has copies: the arm writes them first, and what falls
    /// into it from the previous arm would run them too.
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
                        && edge.copies.is_empty()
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

fn at_bool(slice: &[bool], index: u32) -> bool {
    slice.get(index as usize).copied().unwrap_or(false)
}

/// Whether `block` ends the body of loop `l` (`NONE`: none): a latch, or
/// a test alone that leaves the loop or goes round. A `goto` to it is a
/// `continue` once refined: [`Plan::follow`] does not sink it, nor
/// count the edges to it.
fn tail(cfg: &Cfg, analysis: &Analysis, l: u32, block: u32) -> bool {
    let Some(found) = analysis.loop_at(l) else {
        return false;
    };
    let round = |target: &To| match through(cfg, found.header, *target) {
        To::Node(target) => target == found.header || found.latches.contains(&target),
        To::End | To::Next => false,
    };
    let leaves = |target: &To| match through(cfg, found.header, *target) {
        To::Node(target) => !analysis.in_loop(target, l),
        To::End | To::Next => true,
    };
    found.latches.contains(&block)
        || cfg.node(block).is_some_and(|tested| match &tested.term {
            Term::Branch {
                then: Arm::Edge(then),
                otherwise: Arm::Edge(otherwise),
                ..
            } => {
                tested.code.is_empty()
                    && ((round(&then.target) && leaves(&otherwise.target))
                        || (leaves(&then.target) && round(&otherwise.target)))
            }
            Term::Stop
            | Term::Jump(_)
            | Term::Branch { .. }
            | Term::Switch { .. }
            | Term::Try { .. } => false,
        })
}

/// Where an edge to `target` goes, through (a few) blocks of nothing but
/// a jump, up to `header`.
fn through(cfg: &Cfg, header: u32, target: To) -> To {
    let mut at = target;
    for _ in 0..4 {
        let To::Node(block) = at else {
            break;
        };
        if block == header {
            break;
        }
        match cfg.node(block) {
            Some(next) if next.code.is_empty() => match &next.term {
                Term::Jump(edge) if edge.copies.is_empty() => at = edge.target,
                Term::Stop
                | Term::Jump(_)
                | Term::Branch { .. }
                | Term::Switch { .. }
                | Term::Try { .. } => {
                    break;
                }
            },
            Some(_) | None => break,
        }
    }
    at
}

/// The `goto`s over `edges` ([`Plan::follow`]) with the first `k` joins
/// sunk as `sunk` says: one edge into a sunk join from what it follows
/// falls into it; an edge to the next candidate from inside the switch
/// is a `break`, and one from a join after it to the next is a
/// fall-through; an edge from a sunk join to an exit is a `goto`.
fn cost(k: usize, edges: &[(From, Option<usize>)], sunk: &[(u32, usize, From)]) -> usize {
    let mut credited = vec![false; sunk.len()];
    let mut total = 0;
    for &(source, to) in edges {
        let inside = match source {
            From::Arm(_) => true,
            From::Join(j) => j < k,
            From::Other => false,
        };
        total += match to {
            Some(i) if i < k => {
                let falls = sunk.get(i).is_some_and(|&(_, _, before)| before == source)
                    && credited.get(i) == Some(&false);
                if falls && let Some(slot) = credited.get_mut(i) {
                    *slot = true;
                }
                usize::from(!falls)
            }
            Some(i) if inside => usize::from(i != k),
            None if inside => usize::from(matches!(source, From::Join(_))),
            Some(i) => usize::from(!matches!(source, From::Join(j) if i == j + 1)),
            None => 0,
        };
    }
    total
}

/// The joins after a switch [`Plan::follow`] weighs at most.
const JOINS: usize = 8;

/// Where an edge [`Plan::follow`] counts comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    /// An arm's code (the case's position; none: the unmatched edge's).
    Arm(Option<usize>),
    /// A join's code (its index among the joins weighed).
    Join(usize),
    /// Code in a loop or switch inside, or outside the switch.
    Other,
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
            .into_iter()
            .flat_map(|block| block.term.edges())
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

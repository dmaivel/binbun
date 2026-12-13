//! Copies of small regions: a `goto` to a block that starts a small
//! acyclic region (the blocks reached from it, up to where its code
//! goes on) becomes a copy of the region where that leaves fewer
//! `goto`s. See the module documentation of [`super`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use binbun_ast::ir::{Expr, ExprId, Function, Place, Stmt, StmtId, VarId, VarKind};

use super::analysis::{Analysis, NONE, number};
use super::cfg::{Arm, Cfg, Edge, Node, Term, To};
use super::exits::{copy_block, copy_exprs};

/// The statements a copied region has at most: those that will remain
/// once simplified ([`Costs`]), its decisions included.
const STATEMENTS: usize = 16;

/// [`STATEMENTS`] for a region that only leaves the function (a tail:
/// its copy needs no jump after it).
const TAIL: usize = 24;

/// The blocks a copied region has at most, blocks with no code that only
/// jump aside.
const BLOCKS: usize = 32;

/// The blocks a copied region has at most, all told.
const ALL_BLOCKS: usize = 64;

/// The blocks outside a region its code goes on to at most.
const ENDS: usize = 2;

/// A block that may be copied onto an edge to it ([`regions`]), with the
/// blocks after it that are copied with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Join {
    /// The blocks copied, the block first.
    pub(super) nodes: Vec<u32>,
    /// The blocks outside the region its code goes on to (none: it only
    /// leaves the function).
    pub(super) ends: Vec<u32>,
    /// The statements that will remain in a copy ([`Costs`]).
    pub(super) size: usize,
}

impl Join {
    /// Whether a copy's way on is free where control after the `goto` it
    /// replaces goes on to `free` for nothing: it only leaves the
    /// function, or goes on only there.
    pub(super) fn free(&self, free: &[u32]) -> bool {
        self.ends.iter().all(|end| free.contains(end))
    }
}

/// The copied statements (that will remain) a function whose code has
/// `statements` (that will remain) may have at most: twice them, at
/// least 96.
pub(super) fn cap(statements: usize) -> usize {
    (statements * 2).max(96)
}

/// How many statements will remain of some code once simplified: the
/// reads of each variable in the whole function, against which an
/// assignment to a variable in no memory read only in that code counts
/// for nothing (propagation moves its value into its reads).
pub(super) struct Costs {
    /// By variable.
    reads: Vec<usize>,
    /// The assignments of each variable in the whole function.
    writes: Vec<usize>,
}

impl Costs {
    /// The reads of the statements of `cfg` (of `function`).
    pub(super) fn new(function: &Function, cfg: &Cfg) -> Self {
        let count = function.variables.len();
        let mut costs = Self {
            reads: vec![0; count],
            writes: vec![0; count],
        };
        let mut work = Vec::new();
        let mut both = |costs: &mut Self, id: StmtId| {
            each_read(function, id, &mut work, |var| add(&mut costs.reads, var));
            each_write(function, id, |var| add(&mut costs.writes, var));
        };
        for node in &cfg.nodes {
            for &id in &node.code {
                both(&mut costs, id);
            }
            for edge in node.term.edges() {
                for &id in &edge.copies {
                    both(&mut costs, id);
                }
            }
            match &node.term {
                Term::Branch {
                    stmt,
                    then,
                    otherwise,
                    ..
                } => {
                    for arm in [then, otherwise] {
                        if let Arm::Stop(block) = arm {
                            for &id in block {
                                both(&mut costs, id);
                            }
                        }
                    }
                    let mut work = Vec::new();
                    each_read(function, *stmt, &mut work, |var| add(&mut costs.reads, var));
                }
                &Term::Switch { stmt, .. } => {
                    let mut work = Vec::new();
                    each_read(function, stmt, &mut work, |var| add(&mut costs.reads, var));
                }
                &Term::Try { stmt, .. } => {
                    if let Some(Stmt::Try { body, .. }) = function.stmt(stmt) {
                        for &id in body {
                            both(&mut costs, id);
                        }
                    }
                }
                Term::Stop | Term::Jump(_) => {}
            }
        }
        costs
    }

    /// The reads of `var` in the whole function.
    fn reads(&self, var: VarId) -> usize {
        self.reads.get(var.0 as usize).copied().unwrap_or(0)
    }

    /// The assignments of `var` in the whole function.
    fn writes(&self, var: VarId) -> usize {
        self.writes.get(var.0 as usize).copied().unwrap_or(0)
    }

    /// The statements of `stmts` that will remain, `decisions` more.
    fn size(&self, function: &Function, stmts: &[StmtId], decisions: usize) -> usize {
        let mut inside = BTreeMap::new();
        for &id in stmts {
            count_reads(function, id, &mut inside);
        }
        let mut size = decisions;
        for &id in stmts {
            size += match function.stmt(id) {
                Some(&Stmt::Assign {
                    place: Place::Var(var),
                    ..
                }) if register(function, var) => {
                    let total = self.reads(var);
                    usize::from(total > inside.get(&var).copied().unwrap_or(0))
                }
                Some(Stmt::Label(_) | Stmt::Goto(_)) | None => 0,
                Some(_) => 1,
            };
        }
        size
    }

    /// The statements of the whole of `cfg` that will remain.
    pub(super) fn total(&self, function: &Function, cfg: &Cfg) -> usize {
        cfg.nodes
            .iter()
            .map(|node| {
                let (stmts, decisions) = contents(node);
                self.size(function, &stmts, decisions)
            })
            .sum()
    }
}

/// The statements of `node` (its code, those on its edges and in its
/// arms that stop) and its decisions.
fn contents(node: &Node) -> (Vec<StmtId>, usize) {
    let mut stmts = node.code.clone();
    for edge in node.term.edges() {
        stmts.extend_from_slice(&edge.copies);
    }
    let decisions = match &node.term {
        Term::Branch {
            then, otherwise, ..
        } => {
            for arm in [then, otherwise] {
                if let Arm::Stop(block) = arm {
                    stmts.extend_from_slice(block);
                }
            }
            1
        }
        Term::Switch { .. } | Term::Try { .. } => 1,
        Term::Stop | Term::Jump(_) => 0,
    };
    (stmts, decisions)
}

/// Whether every statement of `node` can be copied ([`copy_stmt`]) and
/// its terminator is a jump, an `if` or a stop.
fn copyable(function: &Function, node: &Node) -> bool {
    let simple = |id: &StmtId| {
        function.stmt(*id).is_some_and(|stmt| {
            matches!(
                stmt,
                Stmt::Assign { .. }
                    | Stmt::Call { .. }
                    | Stmt::Intrinsic { .. }
                    | Stmt::Expr(_)
                    | Stmt::Return(_)
                    | Stmt::Trap(_)
                    | Stmt::Unreachable
                    | Stmt::Escape { .. }
                    | Stmt::Goto(_)
            )
        })
    };
    let (stmts, _) = contents(node);
    matches!(node.term, Term::Stop | Term::Jump(_) | Term::Branch { .. })
        && stmts.iter().all(simple)
}

/// Which blocks of `cfg` (of `function`, analysed by `analysis`) a
/// region may have: no loop's header nor a block on an irreducible
/// edge, ending in a jump, an `if` or a stop, holding only statements
/// [`copy_stmt`] copies.
pub(super) fn simple(function: &Function, cfg: &Cfg, analysis: &Analysis) -> Vec<bool> {
    let count = cfg.nodes.len();
    let mut simple = vec![true; count];
    for found in &analysis.loops {
        if let Some(slot) = simple.get_mut(found.header as usize) {
            *slot = false;
        }
    }
    for &(from, to) in &analysis.irreducible {
        for node in [from, to] {
            if let Some(slot) = simple.get_mut(node as usize) {
                *slot = false;
            }
        }
    }
    for (slot, node) in simple.iter_mut().zip(&cfg.nodes) {
        *slot = *slot && copyable(function, node);
    }
    simple
}

/// The blocks from `node` of `cfg` (of `function`) on, through jumps, up
/// to the first block with more than one edge in, as a region, if they
/// can be copied ([`copyable`]) and are small enough ([`STATEMENTS`],
/// [`BLOCKS`]): the way from the block an irreducible edge goes to, to
/// where the cycle's other entry joins it, copied onto its other edges in
/// (node splitting: the cycle then has one entry).
pub(super) fn chain(function: &Function, cfg: &Cfg, costs: &Costs, node: u32) -> Option<Join> {
    if node == 0 {
        return None;
    }
    let mut into = vec![0usize; cfg.nodes.len()];
    for block in &cfg.nodes {
        for edge in block.term.edges() {
            if let To::Node(target) = edge.target
                && let Some(slot) = into.get_mut(target as usize)
            {
                *slot += 1;
            }
        }
    }
    let mut nodes = vec![node];
    let mut at = node;
    let ends = loop {
        let block = cfg.node(at)?;
        if !copyable(function, block) || nodes.len() > ALL_BLOCKS {
            return None;
        }
        let Term::Jump(Edge {
            target: To::Node(next),
            ..
        }) = &block.term
        else {
            let mut ends = Vec::new();
            for edge in block.term.edges() {
                if let To::Node(target) = edge.target
                    && !ends.contains(&target)
                {
                    ends.push(target);
                }
            }
            break ends;
        };
        let next = *next;
        if nodes.contains(&next) || into.get(next as usize).copied().unwrap_or(0) != 1 {
            break vec![next];
        }
        nodes.push(next);
        at = next;
    };
    let mut stmts = Vec::new();
    let mut decisions = 0;
    let mut blocks = 0;
    for &node in &nodes {
        let block = cfg.node(node)?;
        blocks += usize::from(!passing(block));
        let (own, decided) = contents(block);
        stmts.extend(own);
        decisions += decided;
    }
    let size = costs.size(function, &stmts, decisions);
    (size <= STATEMENTS && blocks <= BLOCKS).then_some(Join { nodes, ends, size })
}

/// The region `start` begins in `cfg` (of `function`, analysed by
/// `analysis`), if it is one: the blocks reached from it that `simple`
/// allows ([`simple`]: no loop's header, so none of a loop it is not
/// in), short of `stops`
/// (where the code after a `goto` to it goes on for free) or, with none,
/// its immediate post-dominator; without a cycle, at most [`BLOCKS`] of
/// them that do more than jump ([`ALL_BLOCKS`] in all) with at most
/// [`STATEMENTS`] statements that will remain
/// ([`Costs`]), going on to at most [`ENDS`] blocks outside it.
pub(super) fn region(
    (function, cfg, analysis): (&Function, &Cfg, &Analysis),
    (simple, costs): (&[bool], &Costs),
    start: u32,
    stops: &[u32],
) -> Option<Join> {
    if start == 0
        || analysis.position(start) == NONE
        || !simple.get(start as usize).copied().unwrap_or(false)
    {
        return None;
    }
    let end = if stops.is_empty() {
        analysis.ipdom(start)?
    } else {
        NONE
    };
    let mut nodes = vec![start];
    let mut blocks = 1;
    let mut ends = Vec::new();
    // A depth-first walk: 1 on its path (a cycle), 2 done.
    let mut state = vec![0u8; cfg.nodes.len()];
    if let Some(slot) = state.get_mut(start as usize) {
        *slot = 1;
    }
    let mut work: Vec<(u32, usize)> = vec![(start, 0)];
    while let Some(&mut (node, ref mut next)) = work.last_mut() {
        let target = cfg
            .node(node)?
            .term
            .edges()
            .filter_map(|edge| match edge.target {
                To::Node(target) => Some(target),
                To::End | To::Next => None,
            })
            .nth(*next);
        let Some(target) = target else {
            if let Some(slot) = state.get_mut(node as usize) {
                *slot = 2;
            }
            work.pop();
            continue;
        };
        *next += 1;
        if ends.contains(&target) {
            continue;
        }
        match state.get(target as usize).copied()? {
            1 => return None,
            2 => continue,
            _ => {}
        }
        let inside = target != end
            && !stops.contains(&target)
            && simple.get(target as usize).copied().unwrap_or(false);
        if !inside {
            ends.push(target);
            if ends.len() > ENDS {
                return None;
            }
            continue;
        }
        if let Some(slot) = state.get_mut(target as usize) {
            *slot = 1;
        }
        nodes.push(target);
        if nodes.len() > ALL_BLOCKS {
            return None;
        }
        if cfg.node(target).is_some_and(|block| !passing(block)) {
            blocks += 1;
            if blocks > BLOCKS {
                return None;
            }
        }
        work.push((target, 0));
    }
    let mut stmts = Vec::new();
    let mut decisions = 0;
    for &node in &nodes {
        let (own, decided) = contents(cfg.node(node)?);
        stmts.extend(own);
        decisions += decided;
    }
    let size = costs.size(function, &stmts, decisions);
    let limit = if ends.is_empty() { TAIL } else { STATEMENTS };
    (size <= limit).then_some(Join { nodes, ends, size })
}

/// Whether `block` has no code and only jumps aside.
fn passing(block: &Node) -> bool {
    block.code.is_empty() && matches!(&block.term, Term::Jump(edge) if edge.copies.is_empty())
}

/// Adds the reads of each variable statement `id` makes (not those of
/// the blocks it holds) to `reads`.
fn count_reads(function: &Function, id: StmtId, reads: &mut BTreeMap<VarId, usize>) {
    each_read(function, id, &mut Vec::new(), |var| {
        *reads.entry(var).or_default() += 1;
    });
}

/// Adds the variables statement `id` assigns (not in the blocks it
/// holds) to `writes`.
fn count_writes(function: &Function, id: StmtId, writes: &mut BTreeMap<VarId, usize>) {
    each_write(function, id, |var| *writes.entry(var).or_default() += 1);
}

/// Each variable read statement `id` makes (not those of the blocks it
/// holds), once per read, to `read`; `work` is scratch.
fn each_read(function: &Function, id: StmtId, work: &mut Vec<ExprId>, mut read: impl FnMut(VarId)) {
    let Some(stmt) = function.stmt(id) else {
        return;
    };
    work.clear();
    work.extend(stmt.roots());
    while let Some(expr) = work.pop() {
        let Some(node) = function.expr(expr) else {
            continue;
        };
        if let Expr::Var(var) = *node {
            read(var);
        }
        work.extend(node.operands(function));
    }
}

/// Each variable statement `id` assigns (not in the blocks it holds),
/// once per place, to `write`.
fn each_write(function: &Function, id: StmtId, mut write: impl FnMut(VarId)) {
    let Some(stmt) = function.stmt(id) else {
        return;
    };
    for place in stmt.places() {
        if let &Place::Var(var) = place {
            write(var);
        }
    }
}

/// One more of `var` in `counts` (by variable).
fn add(counts: &mut [usize], var: VarId) {
    if let Some(slot) = counts.get_mut(var.0 as usize) {
        *slot += 1;
    }
}

/// The variables of region `nodes` (of `cfg`, of `function`) a copy of
/// it may have its own of: locals assigned and read only in it, never
/// in an expression, each read after an assignment on every way to it
/// from the region's start (so no value of one enters the region).
#[allow(
    clippy::too_many_lines,
    reason = "one walk over the region in order, with its check per statement"
)]
fn temporaries(function: &Function, cfg: &Cfg, nodes: &[u32], costs: &Costs) -> BTreeSet<VarId> {
    let mut stmts = Vec::new();
    for &node in nodes {
        if let Some(block) = cfg.node(node) {
            stmts.extend(contents(block).0);
            if let Term::Branch { stmt, .. } = block.term {
                stmts.push(stmt);
            }
        }
    }
    let (mut reads, mut writes) = (BTreeMap::new(), BTreeMap::new());
    for &id in &stmts {
        count_reads(function, id, &mut reads);
        count_writes(function, id, &mut writes);
    }
    let mut candidates: BTreeSet<VarId> = writes
        .iter()
        .filter(|&(&var, &count)| {
            function
                .var(var)
                .is_some_and(|variable| variable.kind == VarKind::Local)
                && costs.writes(var) == count
                && costs.reads(var) == reads.get(&var).copied().unwrap_or(0)
        })
        .map(|(&var, _)| var)
        .collect();
    if candidates.is_empty() {
        return candidates;
    }
    // The region's blocks in an order where each comes after those of
    // it before it (it has no cycle), with what is assigned on every way
    // into each.
    let index: BTreeMap<u32, usize> = nodes.iter().enumerate().map(|(i, &n)| (n, i)).collect();
    let mut into = vec![0usize; nodes.len()];
    for &node in nodes {
        for edge in cfg
            .node(node)
            .into_iter()
            .flat_map(|block| block.term.edges())
        {
            if let To::Node(target) = edge.target
                && let Some(&i) = index.get(&target)
                && let Some(slot) = into.get_mut(i)
            {
                *slot += 1;
            }
        }
    }
    let mut queue: Vec<usize> = vec![0];
    let mut assigned: Vec<Option<BTreeSet<VarId>>> = vec![None; nodes.len()];
    if let Some(slot) = assigned.get_mut(0) {
        *slot = Some(BTreeSet::new());
    }
    let mut bad = BTreeSet::new();
    let step = |id: StmtId, set: &mut BTreeSet<VarId>, bad: &mut BTreeSet<VarId>| {
        let Some(stmt) = function.stmt(id) else {
            return;
        };
        let mut work = stmt.roots();
        while let Some(expr) = work.pop() {
            let Some(node) = function.expr(expr) else {
                continue;
            };
            match *node {
                Expr::Var(var) | Expr::Assign { var, .. }
                    if !set.contains(&var) || matches!(node, Expr::Assign { .. }) =>
                {
                    bad.insert(var);
                }
                Expr::Var(_)
                | Expr::Assign { .. }
                | Expr::Const(_)
                | Expr::Undefined(..)
                | Expr::AddressOf(_)
                | Expr::Unary(..)
                | Expr::Binary(..)
                | Expr::Logical(..)
                | Expr::Flag(..)
                | Expr::Extract { .. }
                | Expr::Concat { .. }
                | Expr::Extend { .. }
                | Expr::Select { .. }
                | Expr::Lanes { .. }
                | Expr::Float { .. }
                | Expr::Cast { .. }
                | Expr::Load { .. }
                | Expr::Call(_)
                | Expr::Exception { .. } => {}
            }
            work.extend(node.operands(function));
        }
        for place in stmt.places() {
            if let &Place::Var(var) = place {
                set.insert(var);
            }
        }
    };
    while let Some(i) = queue.pop() {
        let (Some(&node), Some(set)) = (nodes.get(i), assigned.get(i).cloned().flatten()) else {
            continue;
        };
        let Some(block) = cfg.node(node) else {
            continue;
        };
        let mut set = set;
        for &id in &block.code {
            step(id, &mut set, &mut bad);
        }
        if let Term::Branch {
            stmt,
            ref then,
            ref otherwise,
            ..
        } = block.term
        {
            step(stmt, &mut set, &mut bad);
            for arm in [then, otherwise] {
                if let Arm::Stop(stops) = arm {
                    let mut inner = set.clone();
                    for &id in stops {
                        step(id, &mut inner, &mut bad);
                    }
                }
            }
        }
        for edge in block.term.edges() {
            let mut out = set.clone();
            for &id in &edge.copies {
                step(id, &mut out, &mut bad);
            }
            if let To::Node(target) = edge.target
                && let Some(&j) = index.get(&target)
            {
                if let Some(slot) = assigned.get_mut(j) {
                    *slot = Some(match slot.take() {
                        Some(before) => before.intersection(&out).copied().collect(),
                        None => out,
                    });
                }
                if let Some(slot) = into.get_mut(j) {
                    *slot = slot.saturating_sub(1);
                    if *slot == 0 {
                        queue.push(j);
                    }
                }
            }
        }
    }
    candidates.retain(|var| !bad.contains(var));
    candidates
}

/// Whether `var` is in no memory.
fn register(function: &Function, var: VarId) -> bool {
    function.var(var).is_some_and(|variable| {
        matches!(
            variable.kind,
            VarKind::Parameter | VarKind::Local | VarKind::Environment(_)
        )
    })
}

/// Copies the regions `copies` (each a `goto`'s `(source, index)` edge
/// and the region it goes to) onto their edges, in order, as long as the
/// copied statements stay within `cap`: each edge then goes to a fresh
/// copy of the region's blocks (statements, decisions and jumps copied
/// with their provenance, so each stands for the same L1 block), whose
/// edges go to the copies of the region's blocks and, out of it, where
/// the originals go; the region's temporaries ([`Costs`] counts the
/// function's reads and writes) are the copy's own variables. Blocks no
/// longer reached (every way in now goes to copies, or a copy hangs off
/// a block no longer reached) are emptied. Returns how many edges took a
/// copy and how many statements were copied (as [`Join::size`] counts
/// them).
pub(super) fn copy(
    function: &mut Function,
    cfg: &mut Cfg,
    copies: &[((u32, u32), Join)],
    (costs, cap): (&Costs, usize),
) -> (usize, usize) {
    let (mut taken, mut statements) = (0, 0);
    let before = reached(cfg);
    for ((source, index), join) in copies {
        let (source, index) = (*source, *index);
        if statements + join.size > cap || join.nodes.contains(&source) {
            continue;
        }
        let goes = cfg.node(source).and_then(|node| {
            node.term
                .edges()
                .nth(index as usize)
                .map(|edge| edge.target)
        });
        if goes != join.nodes.first().map(|&start| To::Node(start)) {
            continue;
        }
        let own = temporaries(function, cfg, &join.nodes, costs);
        let Some(start) = duplicate(function, cfg, &join.nodes, &own) else {
            continue;
        };
        let Some(edge) = cfg
            .nodes
            .get_mut(source as usize)
            .and_then(|node| node.term.edges_mut().into_iter().nth(index as usize))
        else {
            continue;
        };
        edge.target = To::Node(start);
        taken += 1;
        statements += join.size;
    }
    if taken > 0 {
        let after = reached(cfg);
        let added = core::iter::repeat(true);
        let was = before.into_iter().chain(added);
        for (node, (was, is)) in cfg.nodes.iter_mut().zip(was.zip(after)) {
            if was && !is {
                *node = Node {
                    label: None,
                    code: Vec::new(),
                    term: Term::Stop,
                };
            }
        }
    }
    (taken, statements)
}

/// The edges of `cfg` to each node, as `(source, index)`, by the node.
pub(super) fn incoming(cfg: &Cfg) -> Vec<Vec<(u32, u32)>> {
    let mut edges = vec![Vec::new(); cfg.nodes.len()];
    for (source, block) in cfg.nodes.iter().enumerate() {
        for (index, edge) in block.term.edges().enumerate() {
            if let To::Node(node) = edge.target
                && let Some(into) = edges.get_mut(node as usize)
            {
                into.push((number(source), number(index)));
            }
        }
    }
    edges
}

/// The edges to `node` of a graph whose edges to each node are
/// `incoming` ([`incoming`]).
pub(super) fn into(incoming: &[Vec<(u32, u32)>], node: u32) -> &[(u32, u32)] {
    incoming.get(node as usize).map_or(&[], Vec::as_slice)
}

/// The blocks of `cfg` reached from its start.
pub(super) fn reached(cfg: &Cfg) -> Vec<bool> {
    let mut seen = vec![false; cfg.nodes.len()];
    let mut work = vec![0u32];
    if let Some(slot) = seen.get_mut(0) {
        *slot = true;
    }
    while let Some(node) = work.pop() {
        let Some(block) = cfg.node(node) else {
            continue;
        };
        for edge in block.term.edges() {
            if let To::Node(target) = edge.target
                && let Some(slot) = seen.get_mut(target as usize)
                && !*slot
            {
                *slot = true;
                work.push(target);
            }
        }
    }
    seen
}

/// Fresh copies of blocks `nodes` of `cfg` (added to it), their edges
/// between them going to the copies, the variables `own` renamed to new
/// ones: the copy of the first.
fn duplicate(
    function: &mut Function,
    cfg: &mut Cfg,
    nodes: &[u32],
    own: &BTreeSet<VarId>,
) -> Option<u32> {
    let first = number(cfg.nodes.len());
    let map: BTreeMap<u32, u32> = nodes
        .iter()
        .enumerate()
        .map(|(offset, &node)| (node, first + number(offset)))
        .collect();
    let mut renamed = BTreeMap::new();
    for &var in own {
        let variable = function.var(var)?.clone();
        renamed.insert(var, function.add_var(variable));
    }
    let mut copies = Vec::with_capacity(nodes.len());
    for &node in nodes {
        let original = cfg.node(node)?.clone();
        let label = match original.label {
            Some((_, stmt)) => {
                let label = function.add_label();
                let id = function.add_stmt(Stmt::Label(label));
                let origins = function.provenance.stmt(stmt).to_vec();
                function.provenance.set_stmt(id, &origins);
                Some((label, id))
            }
            None => None,
        };
        let code = copy_block(function, &original.code)?;
        let mut term = copy_term(function, &original.term, &map)?;
        if !renamed.is_empty() {
            for &id in &code {
                rename(function, id, &renamed);
            }
            for edge in term.edges_mut() {
                for &id in &edge.copies {
                    rename(function, id, &renamed);
                }
            }
            if let Term::Branch {
                stmt,
                condition,
                then,
                otherwise,
            } = &mut term
            {
                rename(function, *stmt, &renamed);
                if let Some(Stmt::If {
                    condition: renamed_condition,
                    ..
                }) = function.stmt(*stmt)
                {
                    *condition = *renamed_condition;
                }
                for arm in [then, otherwise] {
                    if let Arm::Stop(block) = arm {
                        for &id in block.iter() {
                            rename(function, id, &renamed);
                        }
                    }
                }
            }
        }
        copies.push(Node { label, code, term });
    }
    cfg.nodes.extend(copies);
    Some(first)
}

/// Renames the variables `renamed` in statement `id` (a fresh copy, its
/// expressions its own): what it reads and the places it writes.
fn rename(function: &mut Function, id: StmtId, renamed: &BTreeMap<VarId, VarId>) {
    let Some(stmt) = function.stmts.get_mut(id.0 as usize) else {
        return;
    };
    let fix = |place: &mut Place| {
        if let Place::Var(var) = place
            && let Some(&new) = renamed.get(var)
        {
            *var = new;
        }
    };
    match stmt {
        Stmt::Assign { place, .. } => fix(place),
        Stmt::Call { results, .. }
        | Stmt::Intrinsic { results, .. }
        | Stmt::Escape { results, .. } => results.iter_mut().for_each(fix),
        Stmt::Expr(_)
        | Stmt::If { .. }
        | Stmt::While { .. }
        | Stmt::DoWhile { .. }
        | Stmt::For { .. }
        | Stmt::Switch { .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Label(_)
        | Stmt::Goto(_)
        | Stmt::Return(_)
        | Stmt::Trap(_)
        | Stmt::Unreachable
        | Stmt::Try { .. }
        | Stmt::VaStart { .. } => {}
    }
    let mut work = function.stmt(id).map_or_else(Vec::new, Stmt::roots);
    let mut seen = BTreeSet::new();
    while let Some(expr) = work.pop() {
        if !seen.insert(expr) {
            continue;
        }
        let Some(node) = function.exprs.get_mut(expr.0 as usize) else {
            continue;
        };
        if let Expr::Var(var) = node
            && let Some(&new) = renamed.get(var)
        {
            *var = new;
        }
        let node = *node;
        work.extend(node.operands(function));
    }
}

/// A copy of terminator `term`, its edges to blocks `map` copies going to
/// their copies.
fn copy_term(function: &mut Function, term: &Term, map: &BTreeMap<u32, u32>) -> Option<Term> {
    Some(match term {
        Term::Stop => Term::Stop,
        Term::Jump(edge) => Term::Jump(copy_edge(function, edge, map)?),
        &Term::Branch {
            stmt,
            condition,
            ref then,
            ref otherwise,
        } => {
            let condition = *copy_exprs(function, &[condition])?.get(&condition)?;
            let copy = function.add_stmt(Stmt::If {
                condition,
                then: Vec::new(),
                otherwise: Vec::new(),
            });
            let origins = function.provenance.stmt(stmt).to_vec();
            function.provenance.set_stmt(copy, &origins);
            let crossed = function.provenance.crossed(stmt).to_vec();
            function.provenance.set_crossed(copy, &crossed);
            let arm = |function: &mut Function, arm: &Arm| -> Option<Arm> {
                Some(match arm {
                    Arm::Edge(edge) => Arm::Edge(copy_edge(function, edge, map)?),
                    Arm::Stop(block) => Arm::Stop(copy_block(function, block)?),
                })
            };
            Term::Branch {
                stmt: copy,
                condition,
                then: arm(function, then)?,
                otherwise: arm(function, otherwise)?,
            }
        }
        Term::Switch { .. } | Term::Try { .. } => return None,
    })
}

/// A copy of `edge`, going to the copy `map` has of its target if one.
fn copy_edge(function: &mut Function, edge: &Edge, map: &BTreeMap<u32, u32>) -> Option<Edge> {
    let copies = copy_block(function, &edge.copies)?;
    let target = match edge.target {
        To::Node(target) => To::Node(map.get(&target).copied().unwrap_or(target)),
        other @ (To::End | To::Next) => other,
    };
    // Its jump is made when it is laid out (the original's may be laid
    // out already: a `break` or `continue`).
    Some(Edge {
        copies,
        jump: None,
        target,
    })
}

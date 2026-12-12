//! The emitter: the body laid out again from the [`Plan`] ([`emit`]),
//! with why each `goto` it writes is one ([`GotoReason`]), each edge's
//! copies written once. See the module documentation of [`super`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use binbun_ast::ir::{self, Block, Expr, ExprId, Function, LabelId, Stmt, StmtId};
use binbun_semantics::bits::Bits;

use super::analysis::{Analysis, NONE, at, list};
use super::cfg::{Arm, Case, Cfg, Edge, Term, To};
use super::plan::{Plan, handler_edge};
use super::refine::falls;
use super::{GotoReason, Options};

/// Where control goes off the end of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// A block's start.
    Node(u32),
    /// The top of the loop the block heads (the body's end).
    Top(u32),
    /// Nowhere: the code must not fall off.
    Nowhere,
}

/// How an arm ends up: code placed at its edge (whose blocks only leave
/// the function, or not; how many blocks), never falling through (a jump,
/// or statements that stop), or falling through (to the code after the
/// `if`, only its copies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Code { stops: bool, size: u32 },
    Leaves,
    Falls,
}

impl Shape {
    /// Whether control never goes on after the arm.
    fn ends(self) -> bool {
        match self {
            Self::Code { stops, .. } => stops,
            Self::Leaves => true,
            Self::Falls => false,
        }
    }
}

/// Which arm of an `if` of these shapes follows it instead of nesting:
/// code, when the other arm never goes on (the larger if both are code).
fn hoisted(shapes: [Shape; 2]) -> Option<usize> {
    match shapes {
        [Shape::Code { size: a, .. }, Shape::Code { size: b, .. }]
            if shapes[0].ends() && shapes[1].ends() =>
        {
            Some(usize::from(b > a))
        }
        [Shape::Code { .. }, other] if other.ends() => Some(0),
        [other, Shape::Code { .. }] if other.ends() => Some(1),
        [
            Shape::Code { .. } | Shape::Leaves | Shape::Falls,
            Shape::Code { .. } | Shape::Leaves | Shape::Falls,
        ] => None,
    }
}

/// A loop or switch around the code being laid out.
#[derive(Clone, Copy, Debug)]
struct Frame {
    stmt: StmtId,
    /// The loop's header ([`NONE`]: a switch).
    header: u32,
    /// Where control goes after it.
    exit: Target,
    /// Whether a `break` names it.
    broken: bool,
}

/// A block to lay out: its loop (unless `plain`), its code, terminator
/// and what is placed after it.
#[derive(Clone, Copy, Debug)]
struct Item {
    node: u32,
    falloff: Target,
    plain: bool,
}

struct Emitter<'a> {
    function: &'a mut Function,
    cfg: &'a Cfg,
    analysis: &'a Analysis,
    plan: &'a Plan,
    limit: usize,
    /// Whether a switch's follow is chosen by count ([`Options::follow`]).
    switch_follow: bool,
    frames: Vec<Frame>,
    /// Blocks placed at the end of the body for depth.
    deferred: Vec<u32>,
    /// Loops a `break` names.
    broken: BTreeSet<StmtId>,
    always: Option<ExprId>,
    /// Blocks placed after a loop but not first (no `break` goes there).
    later_exits: Vec<bool>,
    /// How many `Try` handlers the code being laid out is in.
    handlers: usize,
    /// Why each `goto` written is one.
    reasons: BTreeMap<StmtId, GotoReason>,
    /// Joins laid in a switch's arm ([`Plan::follow`]).
    sunk: Vec<bool>,
    /// The `goto`s a copy may replace, in order ([`Emitted::small_gotos`]).
    small_gotos: Vec<((u32, u32), u32, Vec<u32>)>,
    /// Whether each edge slot ([`Plan::slot`]) was written: its copies,
    /// then where it goes, once (checked in debug builds).
    #[cfg(debug_assertions)]
    written: Vec<bool>,
}

/// What [`emit`] did.
pub(super) struct Emitted {
    /// How many blocks it placed at the end for depth.
    pub(super) deferred: usize,
    /// Why each `goto` it wrote is one.
    pub(super) reasons: BTreeMap<StmtId, GotoReason>,
    /// Its `goto`s (`Join`, `Arm` or `LoopExit`, and `break`s of an
    /// outer statement) a copy of what they go
    /// to may replace ([`super::joins`]), in order: the edge, the block,
    /// and the blocks a jump to is free where the `goto` is (control
    /// after it goes there, or the `break` or `continue` there).
    pub(super) small_gotos: Vec<((u32, u32), u32, Vec<u32>)>,
}

/// Lays `function`'s body out again by `plan`, noting the `goto`s a
/// copy may replace.
pub(super) fn emit(
    function: &mut Function,
    (cfg, analysis): (&Cfg, &Analysis),
    plan: &Plan,
    options: &Options,
) -> Emitted {
    let mut later_exits = vec![false; cfg.nodes.len()];
    for node in plan
        .after_loop
        .iter()
        .flat_map(|after| after.iter().skip(1))
    {
        if let Some(slot) = later_exits.get_mut(*node as usize) {
            *slot = true;
        }
    }
    let mut emitter = Emitter {
        function,
        cfg,
        analysis,
        plan,
        limit: options.depth.max(1),
        switch_follow: options.follow,
        frames: Vec::new(),
        deferred: Vec::new(),
        broken: BTreeSet::new(),
        always: None,
        later_exits,
        handlers: 0,
        reasons: BTreeMap::new(),
        sunk: vec![false; cfg.nodes.len()],
        small_gotos: Vec::new(),
        #[cfg(debug_assertions)]
        written: vec![false; plan.slots.last().map_or(0, |&slots| slots as usize)],
    };
    let start = Item {
        node: 0,
        falloff: Target::Nowhere,
        plain: false,
    };
    let mut body = emitter.sequence(start, 0);
    let mut next = 0;
    while let Some(&node) = emitter.deferred.get(next) {
        next += 1;
        let item = Item {
            node,
            falloff: Target::Nowhere,
            plain: false,
        };
        body.extend(emitter.sequence(item, 0));
    }
    for &node in &plan.dead {
        let item = Item {
            node,
            falloff: Target::Nowhere,
            plain: true,
        };
        body.extend(emitter.sequence(item, 0));
    }
    emitter.function.body = body;
    #[cfg(debug_assertions)]
    debug_assert!(
        emitter.written.iter().all(|&written| written),
        "an edge was not written"
    );
    Emitted {
        deferred: emitter.deferred.len(),
        reasons: emitter.reasons,
        small_gotos: emitter.small_gotos,
    }
}

/// Pushes `nodes` (to lay out in order, each falling into the next, the
/// last into `last`) on the work stack.
fn chain(work: &mut Vec<Item>, nodes: &[u32], last: Target) {
    for (index, &node) in nodes.iter().enumerate().rev() {
        work.push(Item {
            node,
            falloff: nodes
                .get(index + 1)
                .map_or(last, |&next| Target::Node(next)),
            plain: false,
        });
    }
}

impl Emitter<'_> {
    fn set(&mut self, id: StmtId, stmt: Stmt) {
        if let Some(slot) = self.function.stmts.get_mut(id.0 as usize) {
            *slot = stmt;
        }
    }

    /// `stmt` in the edge's own jump if it has one, else a new statement.
    fn jump(&mut self, jump: Option<StmtId>, stmt: Stmt) -> StmtId {
        match jump {
            Some(id) => {
                self.set(id, stmt);
                id
            }
            None => self.function.add_stmt(stmt),
        }
    }

    fn label(&self, node: u32) -> LabelId {
        self.cfg
            .node(node)
            .and_then(|block| block.label)
            .map_or(LabelId(u32::MAX), |(label, _)| label)
    }

    /// A `goto` to `node` (in `jump`), laid out at the end of the body.
    fn defer(&mut self, node: u32, jump: Option<StmtId>, out: &mut Block) {
        let label = self.label(node);
        let id = self.jump(jump, Stmt::Goto(label));
        self.reasons.insert(id, GotoReason::Depth);
        out.push(id);
        self.deferred.push(node);
    }

    /// Why edge `from` (source, index) to `target`, with no `break` or
    /// `continue` for it, is a `goto`.
    fn reason(&self, from: (u32, u32), target: u32) -> GotoReason {
        let analysis = self.analysis;
        let source = analysis.position(from.0);
        if source == NONE {
            return GotoReason::Other;
        }
        if source >= analysis.position(target) {
            return if analysis.dominates(target, from.0) {
                GotoReason::Other
            } else {
                GotoReason::Retreating
            };
        }
        if self.sunk.get(target as usize) == Some(&true) {
            return GotoReason::Arm;
        }
        let placed = self
            .plan
            .inline
            .get(target as usize)
            .copied()
            .filter(|&edge| edge != (NONE, NONE));
        if handler_edge(self.cfg, from) || placed.is_some_and(|edge| handler_edge(self.cfg, edge)) {
            GotoReason::Try
        } else if self.later_exits.get(target as usize) == Some(&true) {
            GotoReason::LoopExit
        } else if self.handlers > 0 {
            GotoReason::Try
        } else if placed.is_some() {
            GotoReason::Other
        } else {
            GotoReason::Join
        }
    }

    /// The condition 1.
    fn always(&mut self) -> ExprId {
        if let Some(id) = self.always {
            return id;
        }
        let id = self.function.add_expr(Expr::Const(Bits::from_u64(1, 1)));
        self.always = Some(id);
        id
    }

    /// The joins placed after block `node`, ending in `term` and laid out
    /// falling off to `falloff`, that a switch lays in its arms
    /// ([`Plan::follow`]), each with the position of the case it follows;
    /// marked sunk.
    fn follow(&mut self, node: u32, term: &Term, falloff: Target) -> Vec<(u32, usize)> {
        let Term::Switch { cases, .. } = term else {
            return Vec::new();
        };
        if !self.switch_follow {
            return Vec::new();
        }
        let block = |target: Target| match target {
            Target::Node(block) => Some(block),
            Target::Top(_) | Target::Nowhere => None,
        };
        let exits: Vec<u32> = self
            .frames
            .iter()
            .filter_map(|frame| block(frame.exit))
            .collect();
        let sunk = self
            .plan
            .follow(self.cfg, self.analysis, node, cases, block(falloff), &exits);
        for &(join, _) in &sunk {
            if let Some(slot) = self.sunk.get_mut(join as usize) {
                *slot = true;
            }
        }
        sunk
    }

    /// The block `item` starts, at nesting `depth`.
    fn sequence(&mut self, item: Item, depth: usize) -> Block {
        let mut out = Vec::new();
        let mut work = vec![item];
        self.drain(&mut out, &mut work, depth);
        out
    }

    fn drain(&mut self, out: &mut Block, work: &mut Vec<Item>, depth: usize) {
        while let Some(item) = work.pop() {
            self.item(item, out, work, depth);
        }
    }

    fn item(&mut self, item: Item, out: &mut Block, work: &mut Vec<Item>, depth: usize) {
        let plan = self.plan;
        let l = at(&plan.heads, item.node);
        if !item.plain && l != NONE {
            if depth >= self.limit {
                self.defer(item.node, None, out);
                return;
            }
            let after = list(&plan.after_loop, l);
            let exit = after
                .first()
                .map_or(item.falloff, |&next| Target::Node(next));
            chain(work, after, item.falloff);
            let id = self.function.add_stmt(Stmt::Unreachable);
            self.frames.push(Frame {
                stmt: id,
                header: item.node,
                exit,
                broken: false,
            });
            let body = self.sequence(
                Item {
                    node: item.node,
                    falloff: Target::Top(item.node),
                    plain: true,
                },
                depth + 1,
            );
            if self.frames.pop().is_some_and(|frame| frame.broken) {
                self.broken.insert(id);
            }
            let condition = self.always();
            self.set(id, Stmt::While { condition, body });
            out.push(id);
            return;
        }
        let cfg = self.cfg;
        let Some(block) = cfg.node(item.node) else {
            return;
        };
        if let Some((_, stmt)) = block.label {
            out.push(stmt);
        }
        out.extend_from_slice(&block.code);
        let sunk = self.follow(item.node, &block.term, item.falloff);
        let after = list(&plan.after, item.node)
            .get(sunk.len()..)
            .unwrap_or_default();
        let falloff = after
            .first()
            .map_or(item.falloff, |&next| Target::Node(next));
        chain(work, after, item.falloff);
        match &block.term {
            Term::Stop => {}
            Term::Jump(edge) => self.edge((item.node, 0), edge, falloff, out, work, depth),
            &Term::Branch {
                stmt,
                condition,
                ref then,
                ref otherwise,
            } => {
                let arms = [then, otherwise];
                self.branch(
                    item.node,
                    (stmt, condition),
                    arms,
                    falloff,
                    out,
                    work,
                    depth,
                );
            }
            &Term::Switch {
                stmt,
                scrutinee,
                ref cases,
                ref none,
            } => {
                self.switch(
                    (item.node, stmt, scrutinee),
                    (cases, none.as_ref()),
                    &sunk,
                    falloff,
                    out,
                    depth,
                );
            }
            &Term::Try {
                stmt,
                ref handlers,
                ref normal,
            } => {
                let index = self.handlers(item.node, stmt, handlers, depth + 1);
                out.push(stmt);
                self.edge((item.node, index), normal, falloff, out, work, depth);
            }
        }
    }

    /// Lays out `node`'s switch (statement `stmt` on `scrutinee`, its
    /// `cases` and unmatched edge), the joins `sunk` in its arms, its
    /// `break` going to `falloff`, at nesting `depth`.
    fn switch(
        &mut self,
        (node, stmt, scrutinee): (u32, StmtId, ExprId),
        cases: (&[Case], Option<&Edge>),
        sunk: &[(u32, usize)],
        falloff: Target,
        out: &mut Block,
        depth: usize,
    ) {
        let arms = self.cases(node, stmt, cases, sunk, falloff, depth + 1);
        self.set(stmt, Stmt::Switch { scrutinee, arms });
        out.push(stmt);
    }

    /// Lays out the handlers of `node`'s `Try` statement `stmt` at nesting
    /// `depth`: the number of its edges they take (the normal edge's
    /// index).
    fn handlers(&mut self, node: u32, stmt: StmtId, arms: &[Arm], depth: usize) -> u32 {
        // A handler never falls off its end (onto the normal edge's code,
        // laid out after the `Try`): its way out is a jump.
        let mut index = 0;
        self.handlers += 1;
        let bodies: Vec<Block> = arms
            .iter()
            .map(|arm| self.arm(node, &mut index, arm, Target::Nowhere, depth))
            .collect();
        self.handlers -= 1;
        if let Some(Stmt::Try {
            body: guarded,
            mut handlers,
        }) = self.function.stmt(stmt).cloned()
        {
            for (handler, body) in handlers.iter_mut().zip(bodies) {
                handler.body = body;
            }
            self.set(
                stmt,
                Stmt::Try {
                    body: guarded,
                    handlers,
                },
            );
        }
        index
    }

    /// An `if` (statement, condition) of `node` with these arms. If one
    /// arm is code placed at its edge and the other never falls through,
    /// the code follows the `if` instead of nesting in it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the emitter's state for one terminator"
    )]
    fn branch(
        &mut self,
        node: u32,
        (stmt, condition): (StmtId, ExprId),
        arms: [&Arm; 2],
        falloff: Target,
        out: &mut Block,
        work: &mut Vec<Item>,
        depth: usize,
    ) {
        let [then, otherwise] = arms;
        let indices = [0, u32::from(matches!(then, Arm::Edge(_)))];
        let shapes = [
            self.shape((node, indices[0]), then, falloff),
            self.shape((node, indices[1]), otherwise, falloff),
        ];
        let hoisted = hoisted(shapes);
        let mut blocks = [Vec::new(), Vec::new()];
        for (side, ((arm, mut index), block)) in
            arms.into_iter().zip(indices).zip(&mut blocks).enumerate()
        {
            if hoisted != Some(side) {
                *block = self.arm(node, &mut index, arm, falloff, depth + 1);
            }
        }
        let [then, otherwise] = blocks;
        self.set(
            stmt,
            Stmt::If {
                condition,
                then,
                otherwise,
            },
        );
        out.push(stmt);
        if let Some(side) = hoisted
            && let (Some(Arm::Edge(edge)), Some(&index)) = (arms.get(side), indices.get(side))
        {
            self.edge((node, index), edge, falloff, out, work, depth);
        }
    }

    /// How an arm (edge `from`, if an edge) ends up.
    fn shape(&self, from: (u32, u32), arm: &Arm, falloff: Target) -> Shape {
        let Arm::Edge(edge) = arm else {
            return Shape::Leaves;
        };
        match edge.target {
            To::Node(target)
                if falloff == Target::Node(target) || falloff == Target::Top(target) =>
            {
                Shape::Falls
            }
            To::Node(target) if self.plan.inline.get(target as usize) == Some(&from) => {
                Shape::Code {
                    stops: at(&self.plan.outside, target) == NONE,
                    size: at(&self.plan.size, target),
                }
            }
            // As [`Self::edge`] lays it: control falling off goes there.
            To::Node(target)
                if matches!(falloff, Target::Node(next) | Target::Top(next)
                    if self.through(next) == self.through(target)) =>
            {
                Shape::Falls
            }
            To::Node(_) | To::End | To::Next => Shape::Leaves,
        }
    }

    /// A switch's arms, at nesting `depth`.
    fn cases(
        &mut self,
        node: u32,
        stmt: StmtId,
        (cases, unmatched): (&[Case], Option<&Edge>),
        sunk: &[(u32, usize)],
        falloff: Target,
        depth: usize,
    ) -> Vec<ir::Arm> {
        self.frames.push(Frame {
            stmt,
            header: NONE,
            exit: falloff,
            broken: false,
        });
        let mut index = 0;
        let mut arms = Vec::with_capacity(cases.len() + 1);
        for (position, case) in cases.iter().enumerate() {
            let next = cases.get(position + 1).and_then(|next| match &next.arm {
                Arm::Edge(Edge {
                    target: To::Node(target),
                    ..
                }) if self.plan.falls_into.get(*target as usize) == Some(&true) => Some(*target),
                Arm::Edge(_) | Arm::Stop(_) => None,
            });
            let own = next.map_or(falloff, Target::Node);
            // The joins sunk after this arm, in order.
            let joins: Vec<u32> = sunk
                .iter()
                .filter(|&&(_, at)| at == position)
                .map(|&(join, _)| join)
                .collect();
            let body = match (joins.first(), &case.arm) {
                (Some(&first), Arm::Edge(edge)) => {
                    let mut body = Vec::new();
                    let mut work = Vec::new();
                    chain(&mut work, &joins, own);
                    self.edge(
                        (node, index),
                        edge,
                        Target::Node(first),
                        &mut body,
                        &mut work,
                        depth,
                    );
                    index += 1;
                    self.drain(&mut body, &mut work, depth);
                    body
                }
                (Some(_) | None, _) => self.arm(node, &mut index, &case.arm, own, depth),
            };
            let fallthrough = next.is_some() && falls(self.function, &body, &self.broken);
            arms.push(ir::Arm {
                values: case.values.clone(),
                default: case.default,
                body,
                fallthrough,
            });
        }
        if let Some(edge) = unmatched {
            let mut body = Vec::new();
            let mut work = Vec::new();
            self.edge((node, index), edge, falloff, &mut body, &mut work, depth);
            self.drain(&mut body, &mut work, depth);
            if !body.is_empty() {
                arms.push(ir::Arm {
                    values: Vec::new(),
                    default: true,
                    body,
                    fallthrough: false,
                });
            }
        }
        self.frames.pop();
        // An empty arm nothing falls into does what no arm does, once no
        // default arm takes what no other arm does: drop an empty default
        // first, then, without a default, empty cases.
        for defaults in [true, false] {
            if !defaults && arms.iter().any(|arm| arm.default) {
                break;
            }
            let mut falls_in = false;
            arms.retain(|arm| {
                let empty = arm.body.is_empty() && !arm.fallthrough && !falls_in;
                falls_in = arm.fallthrough;
                !(empty && arm.default == defaults)
            });
        }
        arms
    }

    /// An arm (edge number `*index` of `node`, if an edge), at nesting
    /// `depth`.
    fn arm(
        &mut self,
        node: u32,
        index: &mut u32,
        arm: &Arm,
        falloff: Target,
        depth: usize,
    ) -> Block {
        match arm {
            Arm::Stop(block) => block.clone(),
            Arm::Edge(edge) => {
                let mut out = Vec::new();
                let mut work = Vec::new();
                self.edge((node, *index), edge, falloff, &mut out, &mut work, depth);
                *index += 1;
                self.drain(&mut out, &mut work, depth);
                out
            }
        }
    }

    /// Edge `from` (source, index): its copies, then where it goes.
    fn edge(
        &mut self,
        from: (u32, u32),
        edge: &Edge,
        falloff: Target,
        out: &mut Block,
        work: &mut Vec<Item>,
        depth: usize,
    ) {
        #[cfg(debug_assertions)]
        if let Some(written) = self.written.get_mut(self.plan.slot(from)) {
            debug_assert!(!*written, "edge {from:?} written twice");
            *written = true;
        }
        out.extend_from_slice(&edge.copies);
        let target = match edge.target {
            To::Node(target) => target,
            To::End | To::Next => {
                out.push(self.jump(edge.jump, Stmt::Return(None)));
                return;
            }
        };
        if falloff == Target::Node(target) || falloff == Target::Top(target) {
            return;
        }
        if self.plan.inline.get(target as usize) == Some(&from) {
            if depth > self.limit {
                self.defer(target, edge.jump, out);
            } else {
                work.push(Item {
                    node: target,
                    falloff,
                    plain: false,
                });
            }
            return;
        }
        // Control falling off goes where the edge goes, through blocks
        // that only jump aside.
        if let Target::Node(next) | Target::Top(next) = falloff
            && self.through(next) == self.through(target)
        {
            return;
        }
        if let Some(stmt) = self.exit_to(target) {
            // A `break` of an outer statement is a `goto` in C.
            if let Stmt::Break(named) = stmt
                && self.frames.last().is_some_and(|frame| frame.stmt != named)
            {
                let free = self.free(falloff);
                self.small_gotos.push((from, target, free));
            }
            out.push(self.jump(edge.jump, stmt));
            return;
        }
        let reason = self.reason(from, target);
        let id = self.jump(edge.jump, Stmt::Goto(self.label(target)));
        self.reasons.insert(id, reason);
        out.push(id);
        if matches!(
            reason,
            GotoReason::Join | GotoReason::Arm | GotoReason::LoopExit
        ) {
            let free = self.free(falloff);
            self.small_gotos.push((from, target, free));
        }
    }

    /// The blocks a jump to is free where control falls off to
    /// `falloff`: it falls there, or it is the innermost statement's
    /// `break` or the innermost loop's `continue`.
    fn free(&self, falloff: Target) -> Vec<u32> {
        let block = |target: Target| match target {
            Target::Node(node) | Target::Top(node) => Some(node),
            Target::Nowhere => None,
        };
        let mut free: Vec<u32> = block(falloff).into_iter().collect();
        free.extend(self.frames.last().and_then(|frame| block(frame.exit)));
        free.extend(
            self.frames
                .iter()
                .rev()
                .find(|frame| frame.header != NONE)
                .map(|frame| frame.header),
        );
        let resolved: Vec<u32> = free.iter().map(|&node| self.through(node)).collect();
        free.extend(resolved);
        free.sort_unstable();
        free.dedup();
        free
    }

    /// The `break` or `continue` of an enclosing statement that goes to
    /// `target`, the innermost first.
    fn exit_to(&mut self, target: u32) -> Option<Stmt> {
        let reached = self.through(target);
        let cfg = self.cfg;
        let same = |node: u32| node == target || through(cfg, node) == reached;
        for frame in self.frames.iter_mut().rev() {
            if let Target::Node(exit) | Target::Top(exit) = frame.exit
                && same(exit)
            {
                frame.broken = true;
                return Some(Stmt::Break(frame.stmt));
            }
            if frame.header != NONE && same(frame.header) {
                return Some(Stmt::Continue(frame.stmt));
            }
        }
        None
    }

    /// Where control going to `node` goes, through ([`PASSING`]) blocks
    /// with no code that only jump aside ([`through`]).
    fn through(&self, node: u32) -> u32 {
        through(self.cfg, node)
    }
}

/// The blocks with no code that only jump aside [`through`] passes at
/// most.
const PASSING: usize = 8;

/// Where control going to `node` of `cfg` goes, through (at most
/// [`PASSING`]) blocks with no code that only jump aside: going there
/// instead runs nothing less.
pub(super) fn through(cfg: &Cfg, mut node: u32) -> u32 {
    for _ in 0..PASSING {
        let Some(block) = cfg.node(node) else {
            break;
        };
        match &block.term {
            Term::Jump(Edge {
                copies,
                target: To::Node(next),
                ..
            }) if block.code.is_empty() && copies.is_empty() => node = *next,
            Term::Stop
            | Term::Jump(_)
            | Term::Branch { .. }
            | Term::Switch { .. }
            | Term::Try { .. } => break,
        }
    }
    node
}

//! The conversion plan: for each use of a value in a function's C (an
//! operand, an argument, an assignment's value, a condition, …), what
//! the use asks of the value, what the value is ([`Form`]), and the
//! conversions [`super::convert`]'s rules give, by statement; the casts
//! each statement prints; and the C types chosen for variables.
//!
//! The plan is made by the printer itself in a walk that notes each
//! conversion it decides and discards the tokens ([`Planner`]): one place
//! for each rule, at the cost of printing the body once more. Printing
//! then follows it ([`planned`]): the printer still decides each
//! conversion by the rules, so a value is never printed wrong, and counts
//! each the plan lacks or gives otherwise ([`super::Counts::unplanned`]).
//!
//! A [`Planner`] plans statements again under other types for variables
//! ([`Planner::retype`], [`Planner::replan`]), to compare what each
//! choice costs ([`Plan::statement`]).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use binbun_ast::ir::{Function, Node, StmtId, VarId};
use binbun_ast::types::Type;
use binbun_semantics::Declarations;

use super::convert::{Ask, Class, Conversion, Form, Operands, Refusal};
use super::{Image, PrintError, Printed, Printer};
use crate::document::{Doc, TokenKind};
use crate::style::Style;

/// A use of one value: what it asks, what the value is, and the
/// conversion the rules give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct One {
    /// The node being printed: what uses the value.
    pub node: Option<Node>,
    pub ask: Ask,
    pub form: Form,
    pub conversion: Result<Conversion, Refusal>,
}

/// A use of an operation's two operands: what it asks
/// ([`super::convert::operands`]), what they are, and their conversions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Two {
    /// The node being printed: the operation.
    pub node: Option<Node>,
    pub need: Class,
    pub compare: bool,
    pub bitwise: bool,
    pub forms: (Form, Form),
    pub operands: Operands,
}

/// One use's conversions, as decided.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    One(One),
    Two(Box<Two>),
    /// A cast the printer writes itself (to a pointer, an integer view, a
    /// pun): at the node being printed, to the type spelled.
    Cast(Option<Node>, String),
}

impl Entry {
    /// How many conversions it makes that show in the C
    /// ([`Conversion::shows`]): casts, helpers and masks.
    fn conversions(&self) -> usize {
        match self {
            Self::One(one) => usize::from(matches!(
                one.conversion,
                Ok(conversion) if conversion.shows()
            )),
            Self::Two(two) => two
                .operands
                .steps()
                .iter()
                .filter(|(_, conversion)| conversion.shows())
                .count(),
            // Counted as a cast ([`Cost::casts`]).
            Self::Cast(..) => 0,
        }
    }
}

/// What printing a statement costs, or a whole function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cost {
    /// Casts printed (each `(T)`), but those of the statements it holds.
    pub casts: usize,
    /// Conversions that show in the C: casts, helpers and masks (not a
    /// literal printed again, the same literal).
    pub conversions: usize,
}

/// The uses planned in one statement, in the order printed, and its own
/// casts.
#[derive(Clone, Debug, Default)]
struct Planned {
    uses: Vec<Entry>,
    casts: usize,
}

/// Where a statement is printed: the loops and switches around it,
/// innermost last, and how deep its block nests.
#[derive(Clone, Debug, Default)]
pub(super) struct Site {
    pub breakable: Vec<StmtId>,
    pub nesting: usize,
}

/// A function's conversion plan.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// By statement (`None`: outside every statement).
    statements: BTreeMap<Option<StmtId>, Planned>,
    /// Where each statement was printed ([`Planner::replan`]).
    sites: BTreeMap<StmtId, Site>,
    /// The variables' types chosen for printing, in place of their L2
    /// types.
    types: BTreeMap<VarId, Type>,
}

impl Plan {
    /// What printing statement `id` costs (not the statements it holds).
    pub fn statement(&self, id: StmtId) -> Cost {
        self.statements
            .get(&Some(id))
            .map_or_else(Cost::default, |planned| Cost {
                casts: planned.casts,
                conversions: planned.uses.iter().map(Entry::conversions).sum(),
            })
    }

    /// What printing the body costs: its statements' costs together.
    pub fn cost(&self) -> Cost {
        self.statements
            .keys()
            .flatten()
            .map(|&id| self.statement(id))
            .fold(Cost::default(), |sum, cost| Cost {
                casts: sum.casts + cost.casts,
                conversions: sum.conversions + cost.conversions,
            })
    }

    /// The variables' types chosen for printing, in place of their L2
    /// types ([`Planner::retype`]).
    pub fn types(&self) -> &BTreeMap<VarId, Type> {
        &self.types
    }

    /// Whether statement `id` has a plan of its own: it is printed as an
    /// item of a block, not within another statement's tokens.
    pub(super) fn has(&self, id: StmtId) -> bool {
        self.sites.contains_key(&id)
    }
}

/// Whether the printer makes a plan or follows one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Record,
    Follow,
}

/// The plan a printer makes or follows, as it prints.
#[derive(Clone, Debug)]
pub(super) struct Ledger {
    mode: Mode,
    plan: Plan,
    /// The statements being printed, innermost last.
    open: Vec<StmtId>,
    /// Following: the uses of each statement met so far.
    cursors: BTreeMap<Option<StmtId>, usize>,
    /// Making: the statements whose uses this walk makes again.
    walked: BTreeSet<Option<StmtId>>,
    /// Making: the casts of the statements printed so far, those they
    /// hold counted once.
    counted: usize,
    /// Following: the uses the plan lacks or gives otherwise.
    unplanned: usize,
}

impl Ledger {
    /// A plan to make, from `plan`.
    pub(super) fn making(plan: Plan) -> Self {
        Self::new(Mode::Record, plan)
    }

    /// `plan` to follow.
    fn following(plan: Plan) -> Self {
        Self::new(Mode::Follow, plan)
    }

    fn new(mode: Mode, plan: Plan) -> Self {
        Self {
            mode,
            plan,
            open: Vec::new(),
            cursors: BTreeMap::new(),
            walked: BTreeSet::new(),
            counted: 0,
            unplanned: 0,
        }
    }

    /// The uses the plan lacked or gave otherwise.
    pub(super) const fn unplanned(&self) -> usize {
        self.unplanned
    }

    /// The variables' types chosen ([`Plan::types`]).
    pub(super) const fn types(&self) -> &BTreeMap<VarId, Type> {
        &self.plan.types
    }

    /// The statement `id`'s record, made again if this walk has not
    /// printed it yet.
    fn record(&mut self, id: Option<StmtId>) -> &mut Planned {
        if self.walked.insert(id) {
            self.plan.statements.insert(id, Planned::default());
        }
        self.plan.statements.entry(id).or_default()
    }

    /// `one`, decided in the statement being printed: noted, or checked
    /// against the plan.
    pub(super) fn note_one(&mut self, one: One) {
        match self.mode {
            Mode::Record => self.push(Entry::One(one)),
            Mode::Follow => self.check(|planned| matches!(planned, Entry::One(p) if *p == one)),
        }
    }

    /// `two`, decided in the statement being printed: noted, or checked
    /// against the plan.
    pub(super) fn note_two(&mut self, two: Two) {
        match self.mode {
            Mode::Record => self.push(Entry::Two(Box::new(two))),
            Mode::Follow => self.check(|planned| matches!(planned, Entry::Two(p) if **p == two)),
        }
    }

    /// A cast the printer writes itself at `node`, to the type `spelled`:
    /// noted, or checked against the plan.
    pub(super) fn note_cast(&mut self, node: Option<Node>, spelled: &[Doc]) {
        let mut text = String::new();
        spelling(spelled, &mut text);
        match self.mode {
            Mode::Record => self.push(Entry::Cast(node, text)),
            Mode::Follow => self.check(
                |planned| matches!(planned, Entry::Cast(at, p) if *at == node && *p == text),
            ),
        }
    }

    /// `entry` noted in the statement being printed.
    fn push(&mut self, entry: Entry) {
        let id = self.open.last().copied();
        self.record(id).uses.push(entry);
    }

    /// The next use the plan has in the statement being printed, counted
    /// unplanned unless it is there and `holds` of it.
    fn check(&mut self, holds: impl FnOnce(&Entry) -> bool) {
        let id = self.open.last().copied();
        let cursor = self.cursors.entry(id).or_insert(0);
        let planned = self
            .plan
            .statements
            .get(&id)
            .and_then(|planned| planned.uses.get(*cursor));
        *cursor += 1;
        if !planned.is_some_and(holds) {
            self.unplanned += 1;
        }
    }

    /// Statement `id` starts printing, at `site`; gives the casts
    /// counted so far ([`Self::leave`]).
    pub(super) fn enter(&mut self, id: StmtId, site: impl FnOnce() -> Site) -> usize {
        self.open.push(id);
        if self.mode == Mode::Record {
            self.record(Some(id));
            self.plan.sites.insert(id, site());
        }
        self.counted
    }

    /// Statement `id` printed as `docs`, `before` the casts counted when
    /// it started ([`Self::enter`]).
    pub(super) fn leave(&mut self, id: StmtId, before: usize, docs: &[&[Doc]]) {
        self.open.pop();
        if self.mode == Mode::Record {
            let total: usize = docs.iter().map(|docs| casts(docs)).sum();
            let held = self.counted.saturating_sub(before);
            self.record(Some(id)).casts += total.saturating_sub(held);
            self.counted = before + total;
        }
    }

    /// Statement `id` will be planned again: where it was printed.
    fn again(&mut self, id: StmtId) -> Option<Site> {
        self.open.clear();
        self.walked.clear();
        self.plan.sites.get(&id).cloned()
    }
}

/// The casts in `docs`: their operator parentheses.
fn casts(docs: &[Doc]) -> usize {
    docs.iter()
        .map(|doc| match doc {
            Doc::Token(token) => {
                usize::from(token.kind == TokenKind::Operator && token.text == "(")
            }
            Doc::Group(items)
            | Doc::Fill(items)
            | Doc::Nest(items)
            | Doc::Outdent(items)
            | Doc::Block { body: items, .. } => casts(items),
            Doc::Space
            | Doc::Line
            | Doc::SoftLine
            | Doc::HardLine
            | Doc::BlankLine
            | Doc::Gap
            | Doc::AfterBlock => 0,
        })
        .sum()
}

/// The text of the tokens of `docs`, appended to `out`, a space after each.
fn spelling(docs: &[Doc], out: &mut String) {
    for doc in docs {
        match doc {
            Doc::Token(token) => {
                out.push_str(&token.text);
                out.push(' ');
            }
            Doc::Group(items)
            | Doc::Fill(items)
            | Doc::Nest(items)
            | Doc::Outdent(items)
            | Doc::Block { body: items, .. } => spelling(items, out),
            Doc::Space
            | Doc::Line
            | Doc::SoftLine
            | Doc::HardLine
            | Doc::BlankLine
            | Doc::Gap
            | Doc::AfterBlock => {}
        }
    }
}

/// A function's conversion plan as it is made: the body printed once,
/// its tokens kept (what printing following the plan prints, while no
/// statement is planned again: `Planner::printed`); then statements
/// planned again under other types for variables.
pub struct Planner<'a> {
    printer: Printer<'a>,
    /// The body as the walk that made the plan printed it.
    body: Vec<Doc>,
    /// Whether a variable was retyped or a statement planned again
    /// ([`Self::retype`], [`Self::replan`]) and not taken back
    /// ([`Self::restored`]).
    replanned: bool,
    /// The printer as the walk that made the plan left it, kept before
    /// the first variable was tried under another type
    /// ([`Self::keep_printer`]): trying leaves it with more (temporaries
    /// declared, types interned) even where every variable is taken back.
    kept: Option<Box<Printer<'a>>>,
}

impl core::fmt::Debug for Planner<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Planner")
            .field("plan", &self.printer.ledger.plan)
            .finish_non_exhaustive()
    }
}

impl<'a> Planner<'a> {
    /// The plan of `function` as [`super::shown`] gives it, printed under
    /// `style` as [`super::function`] prints it.
    ///
    /// # Errors
    ///
    /// The printer refuses the function.
    pub fn new(
        function: &'a Function,
        declarations: &'a Declarations,
        style: &'a Style,
        image: &'a dyn Image,
        mode: super::Mode,
    ) -> Result<Self, PrintError> {
        let mut printer = Printer::started(
            function,
            declarations,
            style,
            image,
            mode,
            Ledger::making(Plan::default()),
        )?;
        let body = printer.block(&function.body)?;
        Ok(Self {
            printer,
            body,
            replanned: false,
            kept: None,
        })
    }

    /// Keeps the printer as the walk that made the plan left it, if no
    /// variable was retyped yet ([`Self::kept`]), before one is tried
    /// under another type.
    pub(super) fn keep_printer(&mut self) {
        if !self.replanned && self.kept.is_none() {
            self.kept = Some(Box::new(self.printer.clone()));
        }
    }

    /// Takes the variables tried under other types back to the types they
    /// had and their statements planned again under them: the plan is as
    /// it was when [`Self::replanned`] said `replanned`, which it says
    /// again (where it said no, the printer kept is printed:
    /// [`Self::printed`]).
    pub(super) fn restored(&mut self, replanned: bool) {
        self.replanned = replanned;
        if replanned {
            self.kept = None;
        }
    }

    /// Whether a variable was retyped or a statement planned again since
    /// the plan was made ([`Self::retype`], [`Self::replan`]).
    pub(super) const fn replanned(&self) -> bool {
        self.replanned
    }

    /// The function as [`planned`] prints it following the plan, where no
    /// variable was retyped nor statement planned again
    /// ([`Self::replanned`]): the walk that made the plan printed the body
    /// so (each conversion as the rules decide it, its variables of their
    /// L2 types), and the printer is as that walk left it.
    ///
    /// # Errors
    ///
    /// The printer refuses the function.
    pub(super) fn printed(self) -> Result<Printed, PrintError> {
        let printer = self.kept.map_or(self.printer, |kept| *kept);
        printer.finish_with(Some(self.body))
    }

    /// The plan so far.
    pub fn plan(&self) -> &Plan {
        &self.printer.ledger.plan
    }

    /// The plan.
    pub fn into_plan(self) -> Plan {
        self.printer.ledger.plan
    }

    /// The function planned.
    pub(super) const fn function(&self) -> &'a Function {
        self.printer.f
    }

    /// Whether variable `var` prints now as one of type `ty` would: the
    /// same C type, spelled the same.
    pub(super) fn spelled_as(&mut self, var: VarId, ty: &Type) -> bool {
        let printer = &mut self.printer;
        let id = printer.types.intern(ty.clone());
        let Some(now) = printer.var_ty(var) else {
            return false;
        };
        if now == id {
            return true;
        }
        let (Ok(now), Ok(ty)) = (printer.cty(now), printer.cty(id)) else {
            return false;
        };
        matches!((printer.key(now), printer.key(ty)), (Ok(a), Ok(b)) if a == b)
    }

    /// Variable `var` printed as of type `ty` from now on (`None`: its L2
    /// type). The statements already planned keep their plans
    /// ([`Self::replan`]).
    pub fn retype(&mut self, var: VarId, ty: Option<Type>) {
        self.keep_printer();
        self.replanned = true;
        if let Some(ty) = ty {
            let id = self.printer.types.intern(ty.clone());
            self.printer.var_types.insert(var, id);
            self.printer.ledger.plan.types.insert(var, ty);
        } else {
            self.printer.var_types.remove(&var);
            self.printer.ledger.plan.types.remove(&var);
        }
    }

    /// Statements `ids` planned again where the plan printed them, each
    /// without the statements it holds (they keep their plans).
    ///
    /// # Errors
    ///
    /// The printer refuses one of them (as it is now typed).
    pub fn replan(&mut self, ids: &[StmtId]) -> Result<(), PrintError> {
        self.replanned |= !ids.is_empty();
        for &id in ids {
            let site = self.printer.ledger.again(id).unwrap_or_default();
            self.printer.replan(id, site)?;
        }
        Ok(())
    }
}

/// `function` as [`super::shown`] gives it, as C printed under `style`
/// following `plan` (made for the same function, declarations, style,
/// image and view): as [`super::function`] prints it, with the variables'
/// types `plan` chose ([`Plan::types`]) and its conversions checked
/// ([`super::Counts::unplanned`]).
///
/// # Errors
///
/// The printer refuses the function.
pub fn planned(
    function: &Function,
    declarations: &Declarations,
    style: &Style,
    image: &dyn Image,
    mode: super::Mode,
    plan: Plan,
) -> Result<Printed, PrintError> {
    Printer::started(
        function,
        declarations,
        style,
        image,
        mode,
        Ledger::following(plan),
    )?
    .finish()
}

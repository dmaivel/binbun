//! `CDocument.l2`: the L2 a function's C was printed from, exported once as
//! plain data that `binbun.ir` makes its records of (`binbun/ir.py`'s
//! `_build`). The one module of the wheel that knows L2's types: a change
//! to the engine's L2 is a change here and in `ir.py`'s schema.
//!
//! Only what the function does is exported: the statements of its body and
//! of the blocks they hold, and the expressions, variables and calls those
//! use; a node a pass rewrote and left unused is not. The payload is a
//! dict:
//!
//! - `stamp`: the decompilation's identity, the same for every document
//!   printed from it (renames and comments reprint it; a retype or a
//!   re-analysis makes another).
//! - `parameters` (variable ids), `returns` (a type id or `None`),
//!   `variadic`, `body` (statement ids).
//! - `variables`: id → `(kind, where, name, type, evidence, origins,
//!   identity, ordinal)`.
//! - `types`: by id, `(kind, name, width, detail)`.
//! - `exprs`: id → `(kind, *fields)`; `widths`: id → bits.
//! - `stmts`: id → `(kind, *fields)`.
//! - `addresses` and `origins`: `"expr N"` or `"stmt N"` → the
//!   instructions it came from, its origins as text.
//! - `lines`: statement id → the lines of the C its own tokens are on.
//! - `indices`: expression id → the signed values the engine proved for it
//!   as an index of an access (`Function::indices`), `(lo, hi)`.
//! - `strings`: expression id → the string literal the C prints for it.
//! - `assumptions`: the checks the assumptions hid, `(kind, address)`.
//!
//! A call's record ends with its callee's name, where it has one.
//!
//! A run's recording ([`recording`]) is a dict too: `entry`, `stop`,
//! `statements` (id → `(count, occurrences)`), `iterations`, `calls`;
//! the run's own also `writes` (`(count, writes)`). A value is `(width,
//! bits, text)`, `bits` `None` where any bit is unknown.
//!
//! Where the variables are ([`locations`], `L2.locations`) is a dict:
//! `rows` (`(variable, start, end, place, parts)`, `parts` `("register",
//! name, register, bit, width)` (the piece's name, its register's) or
//! `("stack", offset, size)` from the entry stack pointer),
//! `stack_pointer` (`(address, end, base)`, `base` `None`,
//! `("entry", offset)` or `("register", name, offset)`), `saves`
//! (`(register, offset, size)`) and `accesses` (`(address, slot, offset,
//! size, "load" or "store")`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use binbun::lift::piece_name;
use binbun::locations::{Base, Locations, Source};
use binbun::run::{self as running, CalleeKind, How, Need, Recording, Stop, show};
use binbun_ast::ir::{
    Arm, Call, CallSite, Callee, CatchType, Escape, ExceptionValue, Expr, ExprId, Function as Ast,
    Handler, HandlerKind, Logical, Node, Origin, Place, SehFilter, Stmt, StmtId, Update, VarId,
    VarKind,
};
use binbun_ast::types::{Evidence, Type};
use binbun_ast::verify::expr_width;
use binbun_decompile::range::Values;
use binbun_loader::Image;
use binbun_print::document::TokenKind;
use binbun_semantics::Declarations;
use binbun_semantics::bits::Bits;
use binbun_semantics::interpret::Value;
use binbun_semantics::ir::{
    Binary, Flag, FloatOp, FloatOutput, Format, LaneOp, RegisterId, Trap, Unary,
};
use binbun_session::provenance::node_addresses;
use binbun_session::{Document, Variable as Identity};
use binbun_ssa::ir::Unknown;
use pyo3::IntoPyObjectExt;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyInt};

use crate::facts::stop_word;

/// What the export reads besides the document: the architecture's names
/// of registers and intrinsics, each type's C name, each variable's name
/// as printed.
pub(crate) struct Names<'a> {
    /// The architecture's declarations, if known.
    pub(crate) declarations: Option<&'static Declarations>,
    /// Each type's C name, by id (`None` where it has none).
    pub(crate) types: &'a [Option<String>],
    /// Each variable's name as the C prints it.
    pub(crate) printed: &'a BTreeMap<VarId, String>,
    /// The name of a function at an address (`(address, false)`) or of the
    /// import whose slot is at one (`(slot, true)`), if it has one.
    pub(crate) callee: &'a dyn Fn(u64, bool) -> Option<String>,
}

/// The nodes the function's body reaches.
#[derive(Default)]
struct Live {
    /// The statements, in the order the body holds them.
    stmts: Vec<StmtId>,
    /// The expressions.
    exprs: BTreeSet<ExprId>,
    /// The variables they read, write or take the address of.
    vars: BTreeSet<VarId>,
}

impl Live {
    /// Every node reachable from `l2`'s body.
    fn of(l2: &Ast) -> Self {
        let mut live = Self::default();
        live.vars.extend(l2.parameters.iter().copied());
        // Depth first, in order: a block's statements, each followed by
        // the blocks it holds.
        let mut work: Vec<StmtId> = l2.body.iter().rev().copied().collect();
        while let Some(id) = work.pop() {
            let Some(stmt) = l2.stmt(id) else { continue };
            live.stmts.push(id);
            for root in stmt.roots() {
                live.expr(l2, root);
            }
            for place in stmt.places() {
                if let Place::Var(var) = *place {
                    live.vars.insert(var);
                }
            }
            let held: Vec<StmtId> = stmt.blocks().flatten().copied().collect();
            work.extend(held.into_iter().rev());
        }
        live
    }

    /// Expression `root` and those it uses.
    fn expr(&mut self, l2: &Ast, root: ExprId) {
        let mut work = vec![root];
        while let Some(id) = work.pop() {
            if !self.exprs.insert(id) {
                continue;
            }
            let Some(expr) = l2.expr(id) else { continue };
            if let Expr::Var(var) | Expr::AddressOf(var) | Expr::Assign { var, .. } = *expr {
                self.vars.insert(var);
            }
            work.extend(expr.operands(l2));
        }
    }
}

/// `l2` of `document` as `binbun.ir`'s payload.
pub(crate) fn export<'py>(
    py: Python<'py>,
    document: &Document,
    names: &Names<'_>,
) -> PyResult<Bound<'py, PyDict>> {
    let decompiled = &document.decompiled;
    let l2 = &decompiled.l2;
    let live = Live::of(l2);
    let out = PyDict::new(py);
    out.set_item("stamp", Arc::as_ptr(decompiled) as usize)?;
    out.set_item("parameters", ids(&l2.parameters))?;
    out.set_item("returns", l2.returns.map(|t| t.0))?;
    out.set_item("variadic", l2.variadic)?;
    out.set_item("body", stmt_ids(&l2.body))?;

    let variables = PyDict::new(py);
    for &var in &live.vars {
        if let Some(value) = variable(py, document, var, names)? {
            variables.set_item(var.0, value)?;
        }
    }
    out.set_item("variables", variables)?;

    let types = l2
        .types
        .iter()
        .map(|(id, ty)| {
            let name = usize::try_from(id.0)
                .ok()
                .and_then(|i| names.types.get(i).cloned().flatten());
            type_record(py, ty, name, l2.types.width(id))
        })
        .collect::<PyResult<Vec<_>>>()?;
    out.set_item("types", types)?;

    let exprs = PyDict::new(py);
    let widths = PyDict::new(py);
    let mut known: BTreeMap<ExprId, u16> = BTreeMap::new();
    // Ascending: an operand's id is below its user's, so its width is
    // known first.
    for &id in &live.exprs {
        let Some(expr) = l2.expr(id) else { continue };
        if let Ok(width) = expr_width(l2, expr, &mut |operand| {
            known.get(&operand).copied().ok_or_else(String::new)
        }) {
            known.insert(id, width);
            widths.set_item(id.0, width)?;
        }
        exprs.set_item(id.0, expr_record(py, l2, expr, names)?)?;
    }
    out.set_item("exprs", exprs)?;
    out.set_item("widths", widths)?;

    let stmts = PyDict::new(py);
    for &id in &live.stmts {
        if let Some(stmt) = l2.stmt(id) {
            stmts.set_item(id.0, stmt_record(py, stmt, names)?)?;
        }
    }
    out.set_item("stmts", stmts)?;

    facts(py, &out, document, &live)?;
    provenance(py, &out, document, &live, names)?;
    Ok(out)
}

/// What the engine proved and assumed of the nodes of `live`, into `out`:
/// `indices`, `strings`, `assumptions`.
fn facts(
    py: Python<'_>,
    out: &Bound<'_, PyDict>,
    document: &Document,
    live: &Live,
) -> PyResult<()> {
    let decompiled = &document.decompiled;
    let l2 = &decompiled.l2;
    let indices = PyDict::new(py);
    for (id, values) in &l2.indices {
        if live.exprs.contains(id) {
            indices.set_item(id.0, *values)?;
        }
    }
    out.set_item("indices", indices)?;

    let strings = PyDict::new(py);
    for span in &document.spans {
        if span.kind == TokenKind::String
            && let Some(Node::Expr(id)) = span.node
            && let Some(text) = document.text.get(span.range.clone())
        {
            strings.set_item(id.0, text)?;
        }
    }
    out.set_item("strings", strings)?;

    let assumed = &decompiled.stats.assumed;
    let kinds = [
        "dereferenced",
        "aligned",
        "authenticated",
        "float_controls",
        "float_results",
        "empty_x87",
        "stack_protector",
    ];
    let mut sites = assumed.sites.iter();
    let mut assumptions = Vec::new();
    for (kind, &count) in kinds.iter().zip(&assumed.kinds) {
        assumptions.extend(sites.by_ref().take(count).map(|&site| (*kind, site)));
    }
    out.set_item("assumptions", assumptions)
}

/// Where the nodes of `live` came from and where the C prints them, into
/// `out`: `addresses`, `origins`, `lines`.
fn provenance(
    py: Python<'_>,
    out: &Bound<'_, PyDict>,
    document: &Document,
    live: &Live,
    names: &Names<'_>,
) -> PyResult<()> {
    let l2 = &document.decompiled.l2;
    let l1 = &document.decompiled.l1;
    let addresses = PyDict::new(py);
    let origins = PyDict::new(py);
    let nodes = live
        .exprs
        .iter()
        .map(|&e| Node::Expr(e))
        .chain(live.stmts.iter().map(|&s| Node::Stmt(s)));
    for node in nodes {
        let key = match node {
            Node::Expr(e) => format!("expr {}", e.0),
            Node::Stmt(s) => format!("stmt {}", s.0),
            Node::Var(_) | Node::Type(_) => continue,
        };
        let made = node_addresses(node, l2, l1);
        if !made.is_empty() {
            addresses.set_item(&key, made)?;
        }
        let own = match node {
            Node::Expr(e) => l2.provenance.expr(e),
            Node::Stmt(s) => l2.provenance.stmt(s),
            Node::Var(_) | Node::Type(_) => &[],
        };
        if !own.is_empty() {
            let text: Vec<String> = own
                .iter()
                .map(|o| origin_text(o, names.declarations))
                .collect();
            origins.set_item(&key, text)?;
        }
    }
    out.set_item("addresses", addresses)?;
    out.set_item("origins", origins)?;

    let mut lines: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
    for (s, span) in document.spans.iter().enumerate() {
        if let Some(Node::Stmt(id)) = span.node
            && let Some(line) = document.provenance.line_of_span(s)
        {
            lines.entry(id.0).or_default().insert(line);
        }
    }
    let by_stmt = PyDict::new(py);
    for (id, on) in lines {
        by_stmt.set_item(id, on.into_iter().collect::<Vec<_>>())?;
    }
    out.set_item("lines", by_stmt)
}

/// Variable ids as numbers.
fn ids(vars: &[VarId]) -> Vec<u32> {
    vars.iter().map(|v| v.0).collect()
}

/// What is known of an expression where a statement runs: its width, and
/// its values read signed and unsigned, `(lo, hi)` each; `None` where
/// nothing is.
pub(crate) type Known = Option<(u16, (i128, i128), (i128, i128))>;

/// [`Known`] of each of `exprs` where statement `stmt` of `document`'s L2
/// runs (`binbun_decompile::range::Values::at`).
pub(crate) fn ranges(document: &Document, stmt: u32, exprs: &[u32]) -> Vec<Known> {
    let l2 = &document.decompiled.l2;
    let values = Values::new(l2);
    exprs
        .iter()
        .map(|&expr| {
            values
                .at(StmtId(stmt), ExprId(expr))
                .filter(binbun_decompile::range::Bounds::known)
                .map(|b| {
                    (
                        b.width,
                        (b.signed.lo, b.signed.hi),
                        (b.unsigned.lo, b.unsigned.hi),
                    )
                })
        })
        .collect()
}

/// `run`'s recording as `binbun.ir`'s payload: the C's, with the run's
/// writes.
pub(crate) fn recording<'py>(py: Python<'py>, run: &running::Run) -> PyResult<Bound<'py, PyDict>> {
    let out = recorded(py, &run.c)?;
    let writes = run
        .writes
        .shown
        .iter()
        .map(|write| {
            (
                write.function,
                write.statement.map(|s| s.0),
                write.address,
                run_value(py, &write.value)?,
            )
                .into_bound_py_any(py)
        })
        .collect::<PyResult<Vec<_>>>()?;
    out.set_item("writes", (run.writes.count, writes))?;
    Ok(out)
}

/// One function's `recording` as a payload (a callee's stepped into too).
fn recorded<'py>(py: Python<'py>, recording: &Recording) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("entry", recording.entry)?;
    out.set_item("stop", stop_record(py, &recording.stop, recording.at)?)?;
    let statements = PyDict::new(py);
    for (id, trace) in &recording.statements {
        let shown = trace
            .shown
            .iter()
            .map(|occurrence| {
                let values = occurrence
                    .values
                    .iter()
                    .map(|v| run_value(py, v))
                    .collect::<PyResult<Vec<_>>>()?;
                (
                    occurrence.iteration,
                    values,
                    occurrence.decided,
                    occurrence.profile,
                )
                    .into_bound_py_any(py)
            })
            .collect::<PyResult<Vec<_>>>()?;
        statements.set_item(id.0, (trace.count, shown))?;
    }
    out.set_item("statements", statements)?;
    let iterations = PyDict::new(py);
    for (id, count) in &recording.iterations {
        iterations.set_item(id.0, count)?;
    }
    out.set_item("iterations", iterations)?;
    let calls = recording
        .calls
        .iter()
        .map(|call| {
            let site = match call.at {
                CallSite::Stmt(s) => format!("stmt {}", s.0),
                CallSite::Expr(e) => format!("expr {}", e.0),
            };
            let arguments = call
                .arguments
                .iter()
                .map(|v| run_value(py, v))
                .collect::<PyResult<Vec<_>>>()?;
            let result = call.result.as_ref().map(|v| run_value(py, v)).transpose()?;
            let (how, inner) = match &call.how {
                How::Stepped(inner) => ("stepped", Some(recorded(py, inner)?)),
                How::Stubbed => ("stubbed", None),
                How::Stopped => ("stopped", None),
            };
            (
                site,
                callee_record(&call.callee),
                arguments,
                result,
                how,
                inner,
            )
                .into_bound_py_any(py)
        })
        .collect::<PyResult<Vec<_>>>()?;
    out.set_item("calls", calls)?;
    Ok(out)
}

/// A run's `value`: `(width, bits, text)`.
fn run_value<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    let bits = value.known().map(|bits| int(py, &bits)).transpose()?;
    (value.width(), bits, show(value)).into_bound_py_any(py)
}

/// A call's target: `(address, name, kind)`.
fn callee_record(callee: &running::Callee) -> (u64, Option<String>, &'static str) {
    let kind = match callee.kind {
        CalleeKind::Function(_) => "function",
        CalleeKind::Import => "import",
        CalleeKind::SystemCall => "system_call",
        CalleeKind::Unresolved => "unresolved",
    };
    (callee.address, callee.name.clone(), kind)
}

/// How a run ended, at statement `at`: `(kind, detail, statement, address,
/// write, callee, need, value)`.
fn stop_record<'py>(
    py: Python<'py>,
    stop: &Stop,
    at: Option<StmtId>,
) -> PyResult<Bound<'py, PyAny>> {
    let (address, write) = if let Stop::Fault { address, write, .. } = *stop {
        (Some(address), Some(write))
    } else {
        (None, None)
    };
    let (callee, need) = if let Stop::NeedsStub { callee, need } = stop {
        let need = match need {
            Need::Import => "import",
            Need::SystemCall => "system_call",
            Need::Unresolved => "unresolved",
            Need::Depth => "depth",
            Need::Interface => "interface",
        };
        (Some(callee_record(callee)), Some(need))
    } else {
        (None, None)
    };
    let value = if let Stop::Returned(Some(value)) = stop {
        Some(run_value(py, value)?)
    } else {
        None
    };
    (
        stop_word(stop),
        stop.to_string(),
        at.map(|s| s.0),
        address,
        write,
        callee,
        need,
        value,
    )
        .into_bound_py_any(py)
}

/// The text of node `node` (`"expr 12"`, `"stmt 3"`) of `document`'s L2,
/// in L2's own form (`binbun_ast::text`), if it has that node.
pub(crate) fn l2_node_text(
    document: &Document,
    declarations: &Declarations,
    node: &str,
) -> Option<String> {
    let l2 = &document.decompiled.l2;
    let (kind, number) = node.split_once(' ')?;
    let number: u32 = number.parse().ok()?;
    match kind {
        "expr" => {
            let id = ExprId(number);
            l2.expr(id)?;
            Some(binbun_ast::text::print_expr(l2, declarations, id))
        }
        "stmt" => {
            let id = StmtId(number);
            l2.stmt(id)?;
            Some(binbun_ast::text::print_stmt(l2, declarations, id))
        }
        _ => None,
    }
}

/// Statement ids as numbers.
fn stmt_ids(block: &[StmtId]) -> Vec<u32> {
    block.iter().map(|s| s.0).collect()
}

/// Expression ids as numbers.
fn expr_ids(exprs: &[ExprId]) -> Vec<u32> {
    exprs.iter().map(|e| e.0).collect()
}

/// `bits` as a Python `int` (unsigned).
fn int<'py>(py: Python<'py>, bits: &Bits) -> PyResult<Bound<'py, PyAny>> {
    let bytes: Vec<u8> = bits.to_le_bytes().collect();
    if let Some(low) = word_of(&bytes) {
        return low.into_bound_py_any(py);
    }
    py.get_type::<PyInt>()
        .call_method1("from_bytes", (bytes, "little"))
}

/// `bytes` (little-endian) as a `u128`, if there are at most 16.
fn word_of(bytes: &[u8]) -> Option<u128> {
    let mut word = [0u8; 16];
    word.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(u128::from_le_bytes(word))
}

/// The first `arity` of `operands`, as numbers.
fn used(operands: &[ExprId; 3], arity: usize) -> Vec<u32> {
    operands.iter().take(arity).map(|e| e.0).collect()
}

/// Function `locations` (of `image`, whose architecture's registers
/// `declarations` are) as `binbun.ir`'s payload ([the module](self)).
pub(crate) fn locations<'py>(
    py: Python<'py>,
    image: &Image<'_>,
    declarations: Option<&Declarations>,
    locations: &Locations,
) -> PyResult<Bound<'py, PyDict>> {
    let name = |register: RegisterId, offset: u16, width: u16| {
        piece_name(image, register, offset, width).unwrap_or_else(|| format!("#{}", register.0))
    };
    let whole = |register: RegisterId| {
        declarations
            .and_then(|d| d.info(register))
            .map_or_else(|| format!("#{}", register.0), |info| info.name.to_owned())
    };
    let out = PyDict::new(py);
    let rows = locations
        .rows()
        .iter()
        .map(|row| {
            let (text, parts) = match row.place {
                Source::Register(piece) => {
                    let named = name(piece.register, piece.offset, piece.width);
                    let parts = (
                        "register",
                        named.clone(),
                        whole(piece.register),
                        piece.offset,
                        piece.width,
                    )
                        .into_bound_py_any(py)?;
                    (named, parts)
                }
                Source::Stack { offset, bytes } => (
                    stack_text(offset),
                    ("stack", offset, bytes).into_bound_py_any(py)?,
                ),
            };
            (row.variable.0, row.start, row.end, text, parts).into_bound_py_any(py)
        })
        .collect::<PyResult<Vec<_>>>()?;
    out.set_item("rows", rows)?;
    let table = locations.stack_pointer();
    let stack_pointer = table
        .rows()
        .iter()
        .map(|row| {
            let base = match row.stack_pointer {
                None => py.None().into_bound(py),
                Some(Base::Entry(offset)) => ("entry", offset).into_bound_py_any(py)?,
                Some(Base::Register { register, offset }) => {
                    ("register", whole(register), offset).into_bound_py_any(py)?
                }
            };
            (row.address, row.next, base).into_bound_py_any(py)
        })
        .collect::<PyResult<Vec<_>>>()?;
    out.set_item("stack_pointer", stack_pointer)?;
    let saves: Vec<(String, i64, u16)> = table
        .saves()
        .iter()
        .map(|save| (whole(save.register), save.offset, save.bytes))
        .collect();
    out.set_item("saves", saves)?;
    let accesses: Vec<(u64, u32, i64, u16, &str)> = locations
        .accesses()
        .iter()
        .map(|access| {
            let kind = if access.store { "store" } else { "load" };
            (
                access.address,
                access.slot,
                access.offset,
                access.bytes,
                kind,
            )
        })
        .collect();
    out.set_item("accesses", accesses)?;
    Ok(out)
}

/// A place on the stack as text: `[entry_sp-0x18]`, from the stack
/// pointer on entry.
fn stack_text(offset: i64) -> String {
    if offset < 0 {
        format!("[entry_sp-{:#x}]", offset.unsigned_abs())
    } else {
        format!("[entry_sp+{offset:#x}]")
    }
}

/// Register `id`'s name (`#n` where the architecture does not say).
fn register(id: RegisterId, declarations: Option<&Declarations>) -> String {
    declarations
        .and_then(|d| d.info(id))
        .map_or_else(|| format!("#{}", id.0), |info| info.name.to_owned())
}

/// `origin` as text, as variables' identities write them (`value 12`,
/// `instruction 0x4012a0`, `register rdi`, `slot -24`), and `held rax`
/// for a register a value was held in.
fn origin_text(origin: &Origin, declarations: Option<&Declarations>) -> String {
    match *origin {
        Origin::Value(value) => format!("value {}", value.0),
        Origin::Instruction(address) => format!("instruction {address:#x}"),
        Origin::Register(id) => format!("register {}", register(id, declarations)),
        Origin::Held(id) => format!("held {}", register(id, declarations)),
        Origin::Slot { offset, .. } => format!("slot {offset}"),
        Origin::Block(block) => format!("block {}", block.0),
        Origin::Absorbed(block) => format!("absorbed {}", block.0),
        Origin::Proved => "proved".to_owned(),
    }
}

/// Variable `var` of `document`'s L2: `(kind, where, name, type, evidence,
/// origins, identity, ordinal)`.
fn variable<'py>(
    py: Python<'py>,
    document: &Document,
    var: VarId,
    names: &Names<'_>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let l2 = &document.decompiled.l2;
    let Some(variable) = l2.var(var) else {
        return Ok(None);
    };
    let declarations = names.declarations;
    let (kind, at): (&str, Bound<'py, PyAny>) = match variable.kind {
        VarKind::Parameter => (
            "parameter",
            l2.parameters
                .iter()
                .position(|&p| p == var)
                .into_bound_py_any(py)?,
        ),
        VarKind::Local => ("local", py.None().into_bound(py)),
        VarKind::Global(address) => ("global", address.into_bound_py_any(py)?),
        VarKind::Frame(offset) => ("frame", offset.into_bound_py_any(py)?),
        VarKind::Environment(id) => (
            "environment",
            register(id, declarations).into_bound_py_any(py)?,
        ),
    };
    let name = names
        .printed
        .get(&var)
        .map(String::as_str)
        .or_else(|| document.default_name(var))
        .or_else(|| variable.name.as_ref().map(|n| n.text.as_str()));
    let origins: Vec<String> = variable
        .origins
        .iter()
        .map(|o| origin_text(o, declarations))
        .collect();
    let identity = declarations.and_then(|d| Identity::of(l2, var, d));
    let record = (
        kind,
        at,
        name,
        variable.ty.0,
        evidence(variable.evidence),
        origins,
        identity.as_ref().map(|i| i.origins.clone()),
        identity.map(|i| i.ordinal),
    );
    Ok(Some(record.into_bound_py_any(py)?))
}

/// `evidence`'s name.
const fn evidence(evidence: Evidence) -> &'static str {
    match evidence {
        Evidence::Default => "default",
        Evidence::Deduced => "deduced",
        Evidence::DeclaredPointer => "declared_pointer",
        Evidence::Declared => "declared",
    }
}

/// `format`'s name.
const fn format(format: Format) -> &'static str {
    match format {
        Format::Half => "half",
        Format::Single => "single",
        Format::Double => "double",
        Format::Extended => "extended",
    }
}

/// Type `ty` (C name `name`, `width` bits): `(kind, name, width, detail)`.
fn type_record<'py>(
    py: Python<'py>,
    ty: &Type,
    name: Option<String>,
    width: Option<u64>,
) -> PyResult<Bound<'py, PyAny>> {
    let (kind, detail): (&str, Bound<'py, PyAny>) = match ty {
        Type::Bits(_) => ("bits", py.None().into_bound(py)),
        Type::Int(_) => ("int", py.None().into_bound(py)),
        Type::UInt(_) => ("uint", py.None().into_bound(py)),
        Type::Char { signed } => ("char", signed.into_bound_py_any(py)?),
        Type::Bool(_) => ("bool", py.None().into_bound(py)),
        Type::Float(f) => ("float", format(*f).into_bound_py_any(py)?),
        Type::Pointer(to) => ("pointer", to.map(|t| t.0).into_bound_py_any(py)?),
        Type::Code(signature) => (
            "code",
            (
                signature.parameters.iter().map(|t| t.0).collect::<Vec<_>>(),
                signature.returns.map(|t| t.0),
                signature.variadic,
            )
                .into_bound_py_any(py)?,
        ),
        Type::Struct(aggregate) | Type::Union(aggregate) => (
            if matches!(ty, Type::Struct(_)) {
                "struct"
            } else {
                "union"
            },
            (
                aggregate.name.clone(),
                aggregate.size,
                aggregate
                    .fields
                    .iter()
                    .map(|f| (f.offset, f.ty.0, f.name.clone()))
                    .collect::<Vec<_>>(),
            )
                .into_bound_py_any(py)?,
        ),
        Type::Array { element, length } => ("array", (element.0, *length).into_bound_py_any(py)?),
        Type::Vector { lanes, element } => ("vector", (*lanes, element.0).into_bound_py_any(py)?),
        Type::Enum(enumeration) => (
            "enum",
            (
                enumeration.name.clone(),
                enumeration.signed,
                enumeration.flags,
                enumeration.constants.clone(),
            )
                .into_bound_py_any(py)?,
        ),
    };
    (kind, name, width, detail).into_bound_py_any(py)
}

/// `op`'s name.
const fn unary(op: Unary) -> &'static str {
    match op {
        Unary::Not => "not",
        Unary::Neg => "neg",
        Unary::Popcount => "popcount",
        Unary::LeadingZeros => "leading_zeros",
        Unary::TrailingZeros => "trailing_zeros",
        Unary::ByteSwap => "byte_swap",
        Unary::EvenParity8 => "even_parity8",
    }
}

/// `op`'s name.
const fn binary(op: Binary) -> &'static str {
    match op {
        Binary::Add => "add",
        Binary::Sub => "sub",
        Binary::Mul => "mul",
        Binary::UDiv => "udiv",
        Binary::URem => "urem",
        Binary::SDiv => "sdiv",
        Binary::SRem => "srem",
        Binary::And => "and",
        Binary::Or => "or",
        Binary::Xor => "xor",
        Binary::Shl => "shl",
        Binary::LShr => "lshr",
        Binary::AShr => "ashr",
        Binary::Rol => "rol",
        Binary::Ror => "ror",
        Binary::Eq => "eq",
        Binary::Ne => "ne",
        Binary::ULt => "ult",
        Binary::ULe => "ule",
        Binary::SLt => "slt",
        Binary::SLe => "sle",
    }
}

/// `op`'s name.
const fn flag(op: Flag) -> &'static str {
    match op {
        Flag::AddCarry => "add_carry",
        Flag::AddOverflow => "add_overflow",
        Flag::SubBorrow => "sub_borrow",
        Flag::SubOverflow => "sub_overflow",
        Flag::NibbleCarry => "nibble_carry",
    }
}

/// `op` as text: an operator's name (`add`), or one with its parameters
/// (`extract 0 8`, `sext 32`).
fn lane_op(op: LaneOp) -> String {
    match op {
        LaneOp::Unary(op) => unary(op).to_owned(),
        LaneOp::Binary(op) => binary(op).to_owned(),
        LaneOp::Extract { offset, width } => format!("extract {offset} {width}"),
        LaneOp::Extend { signed, width } => {
            format!("{} {width}", if signed { "sext" } else { "zext" })
        }
        LaneOp::Select => "select".to_owned(),
    }
}

/// `op` as text: its name, with its parameters (`to_int signed 32`).
fn float_op(op: FloatOp) -> String {
    let sign = |signed: bool| if signed { "signed" } else { "unsigned" };
    match op {
        FloatOp::Add => "add".to_owned(),
        FloatOp::Sub => "sub".to_owned(),
        FloatOp::Mul => "mul".to_owned(),
        FloatOp::Div => "div".to_owned(),
        FloatOp::Sqrt => "sqrt".to_owned(),
        FloatOp::MulAdd => "mul_add".to_owned(),
        FloatOp::RoundToIntegral => "round_to_integral".to_owned(),
        FloatOp::Compare { signaling } => {
            if signaling {
                "compare signaling".to_owned()
            } else {
                "compare".to_owned()
            }
        }
        FloatOp::Convert(to) => format!("convert {}", format(to)),
        FloatOp::FromInt { signed } => format!("from_int {}", sign(signed)),
        FloatOp::ToInt { signed, width } => format!("to_int {} {width}", sign(signed)),
    }
}

/// What made an unknown value, as text (`architecture 0x401000 rax`,
/// `call 0x401010 rcx`, `parameter`).
fn unknown(why: Unknown, declarations: Option<&Declarations>) -> String {
    let named = |id: Option<RegisterId>| {
        id.map_or_else(String::new, |id| format!(" {}", register(id, declarations)))
    };
    match why {
        Unknown::Architecture {
            address, register, ..
        } => format!("architecture {address:#x}{}", named(register)),
        Unknown::Parameter => "parameter".to_owned(),
        Unknown::Call { address, register } => {
            format!("call {address:#x}{}", named(Some(register)))
        }
        Unknown::Landing => "landing".to_owned(),
        Unknown::Leftover => "leftover".to_owned(),
        Unknown::Entry { register } => format!("entry{}", named(register)),
        Unknown::Unwritten => "unwritten".to_owned(),
        Unknown::Lowering => "lowering".to_owned(),
    }
}

/// `value`'s name.
const fn exception(value: ExceptionValue) -> &'static str {
    match value {
        ExceptionValue::Object => "object",
        ExceptionValue::Selector => "selector",
        ExceptionValue::Code => "code",
        ExceptionValue::Abnormal => "abnormal",
    }
}

/// `call`: `(callee, arguments, signature, variadic, name)`, the callee
/// `("address", a)`, `("import", slot)` or `("computed", expr)`.
fn call_record<'py>(
    py: Python<'py>,
    call: &Call,
    names: &Names<'_>,
) -> PyResult<Bound<'py, PyAny>> {
    let (callee, name) = match call.callee {
        Callee::Address(address) => (
            ("address", address).into_bound_py_any(py)?,
            (names.callee)(address, false),
        ),
        Callee::Import(slot) => (
            ("import", slot).into_bound_py_any(py)?,
            (names.callee)(slot, true),
        ),
        Callee::Expr(id) => (("computed", id.0).into_bound_py_any(py)?, None),
    };
    (
        callee,
        expr_ids(&call.arguments),
        call.signature.0,
        call.variadic.iter().map(|t| t.0).collect::<Vec<_>>(),
        name,
    )
        .into_bound_py_any(py)
}

/// `place`: `("var", var)` or `("memory", address, type)`.
fn place_record<'py>(py: Python<'py>, place: &Place) -> PyResult<Bound<'py, PyAny>> {
    match *place {
        Place::Var(var) => ("var", var.0).into_bound_py_any(py),
        Place::Memory { address, ty } => ("memory", address.0, ty.0).into_bound_py_any(py),
    }
}

/// `places` as records.
fn places<'py>(py: Python<'py>, places: &[Place]) -> PyResult<Vec<Bound<'py, PyAny>>> {
    places.iter().map(|p| place_record(py, p)).collect()
}

/// Expression `expr` of `l2`: `(kind, *fields)`.
fn expr_record<'py>(
    py: Python<'py>,
    l2: &Ast,
    expr: &Expr,
    names: &Names<'_>,
) -> PyResult<Bound<'py, PyAny>> {
    match *expr {
        Expr::Const(bits) => ("const", int(py, &bits)?).into_bound_py_any(py),
        Expr::Undefined(width, why, _) => {
            ("undefined", width, unknown(why, names.declarations)).into_bound_py_any(py)
        }
        Expr::Var(var) => ("var", var.0).into_bound_py_any(py),
        Expr::AddressOf(var) => ("address_of", var.0).into_bound_py_any(py),
        Expr::Unary(op, a) => ("unary", unary(op), a.0).into_bound_py_any(py),
        Expr::Binary(op, a, b) => ("binary", binary(op), a.0, b.0).into_bound_py_any(py),
        Expr::Logical(op, a, b) => {
            let op = match op {
                Logical::And => "and",
                Logical::Or => "or",
            };
            ("logical", op, a.0, b.0).into_bound_py_any(py)
        }
        Expr::Flag(op, a, b, c) => ("flag", flag(op), a.0, b.0, c.0).into_bound_py_any(py),
        Expr::Extract {
            value,
            offset,
            width,
        } => ("extract", value.0, offset, width).into_bound_py_any(py),
        Expr::Concat { high, low } => ("concat", high.0, low.0).into_bound_py_any(py),
        Expr::Extend {
            signed,
            value,
            width,
        } => ("extend", signed, value.0, width).into_bound_py_any(py),
        Expr::Select {
            condition,
            then,
            otherwise,
        } => ("select", condition.0, then.0, otherwise.0).into_bound_py_any(py),
        Expr::Lanes {
            lanes,
            op,
            operands,
        } => {
            let operands = used(&operands, op.arity());
            ("lanes", lane_op(op), lanes, operands).into_bound_py_any(py)
        }
        Expr::Float {
            op,
            format: f,
            lanes,
            output,
            rounding,
            operands,
        } => {
            let output = match output {
                FloatOutput::Value => "value",
                FloatOutput::Status => "status",
            };
            (
                "float",
                float_op(op),
                format(f),
                lanes,
                output,
                rounding.0,
                used(&operands, op.arity()),
            )
                .into_bound_py_any(py)
        }
        Expr::Cast { value, ty } => ("cast", value.0, ty.0).into_bound_py_any(py),
        Expr::Load { address, ty } => ("load", address.0, ty.0).into_bound_py_any(py),
        Expr::Call(id) => match l2.call(id) {
            Some(call) => ("call", call_record(py, call, names)?).into_bound_py_any(py),
            None => ("other", "call").into_bound_py_any(py),
        },
        Expr::Assign { var, value } => ("assign", var.0, value.0).into_bound_py_any(py),
        Expr::Exception { value, width } => {
            ("exception", exception(value), width).into_bound_py_any(py)
        }
    }
}

/// `kind`'s name: `unresolved_jump`, `update add`, …
fn escape(kind: Escape) -> String {
    match kind {
        Escape::UnresolvedJump => "unresolved_jump".to_owned(),
        Escape::ForeignJump => "foreign_jump".to_owned(),
        Escape::OverlappingCode => "overlapping_code".to_owned(),
        Escape::NonStandardCall => "non_standard_call".to_owned(),
        Escape::StackTrick => "stack_trick".to_owned(),
        Escape::SystemCall => "system_call".to_owned(),
        Escape::Atomic => "atomic".to_owned(),
        Escape::Update(update) => format!(
            "update {}",
            match update {
                Update::Exchange => "exchange",
                Update::Add => "add",
                Update::Sub => "sub",
                Update::And => "and",
                Update::Or => "or",
                Update::Xor => "xor",
                Update::CompareExchange => "compare_exchange",
            }
        ),
    }
}

/// `trap`'s name.
fn trap(trap: Trap) -> String {
    match trap {
        Trap::Divide => "divide".to_owned(),
        Trap::InvalidInstruction => "invalid_instruction".to_owned(),
        Trap::Breakpoint => "breakpoint".to_owned(),
        Trap::Protection => "protection".to_owned(),
        Trap::Stack => "stack".to_owned(),
        Trap::FloatingPoint => "floating_point".to_owned(),
        Trap::Authentication => "authentication".to_owned(),
        Trap::Alignment => "alignment".to_owned(),
        Trap::Interrupt(n) => format!("interrupt {n}"),
    }
}

/// A C++ type a handler names: `(name, symbol, address)`.
fn catch_type(ty: &CatchType) -> (Option<String>, Option<String>, Option<u64>) {
    (ty.name.clone(), ty.symbol.clone(), ty.address)
}

/// `arm`: `(values, default, body, fallthrough)`.
fn arm_record<'py>(py: Python<'py>, arm: &Arm) -> PyResult<Bound<'py, PyAny>> {
    let values = arm
        .values
        .iter()
        .map(|v| int(py, v))
        .collect::<PyResult<Vec<_>>>()?;
    (values, arm.default, stmt_ids(&arm.body), arm.fallthrough).into_bound_py_any(py)
}

/// `handler`: `(kind, detail, body)`.
fn handler_record<'py>(py: Python<'py>, handler: &Handler) -> PyResult<Bound<'py, PyAny>> {
    let none = || py.None().into_bound(py);
    let (kind, detail): (&str, Bound<'py, PyAny>) = match &handler.kind {
        HandlerKind::Landing(address) => ("landing", address.into_bound_py_any(py)?),
        HandlerKind::Catch(ty) => ("catch", catch_type(ty).into_bound_py_any(py)?),
        HandlerKind::CatchAll => ("catch_all", none()),
        HandlerKind::Cleanup => ("cleanup", none()),
        HandlerKind::Unexpected(types) => (
            "unexpected",
            types
                .iter()
                .map(catch_type)
                .collect::<Vec<_>>()
                .into_bound_py_any(py)?,
        ),
        HandlerKind::Except(SehFilter::Constant(n)) => {
            ("except", ("constant", i64::from(*n)).into_bound_py_any(py)?)
        }
        HandlerKind::Except(SehFilter::Funclet(address)) => {
            ("except", ("funclet", *address).into_bound_py_any(py)?)
        }
        HandlerKind::Finally => ("finally", none()),
    };
    (kind, detail, stmt_ids(&handler.body)).into_bound_py_any(py)
}

/// Statement `stmt`: `(kind, *fields)`.
fn stmt_record<'py>(
    py: Python<'py>,
    stmt: &Stmt,
    names: &Names<'_>,
) -> PyResult<Bound<'py, PyAny>> {
    match stmt {
        Stmt::Assign { place, value } => {
            ("assign", place_record(py, place)?, value.0).into_bound_py_any(py)
        }
        Stmt::Call { results, call } => {
            ("call", places(py, results)?, call_record(py, call, names)?).into_bound_py_any(py)
        }
        Stmt::Intrinsic {
            results,
            intrinsic,
            inputs,
        } => {
            let name = names
                .declarations
                .and_then(|d| d.intrinsic(*intrinsic))
                .map_or_else(|| format!("#{}", intrinsic.0), |i| i.name.to_owned());
            ("intrinsic", places(py, results)?, name, expr_ids(inputs)).into_bound_py_any(py)
        }
        Stmt::Expr(e) => ("expr", e.0).into_bound_py_any(py),
        Stmt::If {
            condition,
            then,
            otherwise,
        } => ("if", condition.0, stmt_ids(then), stmt_ids(otherwise)).into_bound_py_any(py),
        Stmt::While { condition, body } => {
            ("while", condition.0, stmt_ids(body)).into_bound_py_any(py)
        }
        Stmt::DoWhile { body, condition } => {
            ("do_while", stmt_ids(body), condition.0).into_bound_py_any(py)
        }
        Stmt::For {
            init,
            condition,
            step,
            body,
        } => (
            "for",
            stmt_ids(init),
            condition.0,
            stmt_ids(step),
            stmt_ids(body),
        )
            .into_bound_py_any(py),
        Stmt::Switch { scrutinee, arms } => {
            let arms = arms
                .iter()
                .map(|a| arm_record(py, a))
                .collect::<PyResult<Vec<_>>>()?;
            ("switch", scrutinee.0, arms).into_bound_py_any(py)
        }
        Stmt::Break(target) => ("break", target.0).into_bound_py_any(py),
        Stmt::Continue(target) => ("continue", target.0).into_bound_py_any(py),
        Stmt::Label(label) => ("label", label.0).into_bound_py_any(py),
        Stmt::Goto(label) => ("goto", label.0).into_bound_py_any(py),
        Stmt::Return(value) => ("return", value.map(|v| v.0)).into_bound_py_any(py),
        Stmt::Trap(t) => ("trap", trap(*t)).into_bound_py_any(py),
        Stmt::Unreachable => ("unreachable",).into_bound_py_any(py),
        Stmt::Escape {
            kind,
            operands,
            results,
        } => (
            "escape",
            escape(*kind),
            expr_ids(operands),
            places(py, results)?,
        )
            .into_bound_py_any(py),
        Stmt::Try { body, handlers } => {
            let handlers = handlers
                .iter()
                .map(|h| handler_record(py, h))
                .collect::<PyResult<Vec<_>>>()?;
            ("try", stmt_ids(body), handlers).into_bound_py_any(py)
        }
        Stmt::VaStart { list } => ("va_start", place_record(py, list)?).into_bound_py_any(py),
    }
}

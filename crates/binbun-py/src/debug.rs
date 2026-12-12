//! `binbun.debugger`'s reads against the database
//! (`binbun_session::debug`): a frame's variables and their typed values
//! (`_frame_variables`, `_native._Value`), what an address is
//! (`_describer`, `_native._Describer`) and a signal's facts (`_triage`,
//! `_native._Triage`). `binbun/debugger.py` and `binbun/_helpers.py` make
//! the records of what crosses: Python's frames, functions, C lines and
//! allocations, by index, entry and number.

use std::sync::{Arc, Mutex, PoisonError};

use binbun::decompile::Assumptions;
use binbun_debugger::frames::{Frame, FrameRegisters, How, NAMES, REGISTERS, dwarf_number};
use binbun_debugger::target::Target;
use binbun_session::Session;
use binbun_session::debug::{self, AddressInfo, Describer, Error, Plain, Value};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::{PyIndexError, PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::database::{Database, Db};
use crate::debugger::{NativeTarget, mapping_data, raise};
use crate::errors::Raise;

/// `error` as the exception binbun raises for it.
fn value_error(py: Python<'_>, error: &Error) -> PyErr {
    let message = error.to_string();
    match error {
        Error::NotLive(_) => Raise::NotLive.err(py, message),
        Error::Stale => Raise::StaleHandle.err(py, message),
        Error::Memory { .. } => Raise::MemoryAccess.err(py, message),
        Error::Type(_) => PyTypeError::new_err(message),
        Error::NoMember(_) => PyKeyError::new_err(message),
        Error::Index(_) => PyIndexError::new_err(message),
        Error::Scope(_) => Raise::Debugger.err(py, message),
        Error::Target(error) => raise(py, error),
    }
}

/// `f` on `target`'s program, the GIL released; once it ended, every read
/// is stale (what was read belongs to a stop it left).
fn on<T: Send>(
    py: Python<'_>,
    target: &NativeTarget,
    f: impl FnOnce(&mut Target) -> Result<T, Error> + Send,
) -> PyResult<T> {
    py.detach(|| match target.lock().as_mut() {
        Some(target) => f(target),
        None => Err(Error::Stale),
    })
    .map_err(|error| value_error(py, &error))
}

/// The analysed session of `db`, if a database was given.
fn session_of(py: Python<'_>, db: Option<&Arc<Db>>) -> PyResult<Option<Arc<Session>>> {
    db.map(|db| db.analysed(py)).transpose()
}

/// A typed value of the program at a stop (`binbun.debugger.Value`'s
/// engine): each read takes the target.
#[pyclass(frozen, module = "binbun._native", name = "_Value")]
#[derive(Debug)]
pub(crate) struct NativeValue {
    target: Py<NativeTarget>,
    value: Value,
}

impl NativeValue {
    fn read<T: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Value, &mut Target) -> Result<T, Error> + Send,
    ) -> PyResult<T> {
        on(py, self.target.get(), |target| f(&self.value, target))
    }

    fn made(&self, py: Python<'_>, value: Value) -> Self {
        Self {
            target: self.target.clone_ref(py),
            value,
        }
    }
}

#[pymethods]
impl NativeValue {
    /// How it was reached (`req->codes[2]`).
    #[getter]
    fn name(&self) -> &str {
        self.value.name()
    }

    /// Its type's id in the L2 under no assumption.
    #[getter]
    const fn type_id(&self) -> u32 {
        self.value.type_id().0
    }

    /// Where it was read: a register, a stack place, else its address.
    #[getter]
    fn place(&self) -> Option<&str> {
        self.value.place()
    }

    /// Its live address, if in memory.
    #[getter]
    const fn address(&self) -> Option<u64> {
        self.value.address()
    }

    /// Whether a place holds it.
    #[getter]
    const fn live(&self) -> bool {
        self.value.is_live()
    }

    /// Its bytes, as read now.
    fn bytes(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        let bytes = self.read(py, Value::bytes)?;
        Ok(PyBytes::new(py, &bytes).unbind())
    }

    /// Its bytes as an integer's, and whether they are signed.
    fn integer(&self, py: Python<'_>) -> PyResult<(Py<PyBytes>, bool)> {
        let (bytes, signed) = self.read(py, Value::integer_bytes)?;
        Ok((PyBytes::new(py, &bytes).unbind(), signed))
    }

    /// Its value as a float.
    fn float(&self, py: Python<'_>) -> PyResult<f64> {
        self.read(py, Value::float)
    }

    /// Its member `name` (through a pointer to a struct too).
    fn member(&self, py: Python<'_>, name: &str) -> PyResult<Self> {
        let value = self.read(py, |value, target| value.member(target, name))?;
        Ok(self.made(py, value))
    }

    /// Its element `index` (of an array, or through a pointer).
    fn element(&self, py: Python<'_>, index: i64) -> PyResult<Self> {
        let value = self.read(py, |value, target| value.element(target, index))?;
        Ok(self.made(py, value))
    }

    /// What a pointer points to.
    fn deref(&self, py: Python<'_>) -> PyResult<Self> {
        let value = self.read(py, Value::deref)?;
        Ok(self.made(py, value))
    }

    /// The same value, reached as `name`.
    fn renamed(&self, py: Python<'_>, name: &str) -> Self {
        self.made(py, self.value.renamed(name))
    }

    /// Its text, C-like.
    fn text(&self, py: Python<'_>) -> PyResult<String> {
        self.read(py, Value::text)
    }

    /// Its value as plain data: a dict of a struct's members, a list of an
    /// array's elements, an int, a float, a vector's hex.
    fn plain(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let plain = self.read(py, Value::plain)?;
        plain_object(py, &plain)
    }
}

/// `plain` as Python data.
fn plain_object(py: Python<'_>, plain: &Plain) -> PyResult<Py<PyAny>> {
    match plain {
        Plain::Missing => Ok(py.None()),
        Plain::Integer { bytes, signed } => {
            let int = py.import("builtins")?.getattr("int")?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("signed", signed)?;
            Ok(int
                .call_method(
                    "from_bytes",
                    (PyBytes::new(py, bytes), "little"),
                    Some(&kwargs),
                )?
                .unbind())
        }
        Plain::Float(value) => value.into_py_any(py),
        Plain::Hex(text) => text.into_py_any(py),
        Plain::List(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(plain_object(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        Plain::Members(members) => {
            let dict = PyDict::new(py);
            for (name, value) in members {
                dict.set_item(name, plain_object(py, value)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

/// The frame of the live `pc` and `cfa`, found `how`, its recovered
/// `registers` by name.
fn frame(pc: u64, cfa: u64, how: &str, registers: &[(String, Option<u64>)]) -> PyResult<Frame> {
    let how = match how {
        "registers" => How::Registers,
        "cfi" => How::Cfi,
        "analysis" => How::Analysis,
        "frame_pointer" => How::FramePointer,
        other => {
            return Err(PyValueError::new_err(format!(
                "no way of unwinding {other:?}"
            )));
        }
    };
    let mut values = [None; REGISTERS];
    for (name, value) in registers {
        if let Some(slot) =
            dwarf_number(name).and_then(|number| values.get_mut(usize::from(number)))
        {
            *slot = *value;
        }
    }
    debug_assert_eq!(NAMES.len(), REGISTERS);
    Ok(Frame {
        pc,
        cfa,
        return_address: None,
        module: None,
        how,
        registers: FrameRegisters::from(values),
    })
}

/// The variables of the frame at the live `pc` (`cfa`, found `how`, its
/// recovered `registers`) of `target`'s program, read against `db`: each
/// `(kind, where, value)`, `kind` `parameter` (`where` its position),
/// `local` or `frame` (`where` its offset from the entry stack pointer).
#[pyfunction]
#[pyo3(signature = (target, db, pc, cfa, how, registers))]
#[allow(clippy::needless_pass_by_value, reason = "pyo3 extracts a list owned")]
pub(crate) fn _frame_variables(
    py: Python<'_>,
    target: Py<NativeTarget>,
    db: PyRef<'_, Database>,
    pc: u64,
    cfa: u64,
    how: &str,
    registers: Vec<(String, Option<u64>)>,
) -> PyResult<Vec<(&'static str, Option<i64>, NativeValue)>> {
    let frame = frame(pc, cfa, how, &registers)?;
    let session = db.db.analysed(py)?;
    let found = on(py, target.get(), |live| {
        debug::variables(&session, live, &frame)
    })?;
    Ok(found
        .into_iter()
        .map(|variable| {
            let (kind, at) = match variable.kind {
                debug::VariableKind::Parameter(position) => {
                    ("parameter", i64::try_from(position).ok())
                }
                debug::VariableKind::Local => ("local", None),
                debug::VariableKind::Frame(offset) => ("frame", Some(offset)),
            };
            let value = NativeValue {
                target: target.clone_ref(py),
                value: variable.value,
            };
            (kind, at, value)
        })
        .collect())
}

/// What addresses are at one stop (`binbun.debugger.AddressInfo`'s
/// engine), the frames read once.
#[pyclass(frozen, module = "binbun._native", name = "_Describer")]
#[derive(Debug)]
pub(crate) struct NativeDescriber {
    target: Py<NativeTarget>,
    db: Option<Arc<Db>>,
    describer: Mutex<Describer>,
}

#[pymethods]
impl NativeDescriber {
    /// What the live `address` is, as a dict of [`AddressInfo`]'s facts
    /// (the mapping as `(start, end, perms, offset, path, kind)`, the
    /// function as its entry, the line as its number, the frame as its
    /// index).
    fn describe<'py>(&self, py: Python<'py>, address: u64) -> PyResult<Bound<'py, PyDict>> {
        let session = session_of(py, self.db.as_ref())?;
        let info = on(py, self.target.get(), |target| {
            self.describer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .describe(session.as_deref(), target, address)
        })?;
        info_dict(py, &info)
    }
}

/// `info` as a dict ([`NativeDescriber::describe`]).
fn info_dict<'py>(py: Python<'py>, info: &AddressInfo) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("address", info.address)?;
    let mapping = info.mapping.clone().map(|(mapping, kind)| {
        let (start, end, perms, offset, path) = mapping_data(mapping);
        (start, end, perms, offset, path, kind.as_str())
    });
    out.set_item("mapping", mapping)?;
    out.set_item("kind", info.kind.as_str())?;
    out.set_item("offset", info.offset)?;
    out.set_item("static", info.static_address)?;
    out.set_item("function", info.function.as_ref().map(|f| f.entry))?;
    out.set_item("function_offset", info.function_offset)?;
    out.set_item("line", info.line.as_ref().map(|line| line.number))?;
    out.set_item("section", info.section.clone())?;
    out.set_item("name", info.name.clone())?;
    out.set_item("name_offset", info.name_offset)?;
    out.set_item("symbol", info.symbol.clone())?;
    out.set_item("symbol_offset", info.symbol_offset)?;
    out.set_item("in_symbol", info.in_symbol)?;
    out.set_item("frame", info.frame.as_ref().map(|frame| frame.index))?;
    out.set_item("variable", info.variable.clone())?;
    out.set_item("variable_offset", info.variable_offset)?;
    out.set_item("notes", info.notes.clone())?;
    Ok(out)
}

/// The assumptions `db`'s documents are asked under without any (none
/// without a database).
fn assumed_by(db: Option<&Arc<Db>>) -> Assumptions {
    db.map_or(Assumptions::NONE, |db| db.assume)
}

/// A describer of `target`'s addresses at its current stop, the
/// database's facts from `db`.
#[pyfunction]
#[pyo3(signature = (target, db=None))]
pub(crate) fn _describer(
    target: Py<NativeTarget>,
    db: Option<PyRef<'_, Database>>,
) -> NativeDescriber {
    let db = db.map(|database| Arc::clone(&database.db));
    NativeDescriber {
        target,
        describer: Mutex::new(Describer::new(assumed_by(db.as_ref()))),
        db,
    }
}

/// A signal's facts (`binbun.debugger.Triage`'s engine).
#[pyclass(frozen, module = "binbun._native", name = "_Triage")]
#[derive(Debug)]
pub(crate) struct NativeTriage {
    triage: debug::Triage,
}

#[pymethods]
impl NativeTriage {
    /// The facts as a dict: the function as its entry, the line as its
    /// number, the target as [`NativeDescriber::describe`]'s dict, the
    /// registers as `(name, value)` pairs.
    fn facts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let triage = &self.triage;
        let out = PyDict::new(py);
        out.set_item("signal", &triage.signal)?;
        out.set_item("code", triage.code)?;
        out.set_item("code_name", triage.code_name)?;
        out.set_item("fault_address", triage.fault_address)?;
        out.set_item(
            "fault_from",
            triage.fault_from.map(debug::FaultFrom::as_str),
        )?;
        out.set_item("live_address", triage.live_address)?;
        out.set_item("address", triage.address)?;
        out.set_item("instruction", triage.instruction.clone())?;
        out.set_item("function", triage.function.as_ref().map(|f| f.entry))?;
        out.set_item("line", triage.line.as_ref().map(|line| line.number))?;
        out.set_item("access", triage.access.map(debug::Access::as_str))?;
        out.set_item("operand", triage.operand.clone())?;
        out.set_item("size", triage.size)?;
        let target = triage
            .target
            .as_ref()
            .map(|info| info_dict(py, info))
            .transpose()?;
        out.set_item("target", target)?;
        out.set_item("registers", triage.registers.clone())?;
        out.set_item("summary", &triage.summary)?;
        Ok(out)
    }

    /// The sentence of the facts, the fault address said as `about` says
    /// it.
    #[pyo3(signature = (about=None))]
    fn sentence(&self, about: Option<&str>) -> String {
        self.triage.sentence(about)
    }
}

/// The facts of the signal `target`'s program stopped on, the database's
/// from `db`; `None` if the stop is no signal's.
#[pyfunction]
#[pyo3(signature = (target, db=None))]
#[allow(
    clippy::needless_pass_by_value,
    reason = "pyo3 extracts the handle owned"
)]
pub(crate) fn _triage(
    py: Python<'_>,
    target: Py<NativeTarget>,
    db: Option<PyRef<'_, Database>>,
) -> PyResult<Option<NativeTriage>> {
    let db = db.map(|database| Arc::clone(&database.db));
    let session = session_of(py, db.as_ref())?;
    let assume = assumed_by(db.as_ref());
    let found = on(py, target.get(), |live| {
        debug::triage(session.as_deref(), live, assume)
    })?;
    Ok(found.map(|triage| NativeTriage { triage }))
}

//! A frame's variables and their typed values ([`variables`], [`Value`]):
//! drgn's values on binbun's types. A variable is read where the location
//! table says it is at the frame's pc (the callee's at its pc, a caller's
//! at its call: the return address less one): its bytes at the entry
//! stack pointer plus an offset (the frame's CFA less the return address),
//! or bits of a register (the thread's in the innermost frame, those the
//! unwinder recovered above). Memory is read when a value is read, one
//! level at a time: a struct's member, an array's element or what a
//! pointer points to is another value, read when it is.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use binbun::lift::piece_name;
use binbun::locations::Source;
use binbun_ast::ir::{VarId, VarKind};
use binbun_ast::types::{Type, TypeId};
use binbun_debugger::frames::{Frame, How};
use binbun_debugger::target::Target;
use binbun_print::c;
use binbun_print::c::Image as _;
use binbun_print::layout::render;
use binbun_semantics::ir::Format;

use super::{Error, function_holding, locations, static_of};
use crate::document::variable_names;
use crate::{Document, Session};

/// The most characters of a string a value's text shows.
const STRING: usize = 64;

/// The most elements of an array a value's text shows.
const ELEMENTS: u64 = 16;

/// The most characters of a value's text.
const TEXT: usize = 512;

/// The most elements of an array its plain data or its children have.
const LISTED: u64 = 256;

/// How deep a value's text shows structs.
const TEXT_DEPTH: usize = 2;

/// How deep a value's plain data goes into structs.
const PLAIN_DEPTH: usize = 4;

/// The registers a callee keeps for its caller (the System V ABI's): any
/// other a caller holds a variable in at its call, the call may change.
const KEPT: [&str; 7] = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"];

/// The bytes of the return address a call pushes: the CFA less them is the
/// entry stack pointer.
const RETURN_ADDRESS: u64 = 8;

/// A type's kind, as `binbun.ir.Type.kind` names it ([`Kind::as_str`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Nothing known but the width.
    Bits,
    /// A signed integer.
    Int,
    /// An unsigned integer.
    UInt,
    /// C's `char`.
    Char,
    /// A truth value.
    Bool,
    /// A floating-point number.
    Float,
    /// A pointer to data.
    Pointer,
    /// A pointer to code.
    Code,
    /// A struct.
    Struct,
    /// A union.
    Union,
    /// An array.
    Array,
    /// A vector's lanes.
    Vector,
    /// An enumeration.
    Enum,
}

impl Kind {
    /// Its name (`pointer`, `struct`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bits => "bits",
            Self::Int => "int",
            Self::UInt => "uint",
            Self::Char => "char",
            Self::Bool => "bool",
            Self::Float => "float",
            Self::Pointer => "pointer",
            Self::Code => "code",
            Self::Struct => "struct",
            Self::Union => "union",
            Self::Array => "array",
            Self::Vector => "vector",
            Self::Enum => "enum",
        }
    }

    const fn of(ty: &Type) -> Self {
        match ty {
            Type::Bits(_) => Self::Bits,
            Type::Int(_) => Self::Int,
            Type::UInt(_) => Self::UInt,
            Type::Char { .. } => Self::Char,
            Type::Bool(_) => Self::Bool,
            Type::Float(_) => Self::Float,
            Type::Pointer(_) => Self::Pointer,
            Type::Code(_) => Self::Code,
            Type::Struct(_) => Self::Struct,
            Type::Union(_) => Self::Union,
            Type::Array { .. } => Self::Array,
            Type::Vector { .. } => Self::Vector,
            Type::Enum(_) => Self::Enum,
        }
    }
}

/// What a frame's values are read against: its function's document in
/// the C under no assumption (whose L2 has the types), and each type's C name.
#[derive(Debug)]
struct Scope {
    document: Arc<Document>,
    names: Vec<Option<String>>,
}

impl Scope {
    fn ty(&self, id: TypeId) -> Option<&Type> {
        self.document.decompiled.l2.types.get(id)
    }

    /// Type `id` as C names it, else its kind.
    fn name(&self, id: TypeId) -> String {
        let named = usize::try_from(id.0)
            .ok()
            .and_then(|index| self.names.get(index).cloned().flatten());
        named.unwrap_or_else(|| {
            self.ty(id)
                .map_or("unknown", |ty| Kind::of(ty).as_str())
                .to_owned()
        })
    }
}

/// How a variable is the function's ([`Variable::kind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VariableKind {
    /// A parameter, at its position from 0.
    Parameter(usize),
    /// A local.
    Local,
    /// Memory of the frame at the entry stack pointer plus this offset.
    Frame(i64),
}

/// A frame's variable ([`variables`]): which of the function's L2, how it
/// is the function's, and its value at the frame.
#[derive(Clone, Debug)]
pub struct Variable {
    /// The variable, of the L2 under no assumption.
    pub id: VarId,
    /// How it is the function's.
    pub kind: VariableKind,
    /// Its value at the frame, named as the C prints it.
    pub value: Value,
}

/// What a value's plain data is ([`Value::plain`]).
#[derive(Clone, Debug, PartialEq)]
pub enum Plain {
    /// Not read: a struct nested deeper than the plain data goes.
    Missing,
    /// An integer (a pointer, a `char`, a truth value, an enumeration's):
    /// its bytes, little-endian, and whether they are signed.
    Integer {
        /// The bytes, little-endian.
        bytes: Vec<u8>,
        /// Whether its type is signed.
        signed: bool,
    },
    /// A floating-point number.
    Float(f64),
    /// A vector's bytes, as hex.
    Hex(String),
    /// An array's elements.
    List(Vec<Plain>),
    /// A struct's or union's members, by name (`+8` for an unnamed one).
    Members(Vec<(String, Plain)>),
}

/// A typed value of the program at a stop: a frame's variable or a part of
/// one, read when asked (each read takes the target; one made at a stop
/// the program has resumed from is [`Error::Stale`]). Its `name` says how
/// it was reached (`req->codes[2]`), its `place` where it is (a register's
/// name, a stack place, or its live address).
#[derive(Clone, Debug)]
pub struct Value {
    scope: Arc<Scope>,
    generation: u64,
    name: String,
    ty: TypeId,
    place: Option<String>,
    address: Option<u64>,
    data: Option<Arc<[u8]>>,
    why: Option<String>,
}

impl Value {
    /// A value of `scope`'s type `ty`, named `name`, at `generation`:
    /// at `address`, held as `data`, or not live for `why`.
    fn new(
        scope: &Arc<Scope>,
        generation: u64,
        name: String,
        ty: TypeId,
        held: Held,
        place: Option<String>,
    ) -> Self {
        let (address, data, why) = match held {
            Held::At(address) => (Some(address), None, None),
            Held::Data(data) => (None, Some(data), None),
            Held::NotLive(why) => (None, None, Some(why)),
        };
        let place = place.or_else(|| address.map(|address| format!("{address:#x}")));
        Self {
            scope: Arc::clone(scope),
            generation,
            name,
            ty,
            place,
            address,
            data,
            why,
        }
    }

    /// How it was reached (`req->codes[2]`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its type, of the L2 under no assumption of the frame's function.
    pub const fn type_id(&self) -> TypeId {
        self.ty
    }

    /// Its type's kind (none for a type the L2 does not have).
    pub fn kind(&self) -> Option<Kind> {
        self.scope.ty(self.ty).map(Kind::of)
    }

    /// Its type as C names it, else its kind (`long`, `struct request *`,
    /// `bits`).
    pub fn type_name(&self) -> String {
        self.scope.name(self.ty)
    }

    /// Where it was read: a register's name (`rdi`, `esi`), a place on the
    /// stack (`[entry_sp-0x18]`), else its live address; none where it is
    /// not live.
    pub fn place(&self) -> Option<&str> {
        self.place.as_deref()
    }

    /// Its live address, if it is in memory.
    pub const fn address(&self) -> Option<u64> {
        self.address
    }

    /// Whether a place is known to hold it.
    pub const fn is_live(&self) -> bool {
        self.why.is_none()
    }

    /// Why it is not live, if it is not.
    pub fn why(&self) -> Option<&str> {
        self.why.as_deref()
    }

    /// Its size in bytes, if its type has a whole number of them.
    pub fn size(&self) -> Option<u64> {
        size_of(&self.scope, self.ty)
    }

    /// Whether its type is signed (an integer, a `char` or an enumeration
    /// that is).
    pub fn signed(&self) -> bool {
        match self.scope.ty(self.ty) {
            Some(Type::Int(_)) => true,
            Some(Type::Char { signed }) => *signed,
            Some(Type::Enum(enumeration)) => enumeration.signed,
            _ => false,
        }
    }

    /// The same value, reached as `name`.
    #[must_use]
    pub fn renamed(&self, name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..self.clone()
        }
    }

    /// [`Error::Stale`] if the program resumed since this value's stop.
    fn fresh(&self, target: &Target) -> Result<(), Error> {
        if target.is_running() || target.generation() != self.generation {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// [`Self::fresh`], and [`Error::NotLive`] if it is not live.
    fn check(&self, target: &Target) -> Result<(), Error> {
        self.fresh(target)?;
        match &self.why {
            Some(why) => Err(Error::NotLive(why.clone())),
            None => Ok(()),
        }
    }

    /// Its bytes, as read now.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`], [`Error::NotLive`]; [`Error::Type`] for a type of
    /// no size in memory; [`Error::Memory`] where its bytes do not read;
    /// the target's.
    pub fn bytes(&self, target: &mut Target) -> Result<Vec<u8>, Error> {
        self.check(target)?;
        if let Some(data) = &self.data {
            let size = self
                .size()
                .and_then(|size| usize::try_from(size).ok())
                .unwrap_or(data.len());
            return Ok(data.get(..size).unwrap_or(data).to_vec());
        }
        let size = self.size().ok_or_else(|| {
            Error::Type(format!("{}: {} has no size", self.name, self.type_name()))
        })?;
        read(target, self.address.unwrap_or(0), size)
    }

    /// Its bytes as an integer, little-endian, and whether they are signed.
    ///
    /// # Errors
    ///
    /// [`Error::Type`] for a float, a struct, a union, an array or a
    /// vector; as [`Self::bytes`].
    pub fn integer_bytes(&self, target: &mut Target) -> Result<(Vec<u8>, bool), Error> {
        if let Some(
            kind @ (Kind::Float | Kind::Struct | Kind::Union | Kind::Array | Kind::Vector),
        ) = self.kind()
        {
            return Err(Error::Type(format!(
                "{}: a {} is no integer",
                self.name,
                kind.as_str()
            )));
        }
        Ok((self.bytes(target)?, self.signed()))
    }

    /// Its value as an integer.
    ///
    /// # Errors
    ///
    /// As [`Self::integer_bytes`]; [`Error::Type`] past 128 bits.
    pub fn integer(&self, target: &mut Target) -> Result<i128, Error> {
        let (bytes, signed) = self.integer_bytes(target)?;
        integer_of(&bytes, signed).ok_or_else(|| {
            Error::Type(format!(
                "{}: {} bytes are more than 128 bits",
                self.name,
                bytes.len()
            ))
        })
    }

    /// Its value as a float (an integer's, converted).
    ///
    /// # Errors
    ///
    /// As [`Self::bytes`], and [`Self::integer`] for a type that is no
    /// float.
    pub fn float(&self, target: &mut Target) -> Result<f64, Error> {
        let Some(Type::Float(format)) = self.scope.ty(self.ty) else {
            #[expect(clippy::cast_precision_loss, reason = "as Python's float(int)")]
            return Ok(self.integer(target)? as f64);
        };
        let format = *format;
        let data = self.bytes(target)?;
        Ok(match format {
            Format::Half => array(&data).map_or(f64::NAN, |b| half(u16::from_le_bytes(b))),
            Format::Single => array(&data).map_or(f64::NAN, |b| f64::from(f32::from_le_bytes(b))),
            Format::Double => array(&data).map_or(f64::NAN, f64::from_le_bytes),
            Format::Extended => extended(&data),
        })
    }

    /// Its part `name` of type `ty` at byte `offset`.
    fn part(&self, name: String, ty: TypeId, offset: i128) -> Self {
        let held = match &self.data {
            Some(data) => {
                let size = size_of(&self.scope, ty)
                    .and_then(|size| usize::try_from(size).ok())
                    .unwrap_or(0);
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let bytes = data
                    .get(start.min(data.len())..start.saturating_add(size).min(data.len()))
                    .unwrap_or_default();
                Held::Data(bytes.into())
            }
            None => Held::At(wrapping(self.address.unwrap_or(0), offset)),
        };
        let place = if self.data.is_some() {
            self.place.clone()
        } else {
            None
        };
        Self::new(&self.scope, self.generation, name, ty, held, place)
    }

    /// Its member `name`: of a struct or union, or of the one a pointer
    /// points to (`req->len`).
    ///
    /// # Errors
    ///
    /// [`Error::Stale`], [`Error::NotLive`]; [`Error::NoMember`] if it is
    /// no struct or has none so named; as [`Self::deref`] through a
    /// pointer.
    pub fn member(&self, target: &mut Target, name: &str) -> Result<Self, Error> {
        self.check(target)?;
        let ty = self.scope.ty(self.ty);
        if let Some(Type::Pointer(Some(pointee))) = ty
            && matches!(
                self.scope.ty(*pointee),
                Some(Type::Struct(_) | Type::Union(_))
            )
        {
            return Ok(self
                .deref(target)?
                .member(target, name)?
                .renamed(format!("{}->{name}", self.name)));
        }
        let Some(Type::Struct(aggregate) | Type::Union(aggregate)) = ty else {
            return Err(Error::NoMember(format!(
                "{} is no struct: it has no member {name}",
                self.name
            )));
        };
        let field = aggregate
            .fields
            .iter()
            .find(|field| field.name.as_deref() == Some(name))
            .ok_or_else(|| Error::NoMember(format!("{} has no member {name}", self.name)))?;
        Ok(self.part(
            format!("{}.{name}", self.name),
            field.ty,
            i128::from(field.offset),
        ))
    }

    /// Its element `index`: of an array, or through a pointer
    /// (`p[index]`, read at the pointer's value plus `index` elements).
    ///
    /// # Errors
    ///
    /// [`Error::Stale`], [`Error::NotLive`]; [`Error::Index`] past an
    /// array's length; [`Error::Type`] if it is no array or pointer, or its
    /// elements have no size; as [`Self::integer`] for a pointer.
    pub fn element(&self, target: &mut Target, index: i64) -> Result<Self, Error> {
        self.element_as(target, index, false)
    }

    /// What a pointer points to (`*p`).
    ///
    /// # Errors
    ///
    /// [`Error::Type`] if it is no pointer; as [`Self::element`].
    pub fn deref(&self, target: &mut Target) -> Result<Self, Error> {
        if self.kind() != Some(Kind::Pointer) {
            return Err(Error::Type(format!("{} is no pointer", self.name)));
        }
        self.element_as(target, 0, true)
    }

    fn element_as(&self, target: &mut Target, index: i64, deref: bool) -> Result<Self, Error> {
        self.check(target)?;
        match self.scope.ty(self.ty) {
            Some(&Type::Array { element, length }) => {
                if let Some(length) = length
                    && !u64::try_from(index).is_ok_and(|index| index < length)
                {
                    return Err(Error::Index(format!(
                        "{}[{index}]: it has {length} elements",
                        self.name
                    )));
                }
                let size = self.element_size(element)?;
                Ok(self.part(
                    format!("{}[{index}]", self.name),
                    element,
                    i128::from(index) * i128::from(size),
                ))
            }
            Some(&Type::Pointer(pointee)) => {
                let pointee = pointee.ok_or_else(|| {
                    Error::Type(format!(
                        "{} points to nothing known (void *): no element size",
                        self.name
                    ))
                })?;
                let size = self.element_size(pointee)?;
                let base = u64::try_from(self.integer(target)? & i128::from(u64::MAX)).unwrap_or(0);
                let at = wrapping(base, i128::from(index) * i128::from(size));
                let name = if deref {
                    format!("*{}", self.name)
                } else {
                    format!("{}[{index}]", self.name)
                };
                Ok(Self::new(
                    &self.scope,
                    self.generation,
                    name,
                    pointee,
                    Held::At(at),
                    None,
                ))
            }
            _ => Err(Error::Type(format!("{} is no array or pointer", self.name))),
        }
    }

    /// The size of an element of type `of`, for stepping through its
    /// elements.
    fn element_size(&self, of: TypeId) -> Result<u64, Error> {
        size_of(&self.scope, of).ok_or_else(|| {
            Error::Type(format!(
                "{}: its elements ({}) have no size",
                self.name,
                self.scope.name(of)
            ))
        })
    }

    /// What expanding it shows, one level: a struct's or union's members
    /// (`+8` for an unnamed one), an array's elements (the first
    /// [`LISTED`]), a pointer's pointee (a struct's or union's members
    /// through it, `p->name`). None for a scalar, a pointer to nothing
    /// known or a value that is not live.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`]; as [`Self::integer`] for a pointer.
    pub fn children(&self, target: &mut Target) -> Result<Vec<Self>, Error> {
        self.fresh(target)?;
        if self.why.is_some() {
            return Ok(Vec::new());
        }
        match self.scope.ty(self.ty) {
            Some(Type::Struct(aggregate) | Type::Union(aggregate)) => Ok(aggregate
                .fields
                .iter()
                .map(|field| {
                    let name = field_name(field.name.as_deref(), field.offset);
                    self.part(
                        format!("{}.{name}", self.name),
                        field.ty,
                        i128::from(field.offset),
                    )
                })
                .collect()),
            Some(&Type::Array { length, .. }) => (0..length.unwrap_or(0).min(LISTED))
                .map(|index| self.element(target, i64::try_from(index).unwrap_or(i64::MAX)))
                .collect(),
            Some(&Type::Pointer(Some(pointee))) => {
                let target_value = self.deref(target)?;
                if matches!(
                    self.scope.ty(pointee),
                    Some(Type::Struct(_) | Type::Union(_))
                ) {
                    let members = target_value.children(target)?;
                    let prefix = format!("{}.", target_value.name);
                    Ok(members
                        .into_iter()
                        .map(|member| {
                            let field = member.name.strip_prefix(&prefix).unwrap_or(&member.name);
                            let name = format!("{}->{field}", self.name);
                            member.renamed(name)
                        })
                        .collect())
                } else {
                    Ok(vec![target_value])
                }
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Its text, C-like (`{buf = 0x7ffd... -> "GET / HTTP/1.0", len = 14}`):
    /// structs two levels deep, arrays to [`ELEMENTS`] elements, strings to
    /// [`STRING`] characters, all cut at [`TEXT`] characters; `<not live>`,
    /// and `<unreadable at 0x…>` where memory does not read.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`]; [`Error::Type`] for an array of no size; the
    /// target's.
    pub fn text(&self, target: &mut Target) -> Result<String, Error> {
        let text = self.text_at(target, 0)?;
        if text.chars().count() <= TEXT {
            return Ok(text);
        }
        let mut cut: String = text.chars().take(TEXT - 3).collect();
        cut.push_str("...");
        Ok(cut)
    }

    fn text_at(&self, target: &mut Target, depth: usize) -> Result<String, Error> {
        if self.why.is_some() {
            self.fresh(target)?;
            return Ok("<not live>".to_owned());
        }
        match self.shown(target, depth) {
            Err(Error::Memory { .. }) => Ok(format!(
                "<unreadable at {}>",
                self.address
                    .map_or_else(|| "None".to_owned(), |address| format!("{address:#x}"))
            )),
            other => other,
        }
    }

    fn shown(&self, target: &mut Target, depth: usize) -> Result<String, Error> {
        let scope = Arc::clone(&self.scope);
        match scope.ty(self.ty) {
            Some(Type::Struct(aggregate) | Type::Union(aggregate)) => {
                if depth >= TEXT_DEPTH {
                    return Ok("{...}".to_owned());
                }
                let mut parts = Vec::new();
                for field in &aggregate.fields {
                    let part = self.part(
                        field.name.clone().unwrap_or_default(),
                        field.ty,
                        i128::from(field.offset),
                    );
                    parts.push(format!(
                        "{} = {}",
                        field_name(field.name.as_deref(), field.offset),
                        part.text_at(target, depth + 1)?
                    ));
                }
                Ok(format!("{{{}}}", parts.join(", ")))
            }
            Some(&Type::Array { element, length }) => {
                if matches!(scope.ty(element), Some(Type::Char { .. })) {
                    return Ok(quoted(&self.bytes(target)?));
                }
                let length = length.unwrap_or(0);
                let mut shown = Vec::new();
                for index in 0..length.min(ELEMENTS) {
                    let index = i64::try_from(index).unwrap_or(i64::MAX);
                    shown.push(self.element(target, index)?.text_at(target, depth + 1)?);
                }
                if length > ELEMENTS {
                    shown.push("...".to_owned());
                }
                Ok(format!("{{{}}}", shown.join(", ")))
            }
            Some(&Type::Pointer(pointee)) => {
                let address =
                    u64::try_from(self.integer(target)? & i128::from(u64::MAX)).unwrap_or(0);
                if address != 0
                    && pointee
                        .is_some_and(|pointee| matches!(scope.ty(pointee), Some(Type::Char { .. })))
                {
                    let data = read_partial(target, address, STRING + 1)?;
                    let text = if data.is_empty() {
                        "<unreadable>".to_owned()
                    } else {
                        quoted(&data)
                    };
                    return Ok(format!("{address:#x} -> {text}"));
                }
                Ok(format!("{address:#x}"))
            }
            Some(Type::Float(_)) => Ok(python_float(self.float(target)?)),
            Some(Type::Bool(_)) => Ok(if self.integer(target)? == 0 {
                "false".to_owned()
            } else {
                "true".to_owned()
            }),
            Some(Type::Enum(enumeration)) => {
                let (bytes, _) = self.integer_bytes(target)?;
                let bits = unsigned_of(&bytes);
                let mask = mask(enumeration.width);
                Ok(enumeration
                    .constants
                    .iter()
                    .find(|(_, value)| bits.is_some_and(|bits| (value & mask) == (bits & mask)))
                    .map_or_else(
                        || decimal(&bytes, enumeration.signed),
                        |(name, _)| name.clone(),
                    ))
            }
            Some(Type::Bits(_) | Type::Code(_) | Type::Vector { .. }) => {
                Ok(hex(&self.bytes(target)?))
            }
            Some(_) | None => {
                let (bytes, signed) = self.integer_bytes(target)?;
                Ok(decimal(&bytes, signed))
            }
        }
    }

    /// Its value as plain data: a struct's members by name (four levels
    /// deep), an array's elements (the first [`LISTED`]), a number.
    ///
    /// # Errors
    ///
    /// As [`Self::bytes`] and [`Self::integer_bytes`].
    pub fn plain(&self, target: &mut Target) -> Result<Plain, Error> {
        self.plain_at(target, 0)
    }

    fn plain_at(&self, target: &mut Target, depth: usize) -> Result<Plain, Error> {
        let scope = Arc::clone(&self.scope);
        match scope.ty(self.ty) {
            Some(Type::Struct(aggregate) | Type::Union(aggregate)) => {
                if depth >= PLAIN_DEPTH {
                    return Ok(Plain::Missing);
                }
                let mut members = Vec::new();
                for field in &aggregate.fields {
                    let part = self.part(
                        field.name.clone().unwrap_or_default(),
                        field.ty,
                        i128::from(field.offset),
                    );
                    members.push((
                        field_name(field.name.as_deref(), field.offset),
                        part.plain_at(target, depth + 1)?,
                    ));
                }
                Ok(Plain::Members(members))
            }
            Some(&Type::Array { length, .. }) => {
                let mut list = Vec::new();
                for index in 0..length.unwrap_or(0).min(LISTED) {
                    let index = i64::try_from(index).unwrap_or(i64::MAX);
                    list.push(self.element(target, index)?.plain_at(target, depth + 1)?);
                }
                Ok(Plain::List(list))
            }
            Some(Type::Float(_)) => Ok(Plain::Float(self.float(target)?)),
            Some(Type::Vector { .. }) => Ok(Plain::Hex(self.bytes(target)?.iter().fold(
                String::new(),
                |mut text, byte| {
                    let _ = write!(text, "{byte:02x}");
                    text
                },
            ))),
            Some(_) | None => {
                let (bytes, signed) = self.integer_bytes(target)?;
                Ok(Plain::Integer { bytes, signed })
            }
        }
    }
}

/// Where a value is held ([`Value::new`]).
enum Held {
    /// In memory, at this live address.
    At(u64),
    /// In these bytes (a register's).
    Data(Arc<[u8]>),
    /// Nowhere known: why.
    NotLive(String),
}

/// Type `ty`'s size in bytes, if it has a whole number of them.
fn size_of(scope: &Scope, ty: TypeId) -> Option<u64> {
    let width = scope.document.decompiled.l2.types.width(ty)?;
    (width % 8 == 0).then_some(width / 8)
}

/// The first `N` bytes of `data`, if it has them.
fn array<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    data.get(..N)?.try_into().ok()
}

/// A member's name as text: its own, else `+` and its offset.
fn field_name(name: Option<&str>, offset: u64) -> String {
    name.map_or_else(|| format!("+{offset}"), str::to_owned)
}

/// `base` plus `offset`, wrapping around the address space.
fn wrapping(base: u64, offset: i128) -> u64 {
    let wrapped = (i128::from(base) + offset).rem_euclid(1 << 64);
    u64::try_from(wrapped).unwrap_or(0)
}

/// `size` bytes at the live `address`.
fn read(target: &mut Target, address: u64, size: u64) -> Result<Vec<u8>, Error> {
    let length = usize::try_from(size).map_err(|_| Error::Memory {
        address,
        size,
        read: 0,
    })?;
    let data = read_partial(target, address, length)?;
    if data.len() < length {
        return Err(Error::Memory {
            address,
            size,
            read: data.len() as u64,
        });
    }
    Ok(data)
}

/// Up to `size` bytes at the live `address`: those before the first that
/// does not read.
fn read_partial(target: &mut Target, address: u64, size: usize) -> Result<Vec<u8>, Error> {
    let mut buffer = vec![0; size];
    let got = target.read_memory(address, &mut buffer)?;
    buffer.truncate(got);
    Ok(buffer)
}

/// `bytes` (little-endian) as an integer, signed or not; none past 128 bits.
fn integer_of(bytes: &[u8], signed: bool) -> Option<i128> {
    if bytes.len() > 16 {
        return None;
    }
    let mut buffer = [0u8; 16];
    let negative = signed && bytes.last().is_some_and(|&top| top & 0x80 != 0);
    if negative {
        buffer = [0xff; 16];
    }
    buffer.get_mut(..bytes.len())?.copy_from_slice(bytes);
    let value = u128::from_le_bytes(buffer);
    if signed || bytes.len() < 16 {
        Some(value.cast_signed())
    } else {
        i128::try_from(value).ok()
    }
}

/// `bytes` (little-endian) as an unsigned integer; none past 128 bits.
fn unsigned_of(bytes: &[u8]) -> Option<u128> {
    if bytes.len() > 16 {
        return None;
    }
    let mut buffer = [0u8; 16];
    buffer.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(u128::from_le_bytes(buffer))
}

/// The low `width` bits.
fn mask(width: u16) -> u128 {
    if width >= 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    }
}

/// `bytes` (little-endian) in decimal, signed or not (in hex past 128
/// bits).
fn decimal(bytes: &[u8], signed: bool) -> String {
    match integer_of(bytes, signed) {
        Some(value) => value.to_string(),
        None if !signed => unsigned_of(bytes).map_or_else(|| hex(bytes), |value| value.to_string()),
        None => hex(bytes),
    }
}

/// `bytes` (little-endian) as one unsigned number in hex (`0x1f`).
fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().rev().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    });
    let digits = digits.trim_start_matches('0');
    format!("0x{}", if digits.is_empty() { "0" } else { digits })
}

/// `data` up to its NUL as a C string, cut at [`STRING`] characters.
fn quoted(data: &[u8]) -> String {
    let text = data.split(|&byte| byte == 0).next().unwrap_or_default();
    let cut = text.len() > STRING;
    let mut out = String::from("\"");
    for &byte in text.iter().take(STRING) {
        match byte {
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            32..127 => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    if cut {
        out.push_str("...");
    }
    out.push('"');
    out
}

/// An IEEE 754 half's value.
fn half(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    match exponent {
        0 => sign * fraction * 2f64.powi(-24),
        0x1f if fraction == 0.0 => sign * f64::INFINITY,
        0x1f => f64::NAN,
        _ => sign * (1.0 + fraction / 1024.0) * 2f64.powi(exponent - 15),
    }
}

/// An x87 80-bit extended float's value (as near as an `f64` goes).
fn extended(data: &[u8]) -> f64 {
    let word = |range: std::ops::Range<usize>| {
        data.get(range).map_or(0, |bytes| {
            bytes
                .iter()
                .rev()
                .fold(0u64, |v, &b| (v << 8) | u64::from(b))
        })
    };
    let mantissa = word(0..8);
    let top = word(8..10);
    let sign = if top & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::try_from(top & 0x7fff).unwrap_or(0);
    #[expect(clippy::cast_precision_loss, reason = "as near as an f64 goes")]
    let mantissa_value = mantissa as f64;
    if exponent == 0x7fff {
        return if mantissa << 1 == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    if exponent == 0 {
        return sign * mantissa_value * 2f64.powi(1 - 16383 - 63);
    }
    // The mantissa scaled to [1, 2) first: 2^(exponent - 16383 - 63) alone
    // underflows for values a double still holds.
    sign * (mantissa_value * 2f64.powi(-63)) * 2f64.powi(exponent - 16383)
}

/// `value` as Python's `repr(float)` writes it (`1.0`, `1e+16`, `nan`).
fn python_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_owned();
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .to_owned();
    }
    // The shortest digits that read back, and the exponent of the first.
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if negative { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        let point = exponent + 1;
        let text = if point <= 0 {
            let zeros = "0".repeat(usize::try_from(-point).unwrap_or(0));
            format!("0.{zeros}{digits}")
        } else {
            let point = usize::try_from(point).unwrap_or(0);
            if digits.len() <= point {
                format!("{digits}{}.0", "0".repeat(point - digits.len()))
            } else {
                format!("{}.{}", &digits[..point], &digits[point..])
            }
        };
        return format!("{sign}{text}");
    }
    let (first, rest) = digits.split_at(1.min(digits.len()));
    let mantissa = if rest.is_empty() {
        first.to_owned()
    } else {
        format!("{first}.{rest}")
    };
    let exponent_sign = if exponent < 0 { "-" } else { "+" };
    format!(
        "{sign}{mantissa}e{exponent_sign}{:02}",
        exponent.unsigned_abs()
    )
}

/// The bits `bit..bit + width` of `whole` (little-endian), in
/// `(width + 7) / 8` bytes.
fn bits_of(whole: &[u8], bit: u16, width: u16) -> Vec<u8> {
    let size = usize::from(width).div_ceil(8);
    let mut out = vec![0u8; size];
    for index in 0..usize::from(width) {
        let from = usize::from(bit) + index;
        let set = whole
            .get(from / 8)
            .is_some_and(|&byte| byte >> (from % 8) & 1 == 1);
        if set && let Some(byte) = out.get_mut(index / 8) {
            *byte |= 1 << (index % 8);
        }
    }
    out
}

/// Each type's C name in `document`'s L2, as the session prints it.
fn type_names(session: &Session, document: &Document) -> Vec<Option<String>> {
    let Some(database) = session.database() else {
        return Vec::new();
    };
    let Some(declarations) = database.declarations() else {
        return Vec::new();
    };
    let style = session.style();
    c::type_names(
        &document.decompiled.l2.types,
        declarations,
        &style,
        database.data().long_width(),
    )
    .map(|names| {
        names
            .iter()
            .map(|name| {
                name.as_ref()
                    .map(|document| render(document, &style).trim().to_owned())
            })
            .collect()
    })
    .unwrap_or_default()
}

/// Every variable of the function holding `frame`'s pc (its parameters,
/// then its locals and frame objects, as the C under no assumption names them),
/// each read where the location table says it is at the frame's pc: the
/// first frame's pc on arrival (`How::Registers`), a caller's call (its
/// return address less one). A variable no place is known to hold there
/// is a value that is not live, saying why.
///
/// # Errors
///
/// [`Error::Scope`] if the frame is in none of the database's functions,
/// or its function does not decompile; the target's, reading registers.
#[expect(
    clippy::too_many_lines,
    reason = "each variable from its rows: memory, registers, why not"
)]
pub fn variables(
    session: &Session,
    target: &mut Target,
    frame: &Frame,
) -> Result<Vec<Variable>, Error> {
    let innermost = frame.how == How::Registers;
    let at = static_of(session, target, frame.pc)
        .map(|address| if innermost { address } else { address - 1 })
        .ok_or_else(|| {
            Error::Scope(format!(
                "the frame at {:#x} is in none of the database's functions",
                frame.pc
            ))
        })?;
    let function = function_holding(session, at).ok_or_else(|| {
        Error::Scope(format!(
            "the frame at {:#x} is in none of the database's functions",
            frame.pc
        ))
    })?;
    let document = session
        .document_here(function.id, binbun::decompile::Assumptions::NONE)
        .map_err(Error::Scope)?;
    let scope = Arc::new(Scope {
        names: type_names(session, &document),
        document: Arc::clone(&document),
    });
    let located = locations(session, &document);
    let l2 = &document.decompiled.l2;
    let printed: BTreeMap<VarId, String> = variable_names(&document.text, &document.spans);
    let mut found: Vec<(VarId, VariableKind, String)> = printed
        .into_iter()
        .filter_map(|(id, name)| {
            let kind = match l2.var(id)?.kind {
                VarKind::Parameter => {
                    VariableKind::Parameter(l2.parameters.iter().position(|&p| p == id)?)
                }
                VarKind::Local => VariableKind::Local,
                VarKind::Frame(offset) => VariableKind::Frame(offset),
                VarKind::Global(_) | VarKind::Environment(_) => return None,
            };
            Some((id, kind, name))
        })
        .collect();
    found.sort_by_key(|&(id, kind, _)| match kind {
        VariableKind::Parameter(position) => (false, position, id.0),
        VariableKind::Local | VariableKind::Frame(_) => (true, 0, id.0),
    });
    let generation = target.generation();
    let mut variables = Vec::with_capacity(found.len());
    for (id, kind, name) in found {
        let ty = l2.var(id).map_or(TypeId(0), |variable| variable.ty);
        let made = |held, place| Value::new(&scope, generation, name.clone(), ty, held, place);
        let Some(located) = &located else {
            let why = format!(
                "{name}: the function does not lift again, so where its variables are is not known"
            );
            variables.push(Variable {
                id,
                kind,
                value: made(Held::NotLive(why), None),
            });
            continue;
        };
        let mut rows: Vec<Source> = located
            .at(at)
            .into_iter()
            .filter(|row| row.variable == id)
            .map(|row| row.place)
            .collect();
        // Memory first: it holds the whole object.
        rows.sort_by_key(|place| !matches!(place, Source::Stack { .. }));
        let mut value = None;
        for &place in &rows {
            match place {
                Source::Stack { offset, .. } => {
                    // x86-64: the canonical frame address is the stack
                    // pointer before the call, the entry's plus the
                    // return address.
                    let address =
                        wrapping(frame.cfa.wrapping_sub(RETURN_ADDRESS), i128::from(offset));
                    value = Some(made(Held::At(address), Some(stack_text(offset))));
                    break;
                }
                Source::Register(piece) => {
                    let whole = register_name(session, piece.register);
                    if let Some(data) = register_bits(target, frame, innermost, &whole, piece)? {
                        let named = place_name(session, piece);
                        value = Some(made(Held::Data(data.into()), Some(named)));
                        break;
                    }
                }
            }
        }
        let value = value.unwrap_or_else(|| {
            let why = match rows.first() {
                Some(&first) => {
                    let place = match first {
                        Source::Stack { offset, .. } => stack_text(offset),
                        Source::Register(piece) => place_name(session, piece),
                    };
                    let changed = !innermost
                        && matches!(first, Source::Register(piece)
                            if !KEPT.contains(&register_name(session, piece.register).as_str()));
                    if changed {
                        format!("{name} is in {place} at {at:#x}, which the call may change")
                    } else {
                        format!(
                            "{name} is in {place} at {at:#x}, which is not recovered in this frame"
                        )
                    }
                }
                None => format!(
                    "{name} is not live at {at:#x}: no place is known to hold its value there"
                ),
            };
            made(Held::NotLive(why), None)
        });
        variables.push(Variable { id, kind, value });
    }
    Ok(variables)
}

/// A place on the stack as text: `[entry_sp-0x18]`, from the stack pointer
/// on entry.
fn stack_text(offset: i64) -> String {
    if offset < 0 {
        format!("[entry_sp-{:#x}]", offset.unsigned_abs())
    } else {
        format!("[entry_sp+{offset:#x}]")
    }
}

/// The whole register `register`'s name (`rsi`), as the target names it.
fn register_name(session: &Session, register: binbun_semantics::ir::RegisterId) -> String {
    session
        .database()
        .and_then(binbun::Database::declarations)
        .and_then(|declarations| declarations.info(register))
        .map_or_else(|| format!("#{}", register.0), |info| info.name.to_owned())
}

/// The name of a piece of a register (`esi`: the low 32 bits of `rsi`).
fn place_name(session: &Session, piece: binbun::locations::Piece) -> String {
    session
        .image()
        .and_then(|image| piece_name(image, piece.register, piece.offset, piece.width))
        .unwrap_or_else(|| format!("#{}", piece.register.0))
}

/// The bytes of register piece `piece` (of the register `whole`) in
/// `frame`: the thread's register in the innermost frame (gdbserver's
/// vector registers by their 128-bit names: `xmm0` for bits of `zmm0`),
/// else as unwinding recovered it. None where unavailable.
fn register_bits(
    target: &mut Target,
    frame: &Frame,
    innermost: bool,
    whole: &str,
    piece: binbun::locations::Piece,
) -> Result<Option<Vec<u8>>, Error> {
    let bytes = if innermost {
        let known = |name: &str| target.register_infos().iter().any(|info| info.name == name);
        let mut register = whole.to_owned();
        if !known(&register)
            && register.starts_with("zmm")
            && u32::from(piece.offset) + u32::from(piece.width) <= 128
        {
            register = format!("x{}", &register[1..]);
        }
        if !known(&register) {
            return Ok(None);
        }
        match target.register(register.as_str())? {
            Some(value) => value.bytes,
            None => return Ok(None),
        }
    } else {
        match frame.registers.get(whole) {
            Some(value) => value.to_le_bytes().to_vec(),
            None => return Ok(None),
        }
    };
    Ok(Some(bits_of(&bytes, piece.offset, piece.width)))
}

#[cfg(test)]
mod tests {
    use super::{bits_of, decimal, extended, hex, python_float, quoted};

    #[test]
    fn floats_read_as_python_writes_them() {
        assert_eq!(python_float(1.0), "1.0");
        assert_eq!(python_float(0.1), "0.1");
        assert_eq!(python_float(-2.5), "-2.5");
        assert_eq!(python_float(1e16), "1e+16");
        assert_eq!(python_float(1.5e-7), "1.5e-07");
        assert_eq!(python_float(0.0001), "0.0001");
        assert_eq!(python_float(123_456.0), "123456.0");
    }

    #[test]
    fn extended_floats_as_small_as_a_double_holds() {
        let bytes = |mantissa: u64, top: u16| {
            let mut data = mantissa.to_le_bytes().to_vec();
            data.extend(top.to_le_bytes());
            data
        };
        assert_eq!(extended(&bytes(1 << 63, 0x3fff)), 1.0);
        assert_eq!(extended(&bytes(3 << 62, 0xbfff)), -1.5);
        // 2^-1020: a normal double, whose 2^(e - 16383 - 63) is not.
        assert_eq!(extended(&bytes(1 << 63, 16383 - 1020)), 2f64.powi(-1020));
        assert_eq!(
            extended(&bytes(3 << 62, 16383 - 1020)),
            1.5 * 2f64.powi(-1020)
        );
    }

    #[test]
    fn strings_are_quoted_as_c_writes_them() {
        assert_eq!(quoted(b"GET /\n\0rest"), "\"GET /\\n\"");
        assert_eq!(quoted(b"a\"b\\\x01"), "\"a\\\"b\\\\\\x01\"");
        assert_eq!(quoted(&[b'x'; 70]), format!("\"{}...\"", "x".repeat(64)));
    }

    #[test]
    fn numbers_and_bits() {
        assert_eq!(decimal(&[0xfe, 0xff], true), "-2");
        assert_eq!(decimal(&[0xfe, 0xff], false), "65534");
        assert_eq!(hex(&[0x1f, 0, 0, 0]), "0x1f");
        assert_eq!(hex(&[0, 0]), "0x0");
        // esi of rsi, ah of rax.
        assert_eq!(bits_of(&[1, 2, 3, 4, 5, 6, 7, 8], 0, 32), [1, 2, 3, 4]);
        assert_eq!(bits_of(&[0x34, 0x12, 0, 0, 0, 0, 0, 0], 8, 8), [0x12]);
    }
}

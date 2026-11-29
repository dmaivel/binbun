//! Where a function's variables are at its instructions, as a listing
//! shows them beside its code ([`Variables`], a [`Document`]'s
//! [`variables`](Document::variables)), in the names and types its C
//! prints: what each register holds on arrival at each instruction (the
//! location table's rows, `binbun::locations`), what each register an
//! instruction's own writes write holds just after it (a destination is
//! told from its instruction, not the rows), the variable each stack
//! operand is (its own access), and the frame laid out by offset from the
//! entry stack pointer (its variables, and its save slots as `saved rbx`).
//! Made once per printing from the decompilation's [`Locations`], which
//! the session computes once per decompilation where its options ask for
//! them ([`crate::Options::locations`]).
//!
//! [`Document`]: crate::Document

use std::collections::BTreeMap;

use binbun::data::ImageData;
use binbun::decompile::Decompiled;
use binbun::lift::{piece_name, register_names};
use binbun::locations::{Holder, Locations, Piece, Source, stack_operands};
use binbun_ast::ir::VarId;
use binbun_loader::Image;
use binbun_print::c;
use binbun_print::c::Image as _;
use binbun_print::layout::render;
use binbun_print::style::Style;
use binbun_semantics::Declarations;
use binbun_semantics::ir::RegisterId;

/// A variable as its function's C prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The variable, of the decompilation's final L2.
    pub variable: VarId,
    /// Its name.
    pub name: String,
    /// Its type, as a cast names it (`char *`); empty where C has no name
    /// for it.
    pub ty: String,
}

/// A variable held in a register at an instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The bits holding it, as an operand names them (`esi`: the low 32
    /// bits of `rsi`).
    pub place: String,
    /// The variable.
    pub variable: Named,
}

/// What a register holds at an instruction, as a hover tells it
/// ([`Variables::register`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holding<'v> {
    /// The register's name, all of it (`rdi` for `edi`).
    pub register: &'v str,
    /// Whether the instruction's own writes write it: what it holds is
    /// then what they leave there, just after the instruction.
    pub written: bool,
    /// The variables it holds: none if no row says it holds one.
    pub held: &'v [Held],
}

/// A slot of the frame ([`Frame`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Its first byte, from the entry stack pointer.
    pub offset: i64,
    /// Its size in bytes.
    pub bytes: u64,
    /// What holds it: a variable, or a register's caller value.
    pub holder: SlotHolder,
}

/// What holds a frame slot ([`Slot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotHolder {
    /// A variable: a frame variable, a slot's local, a spill, a stack
    /// parameter.
    Variable(Named),
    /// The caller's value of this register (by its name), saved.
    Saved(String),
}

/// The frame laid out by offset from the entry stack pointer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// How many bytes it takes below the entry stack pointer.
    pub bytes: u64,
    /// Its slots, by offset.
    pub slots: Vec<Slot>,
}

/// Where a function's variables are at its instructions ([the
/// module](self)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Variables {
    /// The function's entry.
    pub entry: u64,
    /// Each name an operand gives a part of a register below (`edi`,
    /// `rdi`), with the register's own name (`rdi`).
    pub aliases: BTreeMap<String, String>,
    /// By instruction address, what each register (by its own name) holds
    /// on arrival.
    pub arrival: BTreeMap<u64, BTreeMap<String, Vec<Held>>>,
    /// By instruction address, every register (but the flags) its own
    /// writes write, with what they leave there.
    pub written: BTreeMap<u64, BTreeMap<String, Vec<Held>>>,
    /// By instruction address, the variable its stack operand is.
    pub stack: BTreeMap<u64, VarId>,
    /// The frame.
    pub frame: Frame,
}

impl Variables {
    /// What the register an operand of the instruction at `address` calls
    /// `name` holds there: where the instruction's own writes write it,
    /// what they leave just after it; else what the rows say it holds on
    /// arrival. `None` where `name` is no register this knows of (it
    /// holds no variable there either way).
    pub fn register(&self, address: u64, name: &str) -> Option<Holding<'_>> {
        let register = self.aliases.get(name)?;
        let after = self
            .written
            .get(&address)
            .and_then(|registers| registers.get(register));
        let held = after
            .or_else(|| {
                self.arrival
                    .get(&address)
                    .and_then(|registers| registers.get(register))
            })
            .map_or(&[][..], Vec::as_slice);
        Some(Holding {
            register,
            written: after.is_some(),
            held,
        })
    }

    /// The variables the register an operand of the instruction at
    /// `address` calls `name` holds there ([`Self::register`]).
    pub fn held_by(&self, address: u64, name: &str) -> impl Iterator<Item = VarId> + '_ {
        self.register(address, name)
            .into_iter()
            .flat_map(|holding| holding.held.iter().map(|held| held.variable.variable))
    }
}

/// What printing needs to name a function's variables: the image's
/// architecture, the declarations and style types are named under, and
/// the C's names of its variables.
pub(crate) struct Naming<'a> {
    /// The image (its architecture names registers).
    pub(crate) image: &'a Image<'a>,
    /// The image's data (its `long`'s width).
    pub(crate) data: &'a ImageData<'a>,
    /// Its architecture's declarations.
    pub(crate) declarations: &'a Declarations,
    /// The style the C is printed in.
    pub(crate) style: &'a Style,
    /// Each variable's name as the C prints it (its first use).
    pub(crate) printed: &'a BTreeMap<VarId, String>,
}

/// The variables of `decompiled` (of the function at `entry`) at its
/// instructions, from `locations` ([the module](self)), named as
/// `naming` says. A variable the C does not print is left out but in the
/// frame, where its slot is named by its L2 name, else `v` and its
/// number.
#[expect(
    clippy::too_many_lines,
    reason = "the registers on arrival and written, the stack, the frame"
)]
pub(crate) fn variables(
    entry: u64,
    decompiled: &Decompiled,
    locations: &Locations,
    naming: &Naming<'_>,
) -> Variables {
    let l2 = &decompiled.l2;
    let types: Vec<String> = c::type_names(
        &l2.types,
        naming.declarations,
        naming.style,
        naming.data.long_width(),
    )
    .map(|names| {
        names
            .iter()
            .map(|name| {
                name.as_ref()
                    .map(|document| render(document, naming.style).trim().to_owned())
                    .unwrap_or_default()
            })
            .collect()
    })
    .unwrap_or_default();
    let named = |variable: VarId, printed: Option<&String>| -> Option<Named> {
        let ty = l2
            .var(variable)
            .and_then(|v| types.get(v.ty.0 as usize))
            .cloned()
            .unwrap_or_default();
        Some(Named {
            variable,
            name: printed.cloned()?,
            ty,
        })
    };
    let mut registers: BTreeMap<RegisterId, String> = BTreeMap::new();
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut name_of = |register: RegisterId| -> String {
        registers
            .entry(register)
            .or_insert_with(|| {
                let parts = register_names(naming.image, register);
                let own = parts
                    .last()
                    .map_or_else(|| format!("r{}", register.0), |(_, name)| name.clone());
                for (_, name) in parts {
                    aliases.insert(name, own.clone());
                }
                aliases.insert(own.clone(), own.clone());
                own
            })
            .clone()
    };
    let place = |piece: Piece| {
        piece_name(naming.image, piece.register, piece.offset, piece.width).unwrap_or_default()
    };
    let held = |variable: VarId, piece: Piece| {
        Some(Held {
            place: place(piece),
            variable: named(variable, naming.printed.get(&variable))?,
        })
    };
    let mut arrival: BTreeMap<u64, BTreeMap<String, Vec<Held>>> = BTreeMap::new();
    let mut written: BTreeMap<u64, BTreeMap<String, Vec<Held>>> = BTreeMap::new();
    for row in locations.stack_pointer().rows() {
        for location in locations.at(row.address) {
            let Source::Register(piece) = location.place else {
                continue;
            };
            if let Some(held) = held(location.variable, piece) {
                let register = name_of(piece.register);
                arrival
                    .entry(row.address)
                    .or_default()
                    .entry(register)
                    .or_default()
                    .push(held);
            }
        }
        for write in locations.written(row.address) {
            let register = name_of(write.register);
            let list: Vec<Held> = write
                .variables
                .iter()
                .filter_map(|&(variable, piece)| held(variable, piece))
                .collect();
            written
                .entry(row.address)
                .or_default()
                .insert(register, list);
        }
    }
    let stack = stack_operands(decompiled)
        .into_iter()
        .map(|(address, operand)| (address, operand.variable))
        .collect();
    let layout = locations.frame(decompiled);
    let slots = layout
        .slots
        .iter()
        .filter_map(|slot| {
            let holder = match slot.holder {
                Holder::Variable(variable) => {
                    let fallback = l2
                        .var(variable)
                        .and_then(|v| v.name.as_ref())
                        .map_or_else(|| format!("v{}", variable.0), |name| name.text.clone());
                    let printed = naming.printed.get(&variable).unwrap_or(&fallback);
                    SlotHolder::Variable(named(variable, Some(printed))?)
                }
                Holder::Saved(register) => SlotHolder::Saved(name_of(register)),
            };
            Some(Slot {
                offset: slot.offset,
                bytes: slot.bytes,
                holder,
            })
        })
        .collect();
    Variables {
        entry,
        aliases,
        arrival,
        written,
        stack,
        frame: Frame {
            bytes: layout.bytes,
            slots,
        },
    }
}

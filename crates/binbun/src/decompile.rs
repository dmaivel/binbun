//! Recovered functions as C: each function's L1 lowered to L2, structured,
//! typed and printed, the passes on L1 and on L2 run by a pass manager per
//! function ([`binbun_semantics::core::pass`]), with the structure check
//! (L2's control flow against L1's CFG, [`validate::structure`]). Every
//! function reads the one interface of each function of the program,
//! found once for the whole program ([`callers`],
//! [`Callers::interfaces`]), so one function
//! decompiled alone and the whole program agree; the whole program is
//! decompiled callees first as [`stream`] hands the functions over, on
//! worker threads as the stream goes on ([`stream_parallel`],
//! [`threads`]).

mod callers;
mod pool;
mod stream;

use std::collections::{BTreeMap, BTreeSet};

use crate::cfg::{FunctionId, Program};
use binbun_ast::ir::{
    Block, CatchType, Escape, Function as Ast, HandlerKind, SehFilter, Stmt, StmtId,
};
use binbun_decompile::data::Data;
use binbun_decompile::itanium::{Action, CatchDispatch, Exceptions, Floor, TryRegions, Unknown};
use binbun_decompile::lower::{self as lowering, Context, Facts, Interface, Started};
use binbun_decompile::mapping::Mapping;
use binbun_decompile::msvc::ExceptionCodes;
use binbun_decompile::names;
use binbun_decompile::pass::{self as l2, Feeds, L2Env};
use binbun_decompile::prototype::Prototypes;
use binbun_decompile::range::Indices;
use binbun_decompile::scopes::Scopes;
use binbun_decompile::simplify::coalesce::Coalesce;
use binbun_decompile::simplify::copies::{Narrow, Propagate, Prune};
use binbun_decompile::simplify::counters::Counters;
use binbun_decompile::simplify::division::Divisions;
use binbun_decompile::simplify::fields::DeclaredFields;
use binbun_decompile::simplify::rules::Rewrite;
use binbun_decompile::simplify::signs::Signs;
use binbun_decompile::simplify::sink::Sink;
use binbun_decompile::structure::{
    ArrayLoops, CommonArms, Conditions, Exits, Forward, GotoReason, LoopHeads, Loops,
    Options as StructureOptions, Rewrites, Rotated, ShortCircuit, Structure, Switches,
};
use binbun_decompile::validate::{self, Link, Mismatch};
use binbun_loader::{CallSite, Catch, Clause, HandlerTable, Image, ScopeAction, TypeInfo};
use binbun_print::c::{Image as Printing, Mode, Opaque, Unknowns};
use binbun_print::layout;
use binbun_print::style::{IntSpelling, Naming, Placement, Spacing, Style};
use binbun_semantics::Declarations;
use binbun_semantics::core::pass::{Broken, Changed, Fuel, Manager, Pass, PassStats, Refusal};
use binbun_semantics::ir::RegisterId;
use binbun_ssa::constant::{Constants, FoldBranches};
use binbun_ssa::float::{AssumeEmptyX87, AssumeFloatControls, AssumeFloatResults, Control};
use binbun_ssa::graph::Dominators;
use binbun_ssa::implied::FoldImplied;
use binbun_ssa::ir::Function;
use binbun_ssa::jump::Switches as JumpSwitches;
use binbun_ssa::pass::{self as l1, L1Env};
use binbun_ssa::stack::Stack;
use binbun_ssa::stack::{
    AssumeAligned, AssumeAuthenticated, AssumeCanonical, AssumeDereferenced, AssumeStackProtector,
    Protector, TailJumps,
};
use std::rc::Rc;

use crate::data::ImageData;
use crate::funclets::catch_all;
use crate::lift::{ImageEnvironment, lift_function, lift_function_leaving, lift_function_recorded};
use crate::memory::ImageMemory;
use crate::summary::Summaries;
use crate::target::{convention_of, setup};

pub use binbun_decompile::typing::Outcome;
pub use callers::{Callers, callers, callers_for};
pub(crate) use callers::{Lowerer, callers_on};
pub(crate) use pool::Pool;
pub use stream::{Interfaces, stream, stream_parallel};
pub(crate) use stream::{Lifted, stream_kept, stream_on};

/// The threads whole-program decompilation works on
/// ([`stream_parallel`]): `BINBUN_THREADS` if it is a positive number (1:
/// all on the calling thread, as [`stream`] hands functions over), else
/// as many as the process may run at once
/// ([`std::thread::available_parallelism`], which honours the CPU
/// affinity `taskset` sets), else one.
pub fn threads() -> usize {
    std::env::var("BINBUN_THREADS")
        .ok()
        .and_then(|threads| threads.parse().ok())
        .filter(|&threads| threads > 0)
        .or_else(|| std::thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

/// Whether the L1 and L2 verifiers run after every pass that changes the
/// function: in debug builds, and where `BINBUN_VERIFY_PASSES` is set;
/// else once per stage ([`Manager::with_stage_verifier`]: the exact L1's
/// passes, the assumptions', L2's), which finds the same broken
/// functions for a fraction of the cost and names the passes of the stage.
fn verify_each_pass() -> bool {
    static EACH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *EACH.get_or_init(|| {
        cfg!(debug_assertions) || std::env::var_os("BINBUN_VERIFY_PASSES").is_some()
    })
}

/// `manager` with `verifier`, run as [`verify_each_pass`] says.
fn verified<F, E>(
    manager: Manager<F, E>,
    verifier: fn(&F, &E) -> Result<(), String>,
) -> Manager<F, E> {
    if verify_each_pass() {
        manager.with_verifier(verifier)
    } else {
        manager.with_stage_verifier(verifier)
    }
}

/// How functions are decompiled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The name of the style preset the C is laid out in; `None`: no C
    /// (L1 and L2 only).
    pub style: Option<String>,
    /// The passes not run, by name ([`passes`]).
    pub disabled: Vec<String>,
    /// The assumptions the C is decompiled under (none by default).
    pub assume: Assumptions,
    /// How the C spells integer types: fixed-width (`int32_t`, the
    /// default) or C's own names for the image's data model (`int`,
    /// `long`).
    pub types: IntSpelling,
    /// Where the C declares locals: in the blocks using them (the
    /// default), or all at the top.
    pub declarations: Placement,
    /// How the C names variables with no name of their own: by kind and
    /// number (`a1`, `v7`, the default), or by where the machine code kept
    /// them (`arg1`, `rax`, `var_58`).
    pub names: Naming,
    /// Whether empty lines part a block's statements into paragraphs
    /// (the default) or none do.
    pub spacing: Spacing,
}

/// An assumption the C may be decompiled under ([`Assumptions`]): each
/// hides the checks and the arguments it rules out, never lies about the
/// rest. Without any, the C is what the machine code does, every fault it
/// can take included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Assumption {
    /// Every address a function dereferences is canonical and aligned
    /// ([`AssumeDereferenced`]; pointers to C's own types, which ask
    /// their alignment of the address, not to alignment-1 ones).
    Canonical,
    /// The stack pointer is aligned at entry as the ABI says
    /// ([`AssumeAligned`]).
    StackAlignment,
    /// A return address signed with pointer authentication authenticates
    /// ([`AssumeAuthenticated`]).
    ReturnAuthentication,
    /// Floating-point instructions run under the controls a process
    /// starts with ([`AssumeFloatControls`]), a NaN is not told from
    /// another and a float converted to an integer is in its range
    /// ([`AssumeFloatResults`]; C's comparisons and conversions).
    FloatDefaults,
    /// The x87 stack is empty at entry and holds no argument
    /// ([`AssumeEmptyX87`]; [`callers`]).
    EmptyX87,
    /// The stack protector's canary is unchanged when checked
    /// ([`AssumeStackProtector`]).
    StackProtector,
    /// A `futex` operation's command is its constant's
    /// ([`Context::assume_futex`]).
    Futex,
    /// No code steps back from a stack address a function passes on
    /// ([`Context::assume_forward_reach`]).
    FrameReach,
    /// A callee-saved register a function saves and restores holds no
    /// argument ([`callers`]).
    KeptRegisters,
    /// An argument register a function only passes on holds no argument
    /// unless a call sets it ([`callers`]).
    PassedOn,
    /// A call passes its arguments in order, each one set
    /// ([`Context::assume_arguments_in_order`]).
    ArgumentsInOrder,
}

impl Assumption {
    /// Every assumption, in the order `binbun --help` states them.
    pub const ALL: [Self; 11] = [
        Self::Canonical,
        Self::StackAlignment,
        Self::ReturnAuthentication,
        Self::FloatDefaults,
        Self::EmptyX87,
        Self::StackProtector,
        Self::Futex,
        Self::FrameReach,
        Self::KeptRegisters,
        Self::PassedOn,
        Self::ArgumentsInOrder,
    ];

    /// Its name, as `--assume` and the Python API take it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Canonical => "canonical",
            Self::StackAlignment => "stack-alignment",
            Self::ReturnAuthentication => "return-authentication",
            Self::FloatDefaults => "float-defaults",
            Self::EmptyX87 => "empty-x87",
            Self::StackProtector => "stack-protector",
            Self::Futex => "futex",
            Self::FrameReach => "frame-reach",
            Self::KeptRegisters => "kept-registers",
            Self::PassedOn => "passed-on",
            Self::ArgumentsInOrder => "arguments-in-order",
        }
    }

    /// The assumption named `name` ([`Self::name`]).
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|assumption| assumption.name() == name)
    }

    /// What it assumes, as `binbun --help` states it.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::Canonical => {
                "every address a function dereferences (loads from, stores to, calls or jumps to) is canonical, and aligned for the type it is read or written as"
            }
            Self::StackAlignment => {
                "the stack pointer is aligned at entry as the ABI says (x86-64: 16-byte aligned at the call, before it pushed the return address)"
            }
            Self::ReturnAuthentication => {
                "a return address signed with pointer authentication authenticates (AArch64)"
            }
            Self::FloatDefaults => {
                "floating-point instructions run with the controls a process starts with (to nearest, every exception masked, no flush to zero, denormals as they are) unless the function loads the control register itself, a NaN is not told from another and a float converted to an integer is in its range"
            }
            Self::EmptyX87 => {
                "the x87 register stack is empty at a function's entry, TOP 0, and the x87 unit holds no argument (x86-64)"
            }
            Self::StackProtector => {
                "a function the stack protector guards finds the canary (MSVC: the security cookie) it saved at entry unchanged when it checks it before returning (no write past a buffer reaches it), so it never calls __stack_chk_fail, and MSVC's __security_check_cookie returns having changed only its scratch registers, nothing else reading the saved cookie"
            }
            Self::Futex => {
                "a futex operation made of a constant and another value has the constant's command, the other value giving only its private and clock flags (Linux)"
            }
            Self::FrameReach => {
                "no code steps back from an address of a function's stack frame that the function passes or stores to the frame's bytes below it (as container_of does), nor past the object there: the bytes up to the next the function accesses itself, unless a declared parameter's type says more"
            }
            Self::KeptRegisters => {
                "a register a function must keep, and saves and restores, holds no argument"
            }
            Self::PassedOn => {
                "an argument register a function only passes on as it found it holds no argument where the function's declaration places no parameter in it, where some call of the program leaves it undefined, or where it goes past a variadic function's named parameters, to an undeclared import, or to a call through a pointer after the last argument that call sets, and no call sets it"
            }
            Self::ArgumentsInOrder => {
                "a call passes its arguments in order, each one set, so past the parameters its callee's declaration or interface places it passes nothing at or after the first argument register it leaves undefined or as an earlier call may have left it"
            }
        }
    }

    /// Its bit in [`Assumptions`].
    const fn bit(self) -> u16 {
        1 << self as u16
    }
}

/// The assumptions C is decompiled under, a set of [`Assumption`]s: binbun's
/// front ends take [`Self::ALL`] unless told otherwise; [`Self::NONE`]
/// (the default here) gives what the machine code does, every fault it
/// can take included, in C that compiles as written. Under any, the C is
/// checked against the L1 those assumptions make ([`assumed_l1`]): it
/// differs from the C under none only on runs they rule out, and prints
/// instructions without semantics as `__asm` blocks ([`Opaque::Asm`]),
/// which no compiler takes.
#[derive(
    Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Assumptions(u16);

impl Assumptions {
    /// None: the C as the machine code does it.
    pub const NONE: Self = Self(0);
    /// Every one ([`Assumption::ALL`]).
    pub const ALL: Self = Self((1 << Assumption::ALL.len()) - 1);
    /// Those whose L1 passes make the L1 the C is lowered from
    /// ([`assumed_l1`]).
    const L1: Self = Self(
        Assumption::Canonical.bit()
            | Assumption::StackAlignment.bit()
            | Assumption::ReturnAuthentication.bit()
            | Assumption::FloatDefaults.bit()
            | Assumption::EmptyX87.bit()
            | Assumption::StackProtector.bit(),
    );
    /// Those lowering takes ([`Context`]).
    const LOWERING: Self = Self(
        Assumption::Futex.bit() | Assumption::FrameReach.bit() | Assumption::ArgumentsInOrder.bit(),
    );

    /// Their bits, one per assumption, in [`Assumption::ALL`]'s order
    /// from the lowest.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Those `bits` stand for ([`Self::bits`]); a bit no assumption has
    /// counts for nothing.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Whether `assumption` is among them.
    pub const fn contains(self, assumption: Assumption) -> bool {
        self.0 & assumption.bit() != 0
    }

    /// These and `assumption`.
    #[must_use]
    pub const fn with(self, assumption: Assumption) -> Self {
        Self(self.0 | assumption.bit())
    }

    /// These but `assumption`.
    #[must_use]
    pub const fn without(self, assumption: Assumption) -> Self {
        Self(self.0 & !assumption.bit())
    }

    /// Whether there are none.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// How many there are.
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Each, in [`Assumption::ALL`]'s order.
    pub fn iter(self) -> impl Iterator<Item = Assumption> {
        Assumption::ALL
            .into_iter()
            .filter(move |&assumption| self.contains(assumption))
    }

    /// Those of `list`: `all`, `none`, or names ([`Assumption::name`])
    /// parted by commas.
    ///
    /// # Errors
    ///
    /// A name no assumption has, with the names there are.
    pub fn parse(list: &str) -> Result<Self, String> {
        match list {
            "all" => Ok(Self::ALL),
            "none" => Ok(Self::NONE),
            _ => list
                .split(',')
                .map(|name| {
                    Assumption::named(name.trim()).ok_or_else(|| {
                        let names: Vec<&str> = Assumption::ALL.iter().map(|a| a.name()).collect();
                        format!(
                            "no assumption {name:?}; the assumptions are all, none or {}",
                            names.join(", ")
                        )
                    })
                })
                .collect(),
        }
    }

    /// Whether any of them makes the L1 the C is lowered from
    /// ([`assumed_l1`]): one of [`Assumption::Canonical`] to
    /// [`Assumption::StackProtector`].
    pub const fn assumes_l1(self) -> bool {
        self.0 & Self::L1.0 != 0
    }

    /// Whether any of them changes how lowering finds a function's
    /// interface ([`Assumption::Futex`], [`Assumption::FrameReach`],
    /// [`Assumption::ArgumentsInOrder`]).
    pub const fn assumes_lowering(self) -> bool {
        self.0 & Self::LOWERING.0 != 0
    }

    /// How the C prints under them: instructions without semantics as
    /// calls that compile under none, else as `__asm` blocks; pointers
    /// to C's own types under [`Assumption::Canonical`]; floating-point
    /// comparisons and conversions as C's under
    /// [`Assumption::FloatDefaults`].
    pub const fn mode(self) -> Mode {
        Mode {
            opaque: if self.is_empty() {
                Opaque::Calls
            } else {
                Opaque::Asm
            },
            aligned: self.contains(Assumption::Canonical),
            float_defaults: self.contains(Assumption::FloatDefaults),
        }
    }
}

impl FromIterator<Assumption> for Assumptions {
    fn from_iter<I: IntoIterator<Item = Assumption>>(iter: I) -> Self {
        iter.into_iter().fold(Self::NONE, Self::with)
    }
}

/// `all`, `none`, or their names parted by commas ([`Assumptions::parse`]
/// reads it back).
impl std::fmt::Display for Assumptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::ALL => f.write_str("all"),
            Self::NONE => f.write_str("none"),
            _ => {
                for (at, assumption) in self.iter().enumerate() {
                    if at > 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(assumption.name())?;
                }
                Ok(())
            }
        }
    }
}

impl std::fmt::Debug for Assumptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Assumptions({self})")
    }
}

/// The names of the passes, in the order they run: on L1, then (after
/// lowering) on L2.
pub fn passes() -> [&'static str; 27] {
    [
        TailJumps::default().name(),
        AssumeCanonical.name(),
        FoldBranches.name(),
        FoldImplied.name(),
        CatchDispatch::default().name(),
        ExceptionCodes.name(),
        Structure::default().name(),
        TryRegions.name(),
        Sink.name(),
        Propagate.name(),
        Coalesce.name(),
        Prune.name(),
        Narrow.name(),
        Rewrite::default().name(),
        Divisions.name(),
        ShortCircuit::default().name(),
        Exits::default().name(),
        CommonArms.name(),
        Counters.name(),
        ArrayLoops::default().name(),
        Loops::default().name(),
        Switches.name(),
        DeclaredFields.name(),
        Signs.name(),
        Conditions.name(),
        Forward.name(),
        Scopes.name(),
    ]
}

/// Fuel per node of an L1 function (a block or an instruction) for the
/// passes its manager runs: each pass spends a unit per node it visits, so
/// this is 16 passes over the whole function (two run). A pass out of fuel
/// refuses and leaves the function as it was.
const FUEL: u64 = 16;

/// Fuel per node of an L2 function (a statement or an expression, as
/// lowered): structuring, the last dead code and loops (a pass each),
/// and [`ROUNDS`] rounds of the eight simplification passes (each
/// about a pass over the function, [`Rewrite`] up to two, [`Coalesce`]'s
/// liveness and values a few, more in nested loops), with room to spare.
/// At 64, libc's largest functions ran out before the last dead code.
const L2_FUEL: u64 = 128;

/// Rounds of the simplification passes ([`l2_passes`]) at most: each
/// round's copies, dead code and rewrites feed the next (a copy removed
/// makes a value read once, a rewrite makes a variable unread), and on
/// the fixture, bash and libc nearly every function is stable by the
/// third.
pub const ROUNDS: usize = 4;

/// The manager the L2 passes run under ([`l2_passes`]).
pub type L2Manager<'e> = Manager<Ast, L2Env<'e>>;

/// What a recording manager kept ([`Manager::record`]).
#[derive(Clone, Debug, Default)]
pub struct Recorded<F> {
    /// The function as each pass that changed it left it, with the pass's
    /// name, in order.
    pub stages: Vec<(&'static str, F)>,
    /// The refusals, in order, with the pass that refused.
    pub refusals: Vec<(&'static str, Refusal)>,
}

impl<F> Recorded<F> {
    /// What `manager` kept and its refusals.
    fn of<E>(manager: &mut Manager<F, E>) -> Self {
        Self {
            stages: manager.recorded(),
            refusals: manager.refusals().to_vec(),
        }
    }
}

/// The L2 passes after lowering, under one manager with L2's
/// verifier after each change, but the passes `disabled`:
///
/// 1. [`CatchDispatch`] (a landing pad's selector tests as its `Try`'s
///    handlers), [`ExceptionCodes`] (what an `__except` block receives
///    as the exception code), [`Structure`] (refused: the goto form, as
///    correct), then
///    [`TryRegions`] (the `Try`s of a landing pad as one, nested as the
///    exception tables say);
/// 2. to a fixed point (at most [`ROUNDS`] rounds), in order:
///    [`Sink`] (assignments with no effect but their write moved down to
///    their uses), [`Propagate`] (copies, values read once and call
///    results read once into their readers), [`Coalesce`] (the two
///    variables of a copy made one where they never differ while both
///    live), [`Prune`] (assignments nothing reads), [`Narrow`] (variables read
///    only in their low bits, or assigned only extensions), [`Rewrite`] (the
///    proved rules and constant
///    folding), [`Divisions`] (multiply-high sequences back to division
///    by a constant, which leaves the multiply-high's variables to the
///    next round's dead code), [`ShortCircuit`] (nested decisions to
///    `&&`/`||`, which the simplifications make possible where they
///    remove the code before an inner decision);
/// 3. [`Prune`] once more (what the fixed point's last round left:
///    coalescing's copies of a variable to itself);
///    then [`Exits`] (a `goto` to a small exit, at most eight statements
///    ending in a `return` or a call that does not return, replaced by a
///    copy of it: after the fixed point, so that `&&`/`||` have merged
///    the decisions going to one exit and the exits are as small as they
///    get) and, if it copied one, the fixed point and [`Prune`] again
///    (what the copies make foldable: `v = 0; return v;`);
/// 4. [`CommonArms`] (the statements both arms of an `if` begin with
///    before it, those both end with after it: the guard of an inverted
///    `for` is then its loop's alone), [`Counters`] (a local stepped by
///    an element's size and added to pointers as a count of the
///    elements), [`ArrayLoops`] (pointer loops
///    through an array as loops of an index; then, if it rewrote one, the
///    fixed point and [`Prune`] again: the end pointers it leaves unread
///    go, a start read once moves into its reads, and their offsets fold),
///    then
///    [`Loops`] (`do`-`while`s guarded by their own condition as
///    `while`, `for` loops, proved exit conditions as `<`, counted rotated
///    loops as `for`);
///    then [`Switches`] (comparison chains on one value as `switch`);
/// 5. [`DeclaredFields`] (what is read and written through the thread
///    pointer, typed by the structure its platform declares);
/// 6. [`Signs`] (operations on values that read the same signed or
///    unsigned in the signedness of their operands' types; a local's own
///    signedness is the printer's choice);
/// 7. [`Conditions`] (an assignment into the condition after it that
///    reads it: `if ((v = f()) != 0)`, `while ((c = getc(s)) != -1)`;
///    last, so that no other pass sees an assignment expression) and,
///    if it moved one, [`ShortCircuit`] again (the `if` it leaves may be
///    all of its block's code now);
/// 8. [`Forward`] (the forward `goto`s the passes since [`Exits`] left
///    alone in an `if`'s arm beside the code they skip, folded into the
///    `if`: decisions with a load between them are one `&&` only now);
/// 9. [`Scopes`] (each local declared in the innermost block holding its
///    uses where no value flows in, its first assignment its
///    initializer, a `for`'s counter in its header; last, as the
///    others move statements).
///
/// Structuring comes first because the simplifications read the
/// structure (a value moves only forward within a block, into a loop only
/// if nothing in the loop changes what it reads). Decompilation
/// ([`decompile`]) and the corpus test both run this, so what is checked
/// is what is printed.
///
/// Then the structure check against `prepared`, the L1 `l2` was lowered
/// from ([`validate::structure`], [`Passed::structure`]). Where it refuses
/// a function structuring joined duplicated tests in whose ways pass
/// blocks of their own ([`Rewrites::passing`]: L1 blocks the check
/// compares by what they do), the passes run again on the function as
/// lowered without such joins: what is printed of duplicated tests is
/// what the check proves.
///
/// Returns the manager (its counts), why catch dispatch left each
/// landing pad's `Try`s on the goto floor ([`CatchDispatch::floors`]),
/// why structuring wrote each `goto` ([`Structure::into_reasons`]),
/// how many pointer loops became array loops ([`ArrayLoops::rewritten`])
/// and what became of the `do`-`while`s ([`Loops::rotated`]).
///
/// # Errors
///
/// A pass left the function failing its verifier.
pub fn l2_passes<'e>(
    l2: &mut Ast,
    env: &L2Env<'e>,
    disabled: &[String],
    prepared: &Prepared,
) -> Result<Passed<'e>, String> {
    l2_passes_recorded(l2, env, disabled, prepared, false)
}

/// [`l2_passes`], the manager recording ([`Manager::record`]: the
/// function after each pass that changed it, [`Passed::manager`]) if
/// `record` (that of the passes' last run).
///
/// # Errors
///
/// As for [`l2_passes`].
pub(crate) fn l2_passes_recorded<'e>(
    l2: &mut Ast,
    env: &L2Env<'e>,
    disabled: &[String],
    prepared: &Prepared,
    record: bool,
) -> Result<Passed<'e>, String> {
    let lowered = l2.clone();
    let passed = l2_passes_under(l2, env, (disabled, prepared), record, Rewrites::default())?;
    if passed.structure.is_ok() || passed.passing == 0 {
        return Ok(passed);
    }
    *l2 = lowered;
    let strict = Rewrites {
        passing: false,
        ..Rewrites::default()
    };
    l2_passes_under(l2, env, (disabled, prepared), record, strict)
}

/// The passes of [`l2_passes`] but those `disabled`, structuring under
/// `rewrites`, the manager recording if `record`; then the structure
/// check against `prepared`.
fn l2_passes_under<'e>(
    l2: &mut Ast,
    env: &L2Env<'e>,
    (disabled, prepared): (&[String], &Prepared),
    record: bool,
    rewrites: Rewrites,
) -> Result<Passed<'e>, String> {
    let mut manager = verified(
        Manager::new(Fuel::new(L2_FUEL.saturating_mul(l2::size(l2)))),
        l2::verify,
    );
    for name in disabled {
        manager.disable(name);
    }
    if record {
        manager.record();
    }
    let fails = |broken: Broken| fails("L2", &broken);
    let mut dispatch = CatchDispatch::default();
    manager.run(&mut dispatch, l2, env).map_err(fails)?;
    manager.run(&mut ExceptionCodes, l2, env).map_err(fails)?;
    let mut structure = Structure::new(StructureOptions {
        rewrites,
        ..StructureOptions::default()
    });
    manager.run(&mut structure, l2, env).map_err(fails)?;
    manager.run(&mut TryRegions, l2, env).map_err(fails)?;
    let (mut rewrite, mut short) = (Rewrite::default(), ShortCircuit::default());
    let mut simplify = |manager: &mut L2Manager<'e>, l2: &mut Ast| {
        manager.fixpoint(
            &mut [
                &mut Sink,
                &mut Propagate,
                &mut Coalesce,
                &mut Prune,
                &mut Narrow,
                &mut rewrite,
                &mut Divisions,
                &mut short,
            ],
            ROUNDS,
            l2,
            env,
        )?;
        // The fixed point may end (at its last round) with what coalescing
        // left (a variable's copy to itself) or propagation made unread.
        manager.run(&mut Prune, l2, env)
    };
    simplify(&mut manager, l2).map_err(fails)?;
    if manager.run(&mut Exits::default(), l2, env).map_err(fails)? == Changed::Yes {
        simplify(&mut manager, l2).map_err(fails)?;
    }
    manager.run(&mut CommonArms, l2, env).map_err(fails)?;
    manager.run(&mut LoopHeads, l2, env).map_err(fails)?;
    manager.run(&mut Counters, l2, env).map_err(fails)?;
    let mut arrays = ArrayLoops::default();
    manager.run(&mut arrays, l2, env).map_err(fails)?;
    if arrays.rewritten() > 0 {
        // An end pointer only the rewritten tests read is dead; a start
        // read once moves into its reads, and their offsets fold (`(p +
        // 64) + 4·i - 64`).
        simplify(&mut manager, l2).map_err(fails)?;
    }
    let mut loops = Loops::default();
    manager.run(&mut loops, l2, env).map_err(fails)?;
    manager.run(&mut Switches, l2, env).map_err(fails)?;
    manager.run(&mut DeclaredFields, l2, env).map_err(fails)?;
    manager.run(&mut Signs, l2, env).map_err(fails)?;
    if manager.run(&mut Conditions, l2, env).map_err(fails)? == Changed::Yes {
        manager
            .run(&mut ShortCircuit::default(), l2, env)
            .map_err(fails)?;
    }
    manager.run(&mut Forward, l2, env).map_err(fails)?;
    manager.run(&mut Scopes, l2, env).map_err(fails)?;
    manager.run(&mut Indices, l2, env).map_err(fails)?;
    manager.check(l2, env).map_err(fails)?;
    let stats = structure.stats();
    Ok(Passed {
        manager,
        floors: dispatch.floors,
        join_copies: stats.map_or((0, 0), |stats| (stats.copies, stats.copied)),
        passing: stats.map_or(0, |stats| stats.passing),
        goto_reasons: structure.into_reasons(),
        array_loops: arrays.rewritten(),
        rotated: loops.rotated().clone(),
        outcomes: loops.outcomes().clone(),
        rules: loops.applied().clone(),
        structure: validate::structure(
            &prepared.l1,
            l2,
            env.exceptions,
            &prepared.facts.switches,
            &prepared.facts.stack,
        ),
    })
}

/// What the L2 passes ([`l2_passes`]) leave besides the function.
#[derive(Debug)]
pub struct Passed<'e> {
    /// The manager: each pass's and analysis's counts.
    pub manager: L2Manager<'e>,
    /// Why catch dispatch left each landing pad's `Try`s on the goto
    /// floor, by the pad's address.
    pub floors: BTreeMap<u64, Floor>,
    /// Why structuring wrote each `goto`, by its statement (the
    /// statement may be another or gone since: [`Structure::into_reasons`]).
    pub goto_reasons: BTreeMap<StmtId, GotoReason>,
    /// How many `goto`s structuring replaced by a copy of the small join
    /// they went to, and the statements copied.
    pub join_copies: (usize, usize),
    /// How many sets of duplicated tests structuring joined a way of
    /// which passes blocks of its own ([`Rewrites::passing`]).
    pub passing: usize,
    /// How many pointer loops became array loops.
    pub array_loops: usize,
    /// What became of the `do`-`while`s.
    pub rotated: BTreeMap<Rotated, usize>,
    /// What became of each `do`-`while`, by the statement that is the
    /// loop now ([`Loops::outcomes`]).
    pub outcomes: BTreeMap<StmtId, Rotated>,
    /// The loop rules applied to each loop, by the statement that is the
    /// loop now ([`Loops::applied`]).
    pub rules: BTreeMap<StmtId, BTreeSet<u8>>,
    /// What the structure check finds of the function the passes leave
    /// ([`validate::structure`]).
    pub structure: Result<(), Mismatch>,
}

/// One function decompiled, or why it is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// The function.
    pub id: FunctionId,
    /// Its entry.
    pub entry: u64,
    /// Its name, if the image has one (a symbol, or an import thunk's
    /// import).
    pub name: Option<String>,
    /// What it decompiled to, or why it did not.
    pub result: Result<Decompiled, String>,
}

/// A function decompiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decompiled {
    /// Its L1 after the L1 passes ([`decompile_l1`]).
    pub l1: Function,
    /// Its L2 after the L2 passes ([`l2_passes`]), named.
    pub l2: Ast,
    /// How its L2 stands for its L1 (lowering's: parameters, returns and
    /// calls in L1's state), which running it reads.
    pub mapping: Mapping,
    /// Its C, if asked for ([`Options::style`]).
    pub c: Option<C>,
    /// Its counts.
    pub stats: Stats,
}

/// A function as a C file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C {
    /// The file: the function and the declarations it needs; it includes
    /// `binbun_defs.h` ([`binbun_print::c::HEADER`]).
    pub text: String,
    /// The casts it has.
    pub casts: usize,
    /// The conversions printed that its plan lacked
    /// ([`binbun_print::c::Counts::unplanned`]): 0 unless the plan is
    /// wrong.
    pub unplanned: usize,
    /// Its `__asm` blocks (instructions without semantics under
    /// assumptions, [`Opaque::Asm`]): with
    /// one, it is no C a compiler takes.
    pub asm: usize,
    /// The unknown values it prints, by where they come from: those the
    /// architecture leaves undefined are processor-dependent.
    pub unknowns: Unknowns,
}

/// Counts of one function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Gotos and escapes in its L2 ([`count`]).
    pub counts: Counts,
    /// Its C gotos ([`Counts::gotos`]) by why each is one ([`gotos`]).
    pub gotos: BTreeMap<GotoReason, usize>,
    /// What became of its calls' declared format strings.
    pub formats: lowering::Formats,
    /// Where its control flow differs from L1's (the structure check), if
    /// it does.
    pub structure: Option<String>,
    /// Its `Try`s left on the goto floor (a landing handler), by why
    /// catch dispatch left their landing pad ([`l2_passes`]).
    pub floors: BTreeMap<Floor, usize>,
    /// How many of its pointer loops became array loops ([`l2_passes`]).
    pub array_loops: usize,
    /// How many `goto`s structuring replaced by a copy of the small join
    /// they went to, and the statements copied ([`l2_passes`]).
    pub join_copies: (usize, usize),
    /// What became of its `do`-`while`s ([`l2_passes`]).
    pub rotated: BTreeMap<Rotated, usize>,
    /// Each pass's counts, by name: L1's, then L2's.
    pub passes: Vec<(&'static str, PassStats)>,
    /// How many times each analysis was computed, by type name.
    pub analyses: Vec<(&'static str, usize)>,
    /// What the type solver did ([`Options::solver`]).
    pub typing: Outcome,
    /// Whether it is a variadic definition, recognised and declared.
    pub variadic: lowering::Variadic,
    /// How many of the frame's slots each rule of lowering's step 3 took.
    pub frames: lowering::Frames,
    /// What became of what debug information states about it.
    pub debug: lowering::DebugCounts,
    /// The checks its assumptions hid ([`Options::assume`]; none under
    /// none).
    pub assumed: Assumed,
}

/// The checks the assumptions hid ([`assumed_l1`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assumed {
    /// Each check, one each, in order: the canonical-address checks, the
    /// stack-alignment checks, the return addresses' authentications,
    /// then the instructions whose floating-point controls and whose
    /// floating-point results were assumed, those reading the x87
    /// stack's state at entry, and the stack-protector checks; each by
    /// the address of the machine instruction it guards or is part of
    /// (where the exact C has the check; a stack-protector check: its
    /// branch, or MSVC's call of the check).
    pub sites: Vec<u64>,
    /// How many of them are canonical-address checks
    /// ([`AssumeDereferenced`]), stack-alignment checks
    /// ([`AssumeAligned`]), return-address authentications
    /// ([`AssumeAuthenticated`]), instructions run under the default
    /// floating-point controls ([`AssumeFloatControls`]), instructions
    /// whose NaN or converted integer is the operation's own
    /// ([`AssumeFloatResults`]), instructions reading an empty x87
    /// stack ([`AssumeEmptyX87`]) and stack-protector checks
    /// ([`AssumeStackProtector`]), in that order.
    pub kinds: [usize; 7],
}

impl Assumed {
    /// Whether no check was assumed.
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }
}

/// The C gotos, the escapes and the `Try`s of an L2 function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// `goto` statements, and `break`s and `continue`s of a statement other
    /// than the innermost one C's would leave (which C says with a goto).
    pub gotos: usize,
    /// Escapes: what C cannot say ([`Escape`](binbun_ast::ir::Escape)).
    pub escapes: usize,
    /// `Try` statements.
    pub tries: usize,
    /// Their handlers, by kind.
    pub handlers: Handlers,
}

/// Counts of handlers by kind ([`HandlerKind`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handlers {
    /// Landing handlers: the goto floor.
    pub landing: usize,
    /// Catches of a type.
    pub catch: usize,
    /// Catches of every exception.
    pub catch_all: usize,
    /// Cleanups.
    pub cleanup: usize,
    /// Exception specifications' handlers.
    pub unexpected: usize,
    /// `__except` handlers.
    pub except: usize,
    /// `__finally` handlers.
    pub finally: usize,
}

impl Handlers {
    /// Counts one handler of `kind`.
    fn add(&mut self, kind: &HandlerKind) {
        let slot = match kind {
            HandlerKind::Landing(_) => &mut self.landing,
            HandlerKind::Catch(_) => &mut self.catch,
            HandlerKind::CatchAll => &mut self.catch_all,
            HandlerKind::Cleanup => &mut self.cleanup,
            HandlerKind::Unexpected(_) => &mut self.unexpected,
            HandlerKind::Except(_) => &mut self.except,
            HandlerKind::Finally => &mut self.finally,
        };
        *slot += 1;
    }
}

/// The [`Counts`] of `function`.
pub fn count(function: &Ast) -> Counts {
    let mut counts = Counts::default();
    count_block(function, &function.body, None, None, &mut counts);
    counts
}

/// Counts in `block`, inside the innermost loop or switch `breakable` and
/// the innermost loop `loop_`.
fn count_block(
    function: &Ast,
    block: &Block,
    breakable: Option<StmtId>,
    loop_: Option<StmtId>,
    counts: &mut Counts,
) {
    for &id in block {
        let Some(stmt) = function.stmt(id) else {
            continue;
        };
        match stmt {
            Stmt::Goto(_) => counts.gotos += 1,
            // C says an atomic update: no escape.
            Stmt::Escape {
                kind: Escape::Update(_),
                ..
            } => {}
            Stmt::Escape { .. } => counts.escapes += 1,
            &Stmt::Break(target) if Some(target) != breakable => counts.gotos += 1,
            &Stmt::Continue(target) if Some(target) != loop_ => counts.gotos += 1,
            Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::For { .. } => {
                for inner in stmt.blocks() {
                    count_block(function, inner, Some(id), Some(id), counts);
                }
            }
            Stmt::Switch { .. } => {
                for inner in stmt.blocks() {
                    count_block(function, inner, Some(id), loop_, counts);
                }
            }
            Stmt::Try { handlers, .. } => {
                counts.tries += 1;
                for handler in handlers {
                    counts.handlers.add(&handler.kind);
                }
                for inner in stmt.blocks() {
                    count_block(function, inner, breakable, loop_, counts);
                }
            }
            Stmt::If { .. } => {
                for inner in stmt.blocks() {
                    count_block(function, inner, breakable, loop_, counts);
                }
            }
            Stmt::Assign { .. }
            | Stmt::Call { .. }
            | Stmt::Intrinsic { .. }
            | Stmt::Expr(_)
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::Label(_)
            | Stmt::Return(_)
            | Stmt::Trap(_)
            | Stmt::Unreachable
            | Stmt::VaStart { .. } => {}
        }
    }
}

/// The C gotos of `function` ([`Counts::gotos`]) by why each is one: its
/// `goto`s by `reasons` (structuring's; one it gave none to is
/// [`GotoReason::Unstructured`]), then the `break`s and `continue`s of a
/// statement other than the innermost one.
pub fn gotos(
    function: &Ast,
    reasons: &BTreeMap<StmtId, GotoReason>,
) -> BTreeMap<GotoReason, usize> {
    let mut gotos = BTreeMap::new();
    // Blocks to count, each with its innermost loop or switch and loop.
    let mut work = vec![(&function.body, None, None)];
    while let Some((block, breakable, loop_)) = work.pop() {
        for &id in block {
            let Some(stmt) = function.stmt(id) else {
                continue;
            };
            let reason = match *stmt {
                Stmt::Goto(_) => Some(
                    reasons
                        .get(&id)
                        .copied()
                        .unwrap_or(GotoReason::Unstructured),
                ),
                Stmt::Break(target) => {
                    (Some(target) != breakable).then_some(GotoReason::OuterBreak)
                }
                Stmt::Continue(target) => {
                    (Some(target) != loop_).then_some(GotoReason::OuterContinue)
                }
                Stmt::Assign { .. }
                | Stmt::Call { .. }
                | Stmt::Intrinsic { .. }
                | Stmt::Expr(_)
                | Stmt::If { .. }
                | Stmt::While { .. }
                | Stmt::DoWhile { .. }
                | Stmt::For { .. }
                | Stmt::Switch { .. }
                | Stmt::Label(_)
                | Stmt::Return(_)
                | Stmt::Trap(_)
                | Stmt::Unreachable
                | Stmt::Escape { .. }
                | Stmt::Try { .. }
                | Stmt::VaStart { .. } => None,
            };
            if let Some(reason) = reason {
                *gotos.entry(reason).or_default() += 1;
            }
            let (inner_breakable, inner_loop) = if stmt.is_loop() {
                (Some(id), Some(id))
            } else if matches!(stmt, Stmt::Switch { .. }) {
                (Some(id), loop_)
            } else {
                (breakable, loop_)
            };
            for inner in stmt.blocks() {
                work.push((inner, inner_breakable, inner_loop));
            }
        }
    }
    gotos
}

/// What the pipeline is given of an image beside its code and the
/// interfaces of its functions.
pub struct ImageFacts<'f> {
    /// The declared prototypes.
    pub prototypes: &'f dyn Prototypes,
    /// The image's data.
    pub data: &'f ImageData<'f>,
    /// The image's exceptions ([`exceptions`]).
    pub exceptions: &'f Exceptions,
}

/// The `Try`s of `function` left with a landing handler (the goto floor),
/// counted by why catch dispatch left their pad (`reasons`, by pad; a
/// pad it gave no reason for, as when it did not run, is not counted).
fn floors(function: &Ast, reasons: &BTreeMap<u64, Floor>) -> BTreeMap<Floor, usize> {
    let mut floors = BTreeMap::new();
    let mut work = vec![&function.body];
    while let Some(block) = work.pop() {
        for stmt in block.iter().filter_map(|&id| function.stmt(id)) {
            work.extend(stmt.blocks());
            let Stmt::Try { handlers, .. } = stmt else {
                continue;
            };
            let reason = handlers.iter().find_map(|handler| match handler.kind {
                HandlerKind::Landing(pad) => reasons.get(&pad),
                HandlerKind::Catch(_)
                | HandlerKind::CatchAll
                | HandlerKind::Cleanup
                | HandlerKind::Unexpected(_)
                | HandlerKind::Except(_)
                | HandlerKind::Finally => None,
            });
            if let Some(&reason) = reason {
                *floors.entry(reason).or_default() += 1;
            }
        }
    }
    floors
}

impl std::fmt::Debug for ImageFacts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageFacts")
            .field("exceptions", self.exceptions)
            .finish_non_exhaustive()
    }
}

/// A function's L1 as decompilation starts from it ([`decompile_l1`]):
/// with its analyses, or without them, as a whole-program pass keeps it
/// ([`Bare`]).
#[derive(Clone, Debug)]
pub enum L1 {
    /// With the analyses lowering reads.
    Prepared(Prepared),
    /// Without them.
    Bare(Bare),
}

impl L1 {
    /// Its [`Prepared`] L1 (of `image`): its analyses computed again if
    /// it is bare.
    ///
    /// # Errors
    ///
    /// The image's code is not lifted.
    pub(crate) fn prepared(self, image: &Image<'_>) -> Result<Prepared, String> {
        match self {
            Self::Prepared(prepared) => Ok(prepared),
            Self::Bare(bare) => bare.prepared(image),
        }
    }
}

/// A function's L1 after the L1 passes ([`decompile_l1`]), with the
/// analyses lowering reads moved out of their shared handles (so it can
/// go to another thread) where nothing else held them: what a
/// whole-program pass keeps of each function from one pass to the next.
/// Those it does not have are computed again from it when needed
/// ([`Bare::prepared`]).
#[derive(Clone, Debug)]
pub struct Bare {
    /// The L1 function after the L1 passes.
    pub l1: Function,
    /// The counts of the L1 passes, by name.
    pub passes: Vec<(&'static str, PassStats)>,
    /// How many times each L1 analysis was computed, by type name.
    pub analyses: Vec<(&'static str, usize)>,
    /// What lowering found of it before reading its context, if it did.
    pub started: Started,
    /// The analyses of its L1 ([`Facts`]), if they were its alone.
    pub kept: Option<Box<Analysed>>,
}

/// The analyses of an L1 function that lowering reads ([`Facts`]), each
/// its own.
#[derive(Clone, Debug)]
pub struct Analysed {
    /// Constant propagation.
    pub constants: Constants,
    /// The stack analysis.
    pub stack: Stack,
    /// The dominator tree.
    pub dominators: Dominators,
    /// The computed jumps read as switches.
    pub switches: JumpSwitches,
}

impl Analysed {
    /// `facts`' analyses, where `facts` held them alone; and what
    /// lowering found before reading its context.
    fn take(facts: Facts) -> (Option<Box<Self>>, Started) {
        let shared = (
            Rc::clone(&facts.constants),
            Rc::clone(&facts.stack),
            Rc::clone(&facts.dominators),
            Rc::clone(&facts.switches),
        );
        let started = facts.into_started();
        let (constants, stack, dominators, switches) = shared;
        let kept = match (
            Rc::try_unwrap(constants),
            Rc::try_unwrap(stack),
            Rc::try_unwrap(dominators),
            Rc::try_unwrap(switches),
        ) {
            (Ok(constants), Ok(stack), Ok(dominators), Ok(switches)) => Some(Box::new(Self {
                constants,
                stack,
                dominators,
                switches,
            })),
            _ => None,
        };
        (kept, started)
    }

    /// Facts of these analyses, with `started`.
    fn facts(self, started: Started) -> Facts {
        Facts::new(
            Rc::new(self.constants),
            Rc::new(self.stack),
            Rc::new(self.dominators),
            Rc::new(self.switches),
        )
        .with_started(started)
    }

    /// Gives `manager` these analyses of the function it runs on.
    fn seed(self, manager: &mut Manager<Function, L1Env<'_>>) {
        manager.seed(Rc::new(self.constants));
        manager.seed(Rc::new(self.stack));
        manager.seed(Rc::new(self.dominators));
        manager.seed(Rc::new(self.switches));
    }
}

impl Bare {
    /// `prepared`, its analyses moved out of their handles where they are
    /// its alone ([`Analysed`]).
    pub fn of(prepared: Prepared) -> Self {
        let Prepared {
            l1,
            facts,
            passes,
            analyses,
        } = prepared;
        let (kept, started) = Analysed::take(facts);
        Self {
            l1,
            passes,
            analyses,
            started,
            kept,
        }
    }

    /// The function (of `image`) as it was [`Prepared`]: its analyses
    /// computed again on its L1, as the L1 passes leave them
    /// ([`Facts::of`]), with what lowering found of it before; the counts
    /// stay those of the passes.
    ///
    /// # Errors
    ///
    /// The image's code is not lifted.
    pub fn prepared(self, image: &Image<'_>) -> Result<Prepared, String> {
        let facts = if let Some(kept) = self.kept {
            kept.facts(self.started)
        } else {
            let setting = L1Setting::new(image, self.l1.entry)?;
            let env = setting.env();
            let mut manager = l1_manager(&self.l1, &[], false);
            Facts::of(&mut manager, &self.l1, &env).with_started(self.started)
        };
        Ok(Prepared {
            l1: self.l1,
            facts,
            passes: self.passes,
            analyses: self.analyses,
        })
    }
}

/// The pipeline for a function `l1` (of `image`, named
/// `name`), its callees' `interfaces` final: lowering with the declared
/// prototypes and the image's data (of `facts`), then the L2 passes
/// ([`l2_passes`]), the variables named from evidence ([`names::name`]),
/// then the check against L1's CFG, both knowing the image's exceptions;
/// then, under `options`, the C. Under assumptions that make the L1
/// ([`Assumptions::assumes_l1`]) all of it starts from the L1 they make
/// ([`assumed_l1`]), and the C says how many checks it assumed.
///
/// # Errors
///
/// The image's code is not lifted, lowering fails, a pass leaves L2
/// failing its verifier, or the C cannot be printed (no such style
/// preset, or the printer refuses the function).
pub fn decompile(
    image: &Image<'_>,
    l1: L1,
    name: Option<&str>,
    interfaces: &Interfaces,
    facts: &ImageFacts<'_>,
    options: &Options,
) -> Result<Decompiled, String> {
    let ImageFacts {
        prototypes,
        data,
        exceptions,
    } = *facts;
    let environment = ImageEnvironment::new(image, &[]).map_err(|e| e.0)?;
    let declarations = environment.declarations();
    let assume = options.assume;
    let (prepared, assumed) = match l1 {
        l1 if !assume.assumes_l1() => (l1.prepared(image)?, Assumed::default()),
        L1::Prepared(prepared) => assumed_l1(
            image,
            data.protector(),
            &prepared,
            &options.disabled,
            assume,
        )?,
        L1::Bare(bare) => {
            let (prepared, assumed, _) = assumed_of(
                image,
                data.protector(),
                bare,
                &options.disabled,
                assume,
                false,
            )?;
            (prepared, assumed)
        }
    };
    let (mut l2, mapping, lowered) =
        lower_function(image, &prepared, interfaces, prototypes, data)?;
    l2.name = name.map(str::to_owned);
    let feeds = Feeds::new(&prepared.l1);
    let env = L2Env {
        declarations,
        exceptions,
        feeds: Some(&feeds),
    };
    let Passed {
        manager,
        floors: reasons,
        goto_reasons,
        join_copies,
        array_loops,
        rotated,
        structure,
        ..
    } = l2_passes(&mut l2, &env, &options.disabled, &prepared)?;
    names::name(&mut l2, prototypes);
    let structure = structure.err().map(|mismatch| mismatch.to_string());
    let stats = Stats {
        counts: count(&l2),
        gotos: gotos(&l2, &goto_reasons),
        formats: lowered.formats,
        structure,
        floors: floors(&l2, &reasons),
        join_copies,
        array_loops,
        rotated,
        passes: prepared.passes.into_iter().chain(manager.stats()).collect(),
        analyses: prepared
            .analyses
            .into_iter()
            .chain(manager.computed())
            .collect(),
        typing: lowered.typing,
        variadic: lowered.variadic,
        frames: lowered.frames,
        debug: lowered.debug,
        assumed,
    };
    let c = match &options.style {
        Some(style) => {
            let style = Style::preset(style)
                .ok_or_else(|| format!("no style preset {style:?}"))?
                .with_int_spelling(options.types)
                .with_declarations(options.declarations)
                .with_naming(options.names)
                .with_spacing(options.spacing);
            let mut c = print(&l2, declarations, &style, data, assume.mode())?;
            if !stats.assumed.is_empty() {
                c.text.insert_str(0, &assumed_comment(&stats.assumed));
            }
            Some(c)
        }
        None => None,
    };
    Ok(Decompiled {
        l1: prepared.l1,
        l2,
        mapping,
        c,
        stats,
    })
}

/// The error of a pass that left a function of `level` (L1, L2) failing
/// its verifier.
fn fails(level: &str, broken: &Broken) -> String {
    format!(
        "{level} after {} fails its verifier: {}",
        broken.pass, broken.message
    )
}

/// The line a function's C starts with when it assumed the checks
/// `assumed` (not empty): how many of each kind, singular for one.
pub fn assumed_comment(assumed: &Assumed) -> String {
    let kinds = [
        ("canonical-address check", "canonical-address checks"),
        ("stack-alignment check", "stack-alignment checks"),
        (
            "return-address authentication",
            "return-address authentications",
        ),
        (
            "instruction's floating-point controls",
            "instructions' floating-point controls",
        ),
        (
            "instruction's floating-point result",
            "instructions' floating-point results",
        ),
        (
            "instruction's empty x87 stack",
            "instructions' empty x87 stack",
        ),
        ("stack-protector check", "stack-protector checks"),
    ];
    let parts: Vec<String> = assumed
        .kinds
        .iter()
        .zip(kinds)
        .filter(|&(&count, _)| count > 0)
        .map(|(&count, (one, many))| format!("{count} {}", if count == 1 { one } else { many }))
        .collect();
    format!("/* Assumed: {}. */\n", parts.join(", "))
}

/// The personality routines whose exception tables follow the Itanium C++
/// ABI's rule ([`binbun_decompile::itanium`]): C++'s, and C's (cleanups
/// only, `__attribute__((cleanup))`).
const ITANIUM_PERSONALITIES: [&str; 2] = ["__gxx_personality_v0", "__gcc_personality_v0"];

/// What decompilation knows about the exceptions of `image`: each landing
/// pad's action chain, where every call site unwinding to it lists the
/// same one under a personality routine following the Itanium C++ ABI's
/// rule (`__gxx_personality_v0`, `__gcc_personality_v0`)
/// (another routine's, or a damaged table's, pads stay landing pads);
/// the functions that resume unwinding: the import thunks (`thunks`:
/// entry and import name) of `_Unwind_Resume`; and the functions that
/// never throw: `nothrow`, the import thunks of the functions the type
/// library declares so ([`crate::prototypes::Imports::nothrow`]). A
/// function the image defines is not taken for one by its symbol (names
/// are not evidence of what code is: [`crate::prototypes`]).
///
/// Microsoft x64: an `__except` block's chain is its scope's filter; the
/// pads of the funclets built into their functions ([`crate::funclets`])
/// are entered for their try block's catch blocks (by type, in order,
/// selectors from 1) then the cleanup of the try's lowest state (an unwind
/// funclet, selector 0), or for a cleanup only (an unwind funclet, a
/// `__finally` block); a call to a function's exception handling data
/// (which no code calls: [`crate::funclets`]) resumes
/// unwinding.
pub fn exceptions<'n>(
    image: &Image<'_>,
    thunks: impl IntoIterator<Item = (u64, &'n str)>,
    nothrow: impl IntoIterator<Item = u64>,
) -> Exceptions {
    let unversioned = |name: &'n str| name.split('@').next().unwrap_or(name);
    let thunks: Vec<(u64, &str)> = thunks
        .into_iter()
        .map(|(entry, name)| (entry, unversioned(name)))
        .collect();
    let mut chains: BTreeMap<u64, Result<Vec<Action>, Unknown>> = BTreeMap::new();
    for table in &image.exception_tables {
        let itanium = table
            .personality
            .as_ref()
            .and_then(|routine| routine.symbol.as_deref())
            .is_some_and(|symbol| {
                let symbol = symbol.split('@').next().unwrap_or(symbol);
                ITANIUM_PERSONALITIES.contains(&symbol)
            });
        for site in &table.call_sites {
            let Some(pad) = site.landing_pad else {
                continue;
            };
            let chain = if itanium {
                actions(site).ok_or(Unknown::Damaged)
            } else {
                Err(Unknown::Personality)
            };
            chains
                .entry(pad)
                .and_modify(|known| {
                    if known.is_ok() && *known != chain {
                        *known = Err(chain.clone().err().unwrap_or(Unknown::Disagree));
                    }
                })
                .or_insert(chain);
        }
    }
    let resume = funclet_chains(image, &mut chains);
    // An `__except` block: entered for what its scope's filter takes.
    // Blocks of several scopes with different filters stay landing pads.
    for table in &image.frame_handlers {
        let HandlerTable::Scopes(scopes) = &table.table else {
            continue;
        };
        for scope in scopes {
            let ScopeAction::Except { filter, target } = scope.action else {
                continue;
            };
            let filter = match filter {
                binbun_loader::SehFilter::Constant(value) => SehFilter::Constant(value),
                binbun_loader::SehFilter::Funclet(funclet) => SehFilter::Funclet(funclet),
            };
            let chain = Ok(vec![Action {
                kind: HandlerKind::Except(filter),
                selector: 0,
            }]);
            chains
                .entry(target)
                .and_modify(|known| {
                    if known.is_ok() && *known != chain {
                        *known = Err(Unknown::Disagree);
                    }
                })
                .or_insert(chain);
        }
    }
    Exceptions {
        funclets: !image.frame_handlers.is_empty(),
        pads: chains
            .iter()
            .filter_map(|(&pad, chain)| Some((pad, chain.clone().ok()?)))
            .collect(),
        unknown: chains
            .iter()
            .filter_map(|(&pad, chain)| Some((pad, chain.clone().err()?)))
            .collect(),
        resume: thunks
            .iter()
            .filter(|&&(_, name)| name == "_Unwind_Resume")
            .map(|&(entry, _)| entry)
            .chain(resume)
            .collect(),
        nothrow: nothrow.into_iter().collect(),
    }
}

/// The action chain of call site `site`, if it is whole (a selector per
/// clause, at least one clause).
fn actions(site: &CallSite) -> Option<Vec<Action>> {
    if site.clauses.is_empty() || site.clauses.len() != site.selectors.len() {
        return None;
    }
    let catch_type = |info: &TypeInfo| CatchType {
        name: info.name.clone(),
        symbol: info.object.symbol.clone(),
        address: info.object.address,
    };
    let chain = site
        .clauses
        .iter()
        .zip(&site.selectors)
        .map(|(clause, &selector)| Action {
            kind: match clause {
                Clause::Catch(info) => HandlerKind::Catch(catch_type(info)),
                Clause::CatchAll => HandlerKind::CatchAll,
                Clause::Cleanup => HandlerKind::Cleanup,
                Clause::Filter(types) => {
                    HandlerKind::Unexpected(types.iter().map(catch_type).collect())
                }
            },
            selector,
        })
        .collect();
    Some(chain)
}

/// The action chains of the landing pads of the funclets built into their
/// functions ([`crate::funclets`]), into `chains`: a C++ try block's catch
/// blocks (selectors from 1, by type) up to its `catch (...)`
/// ([`catch_all`]: it takes every exception), or else then the unwind
/// funclet of the try's lowest state (a cleanup, 0); an unwind funclet
/// alone, a cleanup; a `__finally` block, its own kind. Returns the
/// addresses of the functions' exception handling data, a call to which
/// resumes unwinding.
fn funclet_chains(
    image: &Image<'_>,
    chains: &mut BTreeMap<u64, Result<Vec<Action>, Unknown>>,
) -> BTreeSet<u64> {
    let mut resume = BTreeSet::new();
    let alone = |chains: &mut BTreeMap<u64, Result<Vec<Action>, Unknown>>, pad, kind| {
        chains
            .entry(pad)
            .or_insert_with(|| Ok(vec![Action { kind, selector: 0 }]));
    };
    for table in &image.frame_handlers {
        resume.insert(table.data);
        let cxx = match &table.table {
            HandlerTable::Scopes(scopes) => {
                for scope in scopes {
                    if let ScopeAction::Finally(funclet) = scope.action {
                        alone(chains, funclet, HandlerKind::Finally);
                    }
                }
                continue;
            }
            HandlerTable::Cxx(cxx) => cxx,
        };
        for (state, entry) in cxx.unwind.iter().enumerate() {
            let Ok(state) = i32::try_from(state) else {
                continue;
            };
            let mut catches: Vec<&Catch> = cxx
                .tries
                .iter()
                .filter(|block| block.low == state)
                .flat_map(|block| &block.catches)
                .collect();
            let all = catches.iter().position(|catch| catch_all(catch));
            if let Some(all) = all {
                catches.truncate(all + 1);
            }
            let Some(pad) = all
                .and_then(|all| catches.get(all))
                .map(|catch| catch.funclet)
                .or(entry.action)
                .or_else(|| catches.first().map(|catch| catch.funclet))
            else {
                continue;
            };
            if catches.is_empty() {
                alone(chains, pad, HandlerKind::Cleanup);
                continue;
            }
            let mut chain: Vec<Action> = (1..)
                .zip(&catches)
                .map(|(selector, catch)| Action {
                    kind: match &catch.ty {
                        Some(info) if !catch_all(catch) => HandlerKind::Catch(CatchType {
                            name: info.name.clone(),
                            symbol: info.object.symbol.clone(),
                            address: info.object.address,
                        }),
                        Some(_) | None => HandlerKind::CatchAll,
                    },
                    selector,
                })
                .collect();
            if entry.action.is_some() && all.is_none() {
                chain.push(Action {
                    kind: HandlerKind::Cleanup,
                    selector: 0,
                });
            }
            chains.insert(pad, Ok(chain));
        }
    }
    resume
}

/// A function's L1 as decompilation starts from it ([`decompile_l1`]),
/// with what lowering reads and the counts of what made them.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// The L1 function after the L1 passes.
    pub l1: Function,
    /// Its analyses, as the L1 passes left them, for lowering.
    pub facts: Facts,
    /// The counts of the L1 passes, by name.
    pub passes: Vec<(&'static str, PassStats)>,
    /// How many times each L1 analysis was computed, by type name.
    pub analyses: Vec<(&'static str, usize)>,
}

/// Function `id` of `program` (recovered from `image`) in L1, as
/// decompilation starts from it: [`lift_function_leaving`] (every computed
/// jump recovery has no table for, or resolved to code outside the
/// function, leaving the function); then the L1
/// passes under a manager (a verifier after each change, [`FUEL`] per
/// node), but those `disabled`: those leaves kept tail calls only where
/// the ABI's conditions for one hold, the others unresolved jumps
/// ([`TailJumps`]; disabled, every such jump is unresolved); under the
/// ABI's assumption that the stack and the
/// caller's return address are canonical, the branches on L0's checks
/// that they are made jumps ([`AssumeCanonical`]); then every branch
/// constant propagation over the image's read-only memory proves to go
/// one way made a jump ([`FoldBranches`]), and every branch on whether a
/// value is zero that an earlier test of the same value decides
/// ([`FoldImplied`]: `bsr` on a source tested first). So the blocks never
/// taken (a fault that cannot happen, a flag update that always does, a
/// register's old value kept for a zero source) are not decompiled.
/// Lowering, interfaces and the checks against L1 all use this
/// L1, so they agree, and lowering the analyses the passes left
/// ([`Facts::of`]).
///
/// # Errors
///
/// As for [`lift_function_leaving`], or a pass leaves L1 failing its
/// verifier.
pub fn decompile_l1(
    image: &Image<'_>,
    program: &Program,
    id: FunctionId,
    summaries: &Summaries,
    disabled: &[String],
) -> Result<Prepared, String> {
    let l1 = lift_l1(image, program, id, summaries, disabled)?;
    Ok(exact_l1(image, l1, disabled, false)?.0)
}

/// Function `id` of `program` (recovered from `image`) lifted as
/// decompilation lifts it: with the computed jumps recovery found no table
/// for, or resolved to code outside the function, leaving the function
/// ([`lift_function_leaving`]), for [`TailJumps`] to decide, unless that
/// pass is `disabled`.
///
/// # Errors
///
/// As for [`lift_function_leaving`].
pub(crate) fn lift_l1(
    image: &Image<'_>,
    program: &Program,
    id: FunctionId,
    summaries: &Summaries,
    disabled: &[String],
) -> Result<Function, String> {
    if tail_jumps(disabled) {
        lift_function_leaving(image, program, id, summaries)
    } else {
        lift_function(image, program, id, summaries)
    }
    .map_err(|e| e.0)
}

/// Function `id` of `program` (recovered from `image`) in L1 as its
/// decompilation under `assume` has it ([`decompile_l1`], then
/// [`assumed_l1`], the image's stack protector `protector`; the passes
/// `disabled`), lifted
/// with every register recorded ([`lift_function_recorded`]): the same
/// L1, with its
/// [`recording`](Function::recording) kept current through the passes.
///
/// # Errors
///
/// As for [`decompile_l1`] and [`assumed_l1`].
pub(crate) fn recorded_l1(
    image: &Image<'_>,
    program: &Program,
    id: FunctionId,
    summaries: &Summaries,
    protector: &Protector,
    disabled: &[String],
    assume: Assumptions,
) -> Result<Prepared, String> {
    let l1 = lift_function_recorded(image, program, id, summaries, tail_jumps(disabled))
        .map_err(|e| e.0)?;
    let prepared = exact_l1(image, l1, disabled, false)?.0;
    if !assume.assumes_l1() {
        return Ok(prepared);
    }
    Ok(assumed_l1(image, protector, &prepared, disabled, assume)?.0)
}

/// Whether [`TailJumps`] runs (it isn't among the passes `disabled`).
fn tail_jumps(disabled: &[String]) -> bool {
    !disabled
        .iter()
        .any(|name| name == TailJumps::default().name())
}

/// The L1 passes of [`decompile_l1`] on a function's `l1` as lifted (of
/// `image`, by [`lift_l1`]), those `disabled` not run; with what each pass
/// that changed it left if `record` ([`Manager::record`]).
///
/// # Errors
///
/// A pass leaves L1 failing its verifier.
pub(crate) fn exact_l1(
    image: &Image<'_>,
    mut l1: Function,
    disabled: &[String],
    record: bool,
) -> Result<(Prepared, Recorded<Function>), String> {
    let setting = L1Setting::new(image, l1.entry)?;
    let env = setting.env();
    let mut manager = l1_manager(&l1, disabled, record);
    if tail_jumps(disabled) {
        manager
            .run(
                &mut TailJumps::new(setting.link, setting.kept.clone()),
                &mut l1,
                &env,
            )
            .map_err(|broken| fails("L1", &broken))?;
    }
    manager
        .run(&mut AssumeCanonical, &mut l1, &env)
        .map_err(|broken| fails("L1", &broken))?;
    manager
        .run(&mut FoldBranches, &mut l1, &env)
        .map_err(|broken| fails("L1", &broken))?;
    manager
        .run(&mut FoldImplied, &mut l1, &env)
        .map_err(|broken| fails("L1", &broken))?;
    manager
        .check(&l1, &env)
        .map_err(|broken| fails("L1", &broken))?;
    let facts = Facts::of(&mut manager, &l1, &env);
    let recorded = Recorded::of(&mut manager);
    let prepared = Prepared {
        l1,
        facts,
        passes: manager.stats().collect(),
        analyses: manager.computed().collect(),
    };
    Ok((prepared, recorded))
}

/// The manager the L1 passes of `l1` run under: [`FUEL`] per node, L1's
/// verifier after each change, the passes `disabled` not run, recording
/// if `record`.
fn l1_manager<'e>(
    l1: &Function,
    disabled: &[String],
    record: bool,
) -> Manager<Function, L1Env<'e>> {
    let mut manager = verified(
        Manager::new(Fuel::new(FUEL.saturating_mul(l1::size(l1)))),
        l1::verify,
    );
    for name in disabled {
        manager.disable(name);
    }
    if record {
        manager.record();
    }
    manager
}

/// The L1 of a function `prepared` (of `image`, whose stack protector is
/// `protector`, by [`decompile_l1`]) under the assumptions `assume` that
/// make the L1, the passes `disabled`: [`AssumeDereferenced`]
/// ([`Assumption::Canonical`]: every branch on a canonical-address check
/// that guards an access goes the canonical way), [`AssumeAligned`]
/// ([`Assumption::StackAlignment`]: the stack pointer at entry is aligned
/// as the ABI says (AAPCS64's; x86-64's, past the return address the
/// call pushed), so the alignment checks of stack addresses pass),
/// [`AssumeAuthenticated`] ([`Assumption::ReturnAuthentication`], where
/// calls leave the return address in a register: a return address
/// signed with pointer authentication authenticates, as the one a call
/// left), [`AssumeFloatControls`] and [`AssumeFloatResults`]
/// ([`Assumption::FloatDefaults`]: the floating-point controls are what
/// a process starts with wherever the function has not loaded them; a
/// NaN is not told from another and a float converted to an integer is
/// in its range), [`AssumeEmptyX87`] ([`Assumption::EmptyX87`]: the x87
/// stack is empty at entry with TOP 0) and [`AssumeStackProtector`]
/// ([`Assumption::StackProtector`]: a stack-protector check passes, the
/// canary unchanged), each where it is assumed, then [`FoldBranches`]
/// again, with the facts lowering reads; and the checks it assumed
/// ([`Assumed`]). The interfaces stay those found from the L1 under none.
///
/// Every run of the original L1 that takes no fault the assumptions rule
/// out and whose canary checks pass runs the same in this L1 (a folded
/// branch goes where it went). The floating-point ones settle values
/// too: a run under other controls, or one that converts a float out of
/// range, computes something else, and a NaN this L1 gives is the
/// operation's where the original's is an operand's. L2 that agrees with
/// this L1 agrees with the original on the runs the assumptions hold for
/// (NaNs alike): the structure check and the differential compare the C
/// with this L1.
///
/// # Errors
///
/// A pass leaves L1 failing its verifier.
pub fn assumed_l1(
    image: &Image<'_>,
    protector: &Protector,
    prepared: &Prepared,
    disabled: &[String],
    assume: Assumptions,
) -> Result<(Prepared, Assumed), String> {
    let (assumed_l1, assumed, _) =
        assumed_l1_recorded(image, protector, prepared, disabled, assume, false)?;
    Ok((assumed_l1, assumed))
}

/// [`assumed_l1`], with what each pass that changed the L1 left if
/// `record` ([`Manager::record`]).
///
/// # Errors
///
/// As for [`assumed_l1`].
pub(crate) fn assumed_l1_recorded(
    image: &Image<'_>,
    protector: &Protector,
    prepared: &Prepared,
    disabled: &[String],
    assume: Assumptions,
    record: bool,
) -> Result<(Prepared, Assumed, Recorded<Function>), String> {
    assumed_of(
        image,
        protector,
        Bare::of(prepared.clone()),
        disabled,
        assume,
        record,
    )
}

/// `pass` run on `l1` under `manager` ([`assumed_of`]).
fn run_l1<'e>(
    manager: &mut Manager<Function, L1Env<'e>>,
    env: &L1Env<'e>,
    pass: &mut dyn Pass<Function, L1Env<'e>>,
    l1: &mut Function,
) -> Result<(), String> {
    manager
        .run(pass, l1, env)
        .map(drop)
        .map_err(|broken| fails("L1", &broken))
}

/// A function's L1 after the L1 passes, `bare`, under the assumptions
/// `assume` ([`assumed_l1_recorded`]): where they change nothing, what
/// lowering found of it before reading its context is kept.
///
/// # Errors
///
/// As for [`assumed_l1`].
fn assumed_of(
    image: &Image<'_>,
    protector: &Protector,
    bare: Bare,
    disabled: &[String],
    assume: Assumptions,
    record: bool,
) -> Result<(Prepared, Assumed, Recorded<Function>), String> {
    let Bare {
        mut l1,
        passes,
        analyses,
        started,
        kept,
    } = bare;
    let setting = L1Setting::new(image, l1.entry)?;
    let env = setting.env();
    let mut manager = l1_manager(&l1, disabled, record);
    if let Some(kept) = kept {
        kept.seed(&mut manager);
    }
    let mut groups: [Vec<u64>; 7] = Default::default();
    let [
        canonical,
        aligned,
        authenticated,
        controls,
        results,
        x87,
        protected,
    ] = &mut groups;
    if assume.contains(Assumption::Canonical) {
        let mut pass = AssumeDereferenced::default();
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *canonical = pass.folded().to_vec();
    }
    if assume.contains(Assumption::StackAlignment) {
        let mut pass = AssumeAligned::default();
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *aligned = pass.folded().to_vec();
    }
    if assume.contains(Assumption::ReturnAuthentication)
        && let Some(link) = setting.link
    {
        let mut pass = AssumeAuthenticated::new(link);
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *authenticated = pass.folded().to_vec();
    }
    if assume.contains(Assumption::FloatDefaults) {
        let mut pass = AssumeFloatControls::new(setting.float_control.clone());
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *controls = pass.folded().to_vec();
        let mut pass = AssumeFloatResults::default();
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *results = pass.folded().to_vec();
    }
    if assume.contains(Assumption::EmptyX87) {
        let mut pass = AssumeEmptyX87::new(setting.x87.clone());
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *x87 = pass.folded().to_vec();
    }
    if assume.contains(Assumption::StackProtector) {
        let mut pass = AssumeStackProtector::new(protector);
        run_l1(&mut manager, &env, &mut pass, &mut l1)?;
        *protected = pass.folded().to_vec();
    }
    run_l1(&mut manager, &env, &mut FoldBranches, &mut l1)?;
    manager
        .check(&l1, &env)
        .map_err(|broken| fails("L1", &broken))?;
    let mut facts = Facts::of(&mut manager, &l1, &env);
    if manager.stats().all(|(_, stats)| stats.changed == 0) {
        facts = facts.with_started(started);
    }
    let recorded = Recorded::of(&mut manager);
    let prepared = Prepared {
        l1,
        facts,
        passes: passes.into_iter().chain(manager.stats()).collect(),
        analyses: analyses.into_iter().chain(manager.computed()).collect(),
    };
    let assumed = Assumed {
        kinds: groups.each_ref().map(Vec::len),
        sites: groups.concat(),
    };
    Ok((prepared, assumed, recorded))
}

/// What the L1 passes of a function read of its image ([`L1Env`]).
struct L1Setting<'a> {
    memory: ImageMemory<'a>,
    declarations: &'static Declarations,
    stack_pointer: RegisterId,
    arguments: Vec<RegisterId>,
    return_slot: Option<i64>,
    /// The register calls leave the return address in, if not the stack.
    link: Option<RegisterId>,
    /// The registers a callee keeps, by the convention.
    kept: Vec<RegisterId>,
    thread_pointer: Option<RegisterId>,
    /// The floating-point control registers.
    float_control: Vec<Control>,
    /// The x87 stack's tag word and TOP, if the convention has the stack.
    x87: Vec<RegisterId>,
}

impl<'a> L1Setting<'a> {
    /// The setting of the function of `image` at `entry`.
    fn new(image: &'a Image<'a>, entry: u64) -> Result<Self, String> {
        let environment = ImageEnvironment::new(image, &[]).map_err(|e| e.0)?;
        let declarations = environment.declarations();
        let (return_slot, link) = match setup(image, entry)?.link {
            Link::Stack { .. } => (Some(0), None),
            Link::Register(register) => (None, Some(register)),
        };
        let convention = convention_of(image)?;
        Ok(Self {
            memory: ImageMemory::new(image),
            declarations,
            stack_pointer: environment.stack_pointer(),
            arguments: environment.arguments(),
            return_slot,
            link,
            kept: convention.callee_saved.clone(),
            thread_pointer: convention.thread_pointer,
            float_control: convention
                .float_control
                .iter()
                .map(|control| Control {
                    register: control.register,
                    status_bits: control.status_bits,
                    default: control.default,
                })
                .collect(),
            x87: convention
                .x87
                .iter()
                .flat_map(|x87| [x87.tags, x87.top])
                .collect(),
        })
    }

    fn env(&self) -> L1Env<'_> {
        L1Env {
            declarations: self.declarations,
            memory: &self.memory,
            stack_pointer: self.stack_pointer,
            arguments: &self.arguments,
            return_slot: self.return_slot,
            thread_pointer: self.thread_pointer,
        }
    }
}

/// The `prepared` L1 of a function of `image`, lowered to goto-only L2
/// ([`lowering::lower_counted`], with the analyses its passes left) under
/// the image's convention and [`setup`], the callees' `interfaces` and
/// declared `prototypes`, and the image's data; with its mapping and
/// counts.
///
/// # Errors
///
/// The image's code is not lifted, or lowering fails.
pub fn lower_function(
    image: &Image<'_>,
    prepared: &Prepared,
    interfaces: &Interfaces,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
) -> Result<(Ast, Mapping, lowering::Counts), String> {
    with_context(
        image,
        prepared.l1.entry,
        interfaces,
        prototypes,
        data,
        |context| {
            lowering::lower_counted(&prepared.l1, &prepared.facts, context)
                .map_err(|e| e.to_string())
        },
    )
}

/// `f` of the lowering context of the function of `image` at `entry`
/// (the interfaces of the functions it may call, declared prototypes, the
/// image's data).
pub(crate) fn with_context<T>(
    image: &Image<'_>,
    entry: u64,
    interfaces: &Interfaces,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    f: impl FnOnce(&Context<'_>) -> Result<T, String>,
) -> Result<T, String> {
    with_context_reading(
        image,
        entry,
        &interfaces.interfaces,
        interfaces,
        prototypes,
        data,
        f,
    )
}

/// [`with_context`], the interfaces of the functions it may call from
/// `read`, the rest from `interfaces`, lowering under the assumptions
/// they were found under ([`Callers::assume`]). Under assumptions that
/// make the L1 ([`Assumptions::assumes_l1`]), a function whose interface
/// returns nothing returns nothing in its own lowering too: the interface
/// is found from the L1 under none, and the assumed L1 may leave a value
/// at an exit where that one leaves the stack protector's scratch (the
/// check's difference, 0 once the check is assumed).
pub(crate) fn with_context_reading<T>(
    image: &Image<'_>,
    entry: u64,
    read: &BTreeMap<u64, Interface>,
    interfaces: &Interfaces,
    prototypes: &dyn Prototypes,
    data: &dyn Data,
    f: impl FnOnce(&Context<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let setup = setup(image, entry)?;
    let convention = convention_of(image)?;
    let assume = interfaces.callers.assume;
    let unread = interfaces.callers.result_unread(entry)
        || (assume.assumes_l1()
            && interfaces
                .interfaces
                .get(&entry)
                .is_some_and(|interface| interface.returns.is_empty()));
    let context = Context {
        fixed: &setup.fixed,
        prototypes,
        data,
        interfaces: read,
        functions: &interfaces.functions,
        read_results: unread.then_some(&[][..]),
        preferred_result: interfaces.callers.preferred(entry),
        dropped: interfaces.callers.dropped(entry),
        schemes: &interfaces.callers.schemes,
        specialised: interfaces.callers.specialised(entry),
        specialisations: &interfaces.callers.specialised,
        assume_futex: assume.contains(Assumption::Futex),
        assume_forward_reach: assume.contains(Assumption::FrameReach),
        assume_arguments_in_order: assume.contains(Assumption::ArgumentsInOrder),
        ..Context::new(
            setup.declarations,
            setup.stack_pointer,
            setup.link,
            convention,
        )
    };
    f(&context)
}

/// `l2` as a C file under `style`, functions and globals named,
/// and read-only data and instructions without semantics read, from
/// `image`, as `mode` says.
///
/// # Errors
///
/// The printer refuses the function.
fn print(
    l2: &Ast,
    declarations: &Declarations,
    style: &Style,
    image: &dyn Printing,
    mode: Mode,
) -> Result<C, String> {
    let printed = binbun_print::c::function(l2, declarations, style, image, mode)
        .map_err(|error| format!("cannot print: {error}"))?;
    Ok(C {
        text: layout::render(&printed.document, style),
        casts: printed.counts.casts,
        unplanned: printed.counts.unplanned,
        asm: printed.counts.asm,
        unknowns: printed.counts.unknowns,
    })
}

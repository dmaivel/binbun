//! Where things are at each instruction of a function, on demand
//! (`research/locations-design.md`): the stack pointer on arrival at each
//! machine instruction ([`SpTable`]) and the function's save slots. Made
//! when asked ([`Database::stack_pointer`]: a debugger's caller frame, a
//! view) by lifting the function again with the stack pointer and the
//! frame pointer recorded ([`binbun_ssa::locations`]) through the same L1
//! passes as the decompilation kept for it; nothing is recorded for every
//! function during analysis.

pub use binbun_ssa::locations::{Base, Row, Save};

use binbun_ssa::Function;
use binbun_ssa::locations::{self as l1, SAVES};

use crate::cfg::FunctionId;
use crate::database::Database;
use crate::decompile::{self, Decompiled, View};
use crate::lift::ImageEnvironment;

/// A function's stack pointer per machine instruction, with its save
/// slots ([`Database::stack_pointer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpTable {
    /// A row per machine instruction, sorted by address.
    rows: Vec<Row>,
    /// The save slots the rows' `saves` count.
    saves: Vec<Save>,
}

impl SpTable {
    /// The stack pointer on arrival at the machine instruction containing
    /// `address`: none if the analysis does not know it, or no instruction
    /// of the function contains `address`.
    pub fn at(&self, address: u64) -> Option<Base> {
        self.row(address)?.stack_pointer
    }

    /// The save slots holding their register's entry value (the caller's)
    /// on arrival at the machine instruction containing `address`: a store
    /// to each ran on every path there, and none is below the stack
    /// pointer.
    pub fn saves_at(&self, address: u64) -> Vec<&Save> {
        let Some(row) = self.row(address) else {
            return Vec::new();
        };
        self.saves
            .iter()
            .take(SAVES)
            .enumerate()
            .filter(|&(index, _)| row.saves & (1 << index) != 0)
            .map(|(_, save)| save)
            .collect()
    }

    /// The rows, one per machine instruction, sorted by address.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The function's save slots (as lowering found them).
    pub fn saves(&self) -> &[Save] {
        &self.saves
    }

    /// The row of the instruction containing `address`.
    fn row(&self, address: u64) -> Option<&Row> {
        let after = self.rows.partition_point(|row| row.address <= address);
        let row = self.rows.get(after.checked_sub(1)?)?;
        (address < row.next).then_some(row)
    }
}

impl Database<'_> {
    /// Function `id`'s stack pointer per machine instruction in `view`
    /// (the L1 passes `disabled`), with the save slots of `kept`, its
    /// decompilation in that view under those passes: the function lifted
    /// again with the stack pointer and the frame pointer recorded, through
    /// the passes `kept`'s L1 went through (the same L1: a debug build
    /// checks it). `None` if it does not lift, or its architecture has no
    /// L1.
    pub fn stack_pointer(
        &self,
        id: FunctionId,
        view: View,
        disabled: &[String],
        kept: &Decompiled,
    ) -> Option<SpTable> {
        let prepared = decompile::recorded_l1(
            self.image(),
            self.program(),
            id,
            self.summaries(),
            disabled,
            view,
        )
        .ok()?;
        debug_assert!(
            same_code(&prepared.l1, &kept.l1),
            "the L1 lifted again with a recording differs from the kept one"
        );
        let environment = ImageEnvironment::new(self.image(), &[]).ok()?;
        let saves = kept.mapping.saves.clone();
        let rows = l1::stack_pointer(
            &prepared.l1,
            &prepared.facts.stack,
            environment.stack_pointer(),
            environment.frame_pointer(),
            &saves,
        )?;
        Some(SpTable { rows, saves })
    }
}

/// Whether `a` and `b` are the same L1 but for their recordings.
fn same_code(a: &Function, b: &Function) -> bool {
    a.entry == b.entry
        && a.blocks == b.blocks
        && a.insts == b.insts
        && a.values == b.values
        && a.held == b.held
}

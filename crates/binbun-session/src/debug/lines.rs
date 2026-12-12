//! A C line's entry instructions ([`line_entries`]): where a breakpoint on
//! the line binds. A line's instructions are those its expressions and
//! statements came from (its provenance); a loop's line holds its test at
//! the bottom as well as its start at the top, and control enters the line
//! at each. An instruction is an entry where control reaches it from
//! outside the line: the instruction before it in its block, or the last
//! instruction of a block jumping, branching, falling or returning from a
//! call to it, is not one of the line's; or it is the function's entry.
//! An instruction no line came from (a `jmp` the C has no token for) is
//! passed through: control comes from where it came from.

use std::collections::{HashMap, HashSet};

use binbun::cfg::{FunctionId, Program};
use binbun::corrections::instruction_length;
use binbun::decompile::Assumptions;
use binbun_loader::Image;

use crate::Session;
use crate::provenance::Provenance;

/// The static addresses of line `line` (from 0) of `function`'s C in
/// under `assume` that control enters the line at ([the module](self)), in order.
/// Empty if the function does not print, the line has no instructions, or
/// none of them is reached from outside the line.
pub fn line_entries(
    session: &Session,
    function: FunctionId,
    assume: Assumptions,
    line: usize,
) -> Vec<u64> {
    let Some(database) = session.database() else {
        return Vec::new();
    };
    let Ok(document) = session.document_here(function, assume) else {
        return Vec::new();
    };
    let Some(recovered) = database.function(function) else {
        return Vec::new();
    };
    let addresses = document.provenance.addresses_of(line);
    let image = database.image();
    let program = database.program();
    // The last instruction of each block of the function, by each address
    // control goes to from it.
    let mut into: HashMap<u64, Vec<u64>> = HashMap::new();
    for &block in &recovered.blocks {
        let Some(last) = program
            .blocks
            .get(block)
            .and_then(|found| last_instruction(image, found.start, found.end))
        else {
            continue;
        };
        for (_, to) in program.successors(block) {
            into.entry(to).or_default().push(last);
        }
    }
    let flow = Flow {
        image,
        program,
        into: &into,
        provenance: &document.provenance,
        line: addresses,
        entry: recovered.entry,
    };
    addresses
        .iter()
        .copied()
        .filter(|&address| address == recovered.entry || flow.entered(address))
        .collect()
}

/// How control flows into a line's instructions ([`line_entries`]).
struct Flow<'a> {
    image: &'a Image<'a>,
    program: &'a Program,
    /// The last instructions of the function's blocks, by each address
    /// control goes to from them.
    into: &'a HashMap<u64, Vec<u64>>,
    provenance: &'a Provenance,
    /// The line's instructions, sorted.
    line: &'a [u64],
    /// The function's entry.
    entry: u64,
}

impl Flow<'_> {
    /// The instructions control comes to `address` from.
    fn predecessors(&self, address: u64) -> Vec<u64> {
        let Some(block) = self
            .program
            .block_containing(address)
            .and_then(|block| self.program.blocks.get(block))
        else {
            return Vec::new();
        };
        if address == block.start {
            self.into.get(&address).cloned().unwrap_or_default()
        } else {
            before(self.image, block.start, address)
                .into_iter()
                .collect()
        }
    }

    /// Whether control reaches `address` from outside the line: from an
    /// instruction of another line, or from the function's entry, through
    /// instructions no line came from.
    fn entered(&self, address: u64) -> bool {
        let mut seen = HashSet::new();
        let mut work = self.predecessors(address);
        while let Some(from) = work.pop() {
            if !seen.insert(from) || self.line.binary_search(&from).is_ok() {
                continue;
            }
            if from == self.entry || self.provenance.lines_of(from).next().is_some() {
                return true;
            }
            work.extend(self.predecessors(from));
        }
        false
    }
}

/// The instruction before `address` in the block starting at `start`.
fn before(image: &Image<'_>, start: u64, address: u64) -> Option<u64> {
    let mut at = start;
    let mut previous = None;
    while at < address {
        previous = Some(at);
        at += instruction_length(image, at)?;
    }
    previous
}

/// The last instruction of the block from `start` to `end`.
fn last_instruction(image: &Image<'_>, start: u64, end: u64) -> Option<u64> {
    before(image, start, end)
}

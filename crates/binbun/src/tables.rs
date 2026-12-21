//! The tables of records in an image's data that hold functions, as a
//! program's commands or a library's methods (`{"echo", echo_builtin,
//! flags}`): what is stored in one field of an array's records is one
//! type, so the functions in one column of such a table take the same
//! parameters ([`columns`]), though no call of the program shows it (they
//! are only called through the table).

use std::collections::{BTreeMap, BTreeSet};
use std::iter;

use binbun_loader::{Image, PointerSource};
use binbun_semantics::core::Memory;

/// The size of a pointer: the images whose tables are read are 64-bit.
const WORD: u64 = 8;

/// The largest record looked for, in bytes.
const RECORD: u64 = 256;

/// The fewest records of a table: fewer happen to look like one.
const RECORDS: usize = 4;

/// The columns of functions in the tables of records in `image`'s data
/// ([`find`]), each the functions' addresses in the order of the records.
/// Only pointers relocations store are read, so an integer is none.
pub(crate) fn columns(image: &Image<'_>) -> Vec<Vec<u64>> {
    let functions: BTreeMap<u64, u64> = image
        .code_pointers
        .iter()
        .filter(|pointer| pointer.source == PointerSource::Relocation)
        .map(|pointer| (pointer.at, pointer.target))
        .collect();
    let pointers: BTreeSet<u64> = image.pointers.iter().map(|pointer| pointer.at).collect();
    find(&functions, |at| {
        let mut bytes = [0u8; 8];
        (image.read(at, &mut bytes) == Ok(bytes.len()))
            .then(|| !pointers.contains(&at) && bytes == [0; 8])
    })
}

/// The columns of the tables that hold `functions` (by where each is
/// stored), `null` saying whether the word at an address is 0 (`None`:
/// there is none).
///
/// A table is only known by its contents: functions stored a constant
/// distance apart, at least [`RECORDS`] of them, where every other word of
/// the records between holds functions in all of them (or null) or in none,
/// and one holds something else, not 0, in all: the data that tells
/// records of one table from the tables of methods of unrelated types
/// a compiler lays one after another with padding between. The smallest
/// record a function is in is taken.
fn find(functions: &BTreeMap<u64, u64>, null: impl Fn(u64) -> Option<bool>) -> Vec<Vec<u64>> {
    let mut taken: BTreeSet<u64> = BTreeSet::new();
    let mut columns = Vec::new();
    for words in 2..=RECORD / WORD {
        let record = words * WORD;
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        for &first in functions.keys() {
            if taken.contains(&first) || !seen.insert(first) {
                continue;
            }
            let slots: Vec<u64> = iter::successors(Some(first), |at| at.checked_add(record))
                .take_while(|at| functions.contains_key(at) && !taken.contains(at))
                .collect();
            seen.extend(&slots);
            if slots.len() < RECORDS {
                continue;
            }
            // What follows the last record's function may be past the table.
            let whole = slots.get(..slots.len() - 1).unwrap_or_default();
            let mut told = false;
            let one_type = (1..words).all(|word| {
                let at = |slot: &u64| slot + word * WORD;
                if whole.iter().any(|slot| functions.contains_key(&at(slot))) {
                    return whole.iter().all(|slot| {
                        functions.contains_key(&at(slot)) || null(at(slot)) == Some(true)
                    });
                }
                told |= whole.iter().all(|slot| null(at(slot)) == Some(false));
                true
            });
            if one_type && told {
                columns.push(
                    slots
                        .iter()
                        .filter_map(|at| functions.get(at).copied())
                        .collect(),
                );
                taken.extend(slots);
            }
        }
    }
    columns
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word of a table.
    #[derive(Clone, Copy)]
    enum Of {
        Code(u64),
        Data,
        Null,
    }
    use Of::{Code, Data, Null};

    /// No column.
    const NONE: [Vec<u64>; 0] = [];

    /// [`find`] in the words `words` from 0x1000.
    fn columns_of(words: &[Of]) -> Vec<Vec<u64>> {
        let at: BTreeMap<u64, Of> = (0x1000..).step_by(8).zip(words.iter().copied()).collect();
        let functions = at
            .iter()
            .filter_map(|(&at, word)| match *word {
                Code(function) => Some((at, function)),
                Data | Null => None,
            })
            .collect();
        find(&functions, |address| {
            at.get(&address).map(|word| matches!(word, Null))
        })
    }

    #[test]
    fn functions_beside_a_name_are_one_column() {
        // `{ name, function, flags or 0 }`, then the end: `{ 0, 0, 0 }`.
        let words = [
            [Data, Code(1), Data],
            [Data, Code(2), Null],
            [Data, Code(3), Data],
            [Data, Code(4), Null],
            [Null, Null, Null],
        ];
        assert_eq!(columns_of(words.as_flattened()), [[1, 2, 3, 4]]);
        assert_eq!(columns_of(words[..3].as_flattened()), NONE, "too few");
    }

    #[test]
    fn a_second_function_null_in_some_records_breaks_no_table() {
        let words = [
            [Data, Code(1), Code(11)],
            [Data, Code(2), Null],
            [Data, Code(3), Code(13)],
            [Data, Code(4), Code(14)],
        ];
        // Too few of the second are in a row for a column of its own.
        assert_eq!(columns_of(words.as_flattened()), [[1, 2, 3, 4]]);
        let mut full = words;
        full[1][2] = Code(12);
        assert_eq!(
            columns_of(full.as_flattened()),
            [[1, 2, 3, 4], [11, 12, 13, 14]]
        );
    }

    #[test]
    fn tables_of_methods_with_padding_between_are_no_records() {
        // Four types' methods: what one's destroy takes is not another's.
        let words = [
            [Code(1), Code(2), Code(3), Null],
            [Code(4), Code(5), Code(6), Null],
            [Code(7), Code(8), Code(9), Null],
            [Code(10), Code(11), Code(12), Null],
        ];
        assert_eq!(columns_of(words.as_flattened()), NONE);
        // Nor is one table of methods.
        assert_eq!(columns_of(&(1..=9).map(Code).collect::<Vec<_>>()), NONE);
    }
}

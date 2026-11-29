//! Go anywhere's names: every name the window knows, each address once
//! per name. Something the user renamed is one row under its current
//! name, the binary's own symbol for it that row's alias (shown muted,
//! "was `loop_sum`"), which still finds it.

use std::collections::{HashMap, HashSet};

use crate::fuzzy::{Match, Query, best};

/// How far a match on an alias ranks below the same match on a current
/// name: the current name wins a tie.
const ALIAS_COST: i64 = 1;

/// A go-anywhere candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The name.
    pub name: String,
    /// The address.
    pub address: u64,
    /// Its kind's badge.
    pub badge: &'static str,
    /// The binary's own symbol for what the user renamed.
    pub alias: Option<String>,
}

/// How a query matched a candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The match: its score, its positions in the name, or in the alias
    /// if `in_alias`.
    pub matched: Match,
    /// Whether the alias matched (better than the name, or alone).
    pub in_alias: bool,
}

impl Candidate {
    /// The better of the query's matches on its name and on its alias
    /// (the name's on a tie); none if neither matches.
    pub fn hit(&self, query: &Query) -> Option<Hit> {
        let name = query.score(&self.name).map(|matched| Hit {
            matched,
            in_alias: false,
        });
        let alias = self
            .alias
            .as_deref()
            .and_then(|alias| query.score(alias))
            .map(|matched| Hit {
                matched: Match {
                    score: matched.score.saturating_sub(ALIAS_COST),
                    positions: matched.positions,
                },
                in_alias: true,
            });
        match (name, alias) {
            (Some(name), Some(alias)) if alias.matched.score > name.matched.score => Some(alias),
            (Some(name), _) => Some(name),
            (None, alias) => alias,
        }
    }
}

/// The candidates `query` matches by name or alias ([`Candidate::hit`]),
/// best first, ties by index; at most `limit`.
pub fn filter(query: &Query, candidates: &[Candidate], limit: usize) -> Vec<(usize, Match)> {
    best(
        candidates
            .iter()
            .map(|candidate| candidate.hit(query).map(|hit| hit.matched)),
        limit,
    )
}

/// Go anywhere's candidates as they are gathered: a name once per
/// address; the binary's symbol at an address the user renamed the
/// alias of the user's name rather than a row of its own.
#[derive(Debug, Default)]
pub struct Candidates {
    /// The rows, in the order added.
    list: Vec<Candidate>,
    /// Each address and name added.
    seen: HashSet<(u64, String)>,
    /// The row of the user's name for each address renamed.
    renamed: HashMap<u64, usize>,
}

impl Candidates {
    /// `name` at `address`: a row, unless that address has that name.
    pub fn add(&mut self, name: &str, address: u64, badge: &'static str) {
        if self.seen.insert((address, name.to_owned())) {
            self.push(name, address, badge);
        }
    }

    /// The name the user gave `address`: a row, which takes the binary's
    /// symbol there ([`Self::symbol`], added after) as its alias.
    pub fn renamed(&mut self, name: &str, address: u64, badge: &'static str) {
        if self.seen.insert((address, name.to_owned())) {
            self.renamed.insert(address, self.list.len());
            self.push(name, address, badge);
        }
    }

    /// The binary's own name for `address`: the alias of the user's name
    /// there (its first; a later one only finds nothing new), else a row.
    pub fn symbol(&mut self, name: &str, address: u64, badge: &'static str) {
        if !self.seen.insert((address, name.to_owned())) {
            return;
        }
        match self
            .renamed
            .get(&address)
            .and_then(|&row| self.list.get_mut(row))
        {
            Some(row) => {
                row.alias.get_or_insert_with(|| name.to_owned());
            }
            None => self.push(name, address, badge),
        }
    }

    /// The rows, in the order added.
    pub fn into_vec(self) -> Vec<Candidate> {
        self.list
    }

    fn push(&mut self, name: &str, address: u64, badge: &'static str) {
        self.list.push(Candidate {
            name: name.to_owned(),
            address,
            badge,
            alias: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed's renamed function: the user's name, the functions' shown
    /// name (the same), the binary's symbol.
    fn renamed_loop_sum() -> Vec<Candidate> {
        let mut candidates = Candidates::default();
        candidates.renamed("sum_mod7", 0x11f0, "fn");
        candidates.add("sum_mod7", 0x11f0, "fn");
        candidates.add("main", 0x1100, "fn");
        candidates.symbol("loop_sum", 0x11f0, "fn");
        candidates.symbol("main", 0x1100, "fn");
        candidates.symbol("_start", 0x1000, "sym");
        candidates.into_vec()
    }

    fn found<'a>(query: &str, candidates: &'a [Candidate]) -> Vec<&'a str> {
        filter(&Query::new(query), candidates, usize::MAX)
            .into_iter()
            .map(|(i, _)| candidates[i].name.as_str())
            .collect()
    }

    fn rows(candidates: &[Candidate]) -> Vec<(&str, Option<&str>)> {
        candidates
            .iter()
            .map(|c| (c.name.as_str(), c.alias.as_deref()))
            .collect()
    }

    #[test]
    fn a_renamed_function_is_one_row_with_its_symbol_as_alias() {
        assert_eq!(
            rows(&renamed_loop_sum()),
            [
                ("sum_mod7", Some("loop_sum")),
                ("main", None),
                ("_start", None)
            ]
        );
    }

    #[test]
    fn the_former_name_still_finds_the_row() {
        let candidates = renamed_loop_sum();
        assert_eq!(found("loop", &candidates), ["sum_mod7"]);
        let hit = candidates[0].hit(&Query::new("loop")).unwrap();
        assert!(hit.in_alias);
        assert_eq!(hit.matched.positions, [0, 1, 2, 3]);
        // On its current name, the name's match.
        let hit = candidates[0].hit(&Query::new("mod")).unwrap();
        assert!(!hit.in_alias);
        assert_eq!(hit.matched.positions, [4, 5, 6]);
        assert_eq!(found("xyz", &candidates), Vec::<&str>::new());
    }

    #[test]
    fn a_name_wins_over_an_alias_matched_as_well() {
        // "sum" a prefix of the name, a word in the alias: the name's.
        let candidates = renamed_loop_sum();
        let hit = candidates[0].hit(&Query::new("sum")).unwrap();
        assert!(!hit.in_alias);
        // The same match on another's current name ranks first.
        let mut both = Candidates::default();
        both.renamed("sum_mod7", 0x11f0, "fn");
        both.symbol("loop_sum", 0x11f0, "fn");
        both.add("loop_sum", 0x1300, "fn");
        let both = both.into_vec();
        let ranked: Vec<u64> = filter(&Query::new("loop_sum"), &both, usize::MAX)
            .into_iter()
            .map(|(i, _)| both[i].address)
            .collect();
        assert_eq!(ranked, [0x1300, 0x11f0]);
    }

    #[test]
    fn a_symbol_not_renamed_is_its_own_row_once() {
        let mut candidates = Candidates::default();
        candidates.add("hello", 0x2000, "mark");
        candidates.symbol("greeting", 0x2000, "sym");
        candidates.symbol("greeting", 0x2000, "str");
        // Renamed back to the symbol's own name: one row, no alias.
        candidates.renamed("fatal", 0x1400, "fn");
        candidates.symbol("fatal", 0x1400, "fn");
        assert_eq!(
            rows(&candidates.into_vec()),
            [("hello", None), ("greeting", None), ("fatal", None)]
        );
    }
}

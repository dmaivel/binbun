//! How a message's text names whom it mentions, the same for every
//! client (the GUI's composer and chat, `binbun join`'s `chat`): `@` and
//! someone's handle ([`handle`]: their name, spaces as `_`; an agent's as
//! `Name/agent`), at the start or after a space, not inside a longer
//! handle ([`ranges`]). A name no one in the session has stays text.

use std::ops::Range;

use crate::journal::PublicKey;

/// What follows the `@` that mentions `name` (one of their scripts or
/// agents if `agent`: `Name/agent`): the name, spaces as `_`.
pub fn handle(name: &str, agent: Option<&str>) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join("_");
    match agent {
        Some(agent) => format!("{name}/{agent}"),
        None => name,
    }
}

/// Whether `c` may be part of a handle.
pub fn handle_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, ',' | '.' | ';' | '!' | '?' | ')' | '(' | '"' | '\'')
}

/// Where `text` mentions `handle`: each `@handle` at the start or after a
/// space, not inside a longer handle.
pub fn ranges(text: &str, handle: &str) -> Vec<Range<usize>> {
    let needle = format!("@{handle}");
    text.match_indices(&needle)
        .map(|(at, _)| at..at + needle.len())
        .filter(|range| {
            let opens = text
                .get(..range.start)
                .is_some_and(|b| b.chars().next_back().is_none_or(char::is_whitespace));
            let closes = text
                .get(range.end..)
                .is_some_and(|a| a.chars().next().is_none_or(|c| !handle_char(c)));
            opens && closes
        })
        .collect()
}

/// Those of `people` (each a key and a handle) that `text` mentions,
/// each once, in the order given.
pub fn mentioned<'a>(
    text: &str,
    people: impl IntoIterator<Item = (PublicKey, &'a str)>,
) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = Vec::new();
    for (key, handle) in people {
        if !out.contains(&key) && !ranges(text, handle).is_empty() {
            out.push(key);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{handle, mentioned, ranges};
    use crate::journal::PublicKey;

    #[test]
    fn a_mention_is_an_at_and_a_whole_handle_at_a_words_start() {
        assert_eq!(handle("Ann Lee", None), "Ann_Lee");
        assert_eq!(handle("Codex", Some("agent")), "Codex/agent");
        let text = "@Ann hi, @Ann_Lee and mail@Ann, @Anna, (@Ann)";
        // Not inside a word, not a longer handle; punctuation ends one.
        assert_eq!(ranges(text, "Ann"), vec![0..4]);
        assert_eq!(ranges(text, "Ann_Lee"), vec![9..17]);
        assert_eq!(ranges("ask @Ann.", "Ann"), vec![4..8]);
    }

    #[test]
    fn the_people_a_text_mentions_are_found_once_strangers_stay_text() {
        let (ann, bob) = (PublicKey([1; 32]), PublicKey([2; 32]));
        let people = [(ann, "Ann"), (bob, "Bob"), (ann, "Ann")];
        assert_eq!(mentioned("@Bob and @Ann, @Ann", people), [ann, bob]);
        assert_eq!(mentioned("@Carol hi", people), Vec::<PublicKey>::new());
    }
}

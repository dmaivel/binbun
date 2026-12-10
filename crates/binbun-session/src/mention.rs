//! How a message's text names whom it mentions, the same for every
//! client (the GUI's composer and chat, `binbun join`'s `chat`): `@` and
//! someone's handle ([`handle`]: their name, spaces as `_`; an agent's as
//! `Name/agent`), at a word's start, not inside a longer handle, never in
//! code ([`ranges`]). A name no one in the session has stays text.
//!
//! Messages are Markdown, so the rule reads them as Markdown is drawn: a
//! mention may stand in bold, a link's text or parentheses
//! (`**@Ann**`, `[@Ann]`, `(@Ann)`), end before a colon (`@Ann: look`),
//! and one in inline code or a fenced code block is no mention (what is
//! shown as code notifies no one).

use std::ops::Range;

use crate::journal::PublicKey;

/// What a mention's `@` may follow besides a space or the text's start:
/// Markdown's emphasis and strikethrough, a link's or a parenthesis's
/// opening, a quote, a block quote's marker.
const OPENERS: [char; 10] = ['(', '[', '{', '*', '_', '~', '"', '\'', '>', '`'];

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
    !c.is_whitespace()
        && !matches!(
            c,
            ',' | '.'
                | ';'
                | '!'
                | '?'
                | ')'
                | '('
                | '"'
                | '\''
                | '*'
                | '~'
                | '['
                | ']'
                | '{'
                | '}'
                | '`'
        )
}

/// Where `text` mentions `handle`: each `@handle` at the start, after a
/// space or one of [`OPENERS`]; not inside a longer handle (a colon ends
/// one where a space or the end follows it); not in code ([`code`]).
pub fn ranges(text: &str, handle: &str) -> Vec<Range<usize>> {
    let needle = format!("@{handle}");
    if !text.contains(&needle) {
        return Vec::new();
    }
    let code = code(text);
    text.match_indices(&needle)
        .map(|(at, _)| at..at + needle.len())
        .filter(|range| {
            let opens = text.get(..range.start).is_some_and(|b| {
                b.chars()
                    .next_back()
                    .is_none_or(|c| c.is_whitespace() || OPENERS.contains(&c))
            });
            let closes = text.get(range.end..).is_some_and(|a| {
                let mut after = a.chars();
                match after.next() {
                    None => true,
                    Some(':') => after.next().is_none_or(char::is_whitespace),
                    Some(c) => !handle_char(c),
                }
            });
            opens && closes && !code.iter().any(|c| c.contains(&range.start))
        })
        .collect()
}

/// The bytes of `text` that Markdown shows as code: fenced code blocks
/// (three or more `` ` `` or `~`, up to three spaces in, to a closing
/// fence of the same character at least as long, else the text's end)
/// and inline code (a run of backticks not escaped, to the next run as
/// long in the same paragraph; one with none is text).
fn code(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    // The open fence (its character and length), and the paragraph's
    // start (lines that are neither fenced nor blank).
    let mut fence: Option<(char, usize)> = None;
    let mut paragraph: Option<usize> = None;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let range = at..at + line.len();
        at = range.end;
        if let Some((c, n)) = fence {
            if fence_of(line).is_some_and(|(d, m, info)| d == c && m >= n && info.trim().is_empty())
            {
                fence = None;
            }
            out.push(range);
            continue;
        }
        let opened = fence_of(line).filter(|&(c, _, info)| c == '~' || !info.contains('`'));
        if opened.is_some() || line.trim().is_empty() {
            if let Some(start) = paragraph.take() {
                inline_code(text, start..range.start, &mut out);
            }
            if let Some((c, n, _)) = opened {
                fence = Some((c, n));
                out.push(range);
            }
        } else if paragraph.is_none() {
            paragraph = Some(range.start);
        }
    }
    if let Some(start) = paragraph {
        inline_code(text, start..text.len(), &mut out);
    }
    out
}

/// A fence opening or closing `line`: its character, its length and what
/// follows it (a code block's info string).
fn fence_of(line: &str) -> Option<(char, usize, &str)> {
    let rest = line.trim_start_matches(' ');
    if line.len() - rest.len() > 3 {
        return None;
    }
    let c = rest.chars().next().filter(|&c| c == '`' || c == '~')?;
    let n = rest.chars().take_while(|&d| d == c).count();
    (n >= 3).then(|| (c, n, rest.get(n..).unwrap_or_default()))
}

/// The inline code of `text`'s `paragraph` added to `out`.
fn inline_code(text: &str, paragraph: Range<usize>, out: &mut Vec<Range<usize>>) {
    let Some(part) = text.get(paragraph.clone()) else {
        return;
    };
    let runs = backtick_runs(part);
    let mut i = 0;
    while let Some(&(open, n, escaped)) = runs.get(i) {
        i += 1;
        if escaped {
            continue;
        }
        let close = runs
            .iter()
            .skip(i)
            .position(|&(_, m, _)| m == n)
            .map(|k| k + i);
        if let Some((k, &(end, ..))) = close.and_then(|k| runs.get(k).map(|r| (k, r))) {
            out.push(paragraph.start + open..paragraph.start + end + n);
            i = k + 1;
        }
    }
}

/// Each run of backticks in `text`: where it starts, how long it is, and
/// whether a backslash escapes its first backtick (it then opens nothing;
/// the rest of the run, one shorter, is counted from the next).
fn backtick_runs(text: &str) -> Vec<(usize, usize, bool)> {
    let bytes = text.as_bytes();
    let mut runs = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes.get(at) != Some(&b'`') {
            at += 1;
            continue;
        }
        let n = bytes
            .get(at..)
            .map_or(0, |b| b.iter().take_while(|&&b| b == b'`').count());
        let backslashes = bytes
            .get(..at)
            .map_or(0, |b| b.iter().rev().take_while(|&&b| b == b'\\').count());
        if backslashes % 2 == 1 {
            runs.push((at, 1, true));
            if n > 1 {
                runs.push((at + 1, n - 1, false));
            }
        } else {
            runs.push((at, n, false));
        }
        at += n;
    }
    runs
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
    use std::ops::Range;

    use super::{handle, mentioned, ranges};
    use crate::journal::PublicKey;

    #[test]
    fn a_mention_is_an_at_and_a_whole_handle_at_a_words_start() {
        assert_eq!(handle("Ann Lee", None), "Ann_Lee");
        assert_eq!(handle("Codex", Some("agent")), "Codex/agent");
        let text = "@Ann hi, @Ann_Lee and mail@Ann, @Anna, (@Ann)";
        // Not inside a word, not a longer handle; punctuation ends one.
        assert_eq!(ranges(text, "Ann"), vec![0..4, 40..44]);
        assert_eq!(ranges(text, "Ann_Lee"), vec![9..17]);
        assert_eq!(ranges("ask @Ann.", "Ann"), vec![4..8]);
    }

    #[test]
    fn markdown_around_a_mention_keeps_it() {
        for text in [
            "**@Ann**",
            "*@Ann*",
            "~~@Ann~~",
            "[@Ann](x)",
            "> @Ann",
            ">@Ann",
        ] {
            assert_eq!(ranges(text, "Ann").len(), 1, "{text}");
        }
        // A colon ends one before a space or the end, not inside a
        // handle (`Ann/script:helper`).
        assert_eq!(ranges("@Ann: look", "Ann"), vec![0..4]);
        assert_eq!(ranges("cc @Ann:", "Ann"), vec![3..7]);
        assert_eq!(ranges("@Ann:x", "Ann"), Vec::<Range<usize>>::new());
        assert_eq!(
            ranges("@Ann/script:helper hi", "Ann/script:helper"),
            vec![0..18]
        );
        // Still never inside a word or a longer handle.
        assert_eq!(ranges("x@Ann **@Anna**", "Ann"), Vec::<Range<usize>>::new());
    }

    #[test]
    fn a_mention_in_code_is_none() {
        // Inline code, of any run length, to the next run as long.
        assert_eq!(ranges("`@Ann` and @Ann", "Ann"), vec![11..15]);
        assert_eq!(ranges("``a ` @Ann`` @Ann", "Ann"), vec![13..17]);
        // A run with no closing one is text; so is an escaped backtick.
        assert_eq!(ranges("`@Ann", "Ann"), vec![1..5]);
        assert_eq!(ranges("\\`@Ann` @Ann", "Ann"), vec![2..6, 8..12]);
        // Inline code ends with its paragraph.
        assert_eq!(ranges("`a\n\n@Ann`", "Ann"), vec![4..8]);
        // Fenced blocks, to a closing fence at least as long, else the end.
        let fenced = "```c\n@Ann\n``\n@Ann\n```\n@Ann";
        assert_eq!(ranges(fenced, "Ann"), vec![22..26]);
        assert_eq!(ranges("~~~\n@Ann", "Ann"), Vec::<Range<usize>>::new());
        // An info string with a backtick opens no fence: that is inline code.
        assert_eq!(ranges("``` `x\n@Ann", "Ann"), vec![7..11]);
    }

    #[test]
    fn the_people_a_text_mentions_are_found_once_strangers_stay_text() {
        let (ann, bob) = (PublicKey([1; 32]), PublicKey([2; 32]));
        let people = [(ann, "Ann"), (bob, "Bob"), (ann, "Ann")];
        assert_eq!(mentioned("@Bob and @Ann, @Ann", people), [ann, bob]);
        assert_eq!(mentioned("@Carol hi", people), Vec::<PublicKey>::new());
    }
}

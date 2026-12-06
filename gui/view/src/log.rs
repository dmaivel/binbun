//! The window's log (the Log tab): what went wrong while the window was
//! open, each entry its time, its level and its text, a run of the same
//! entry one entry counted ([`Log::push`]); the newest kept
//! ([`MAX_ENTRIES`]). The status bar says the newest the user has not
//! seen ([`Log::unseen`]), until the log is shown ([`Log::seen`]). Every
//! entry copies as one line ([`Entry::line`]), the whole log as those
//! lines, oldest first ([`Log::text`]).

use std::collections::VecDeque;

use jiff::Timestamp;
use jiff::tz::TimeZone;

/// The most entries kept: the oldest go first.
pub const MAX_ENTRIES: usize = 500;

/// How bad an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Something failed.
    Error,
    /// Something did not apply, or may not be as it seems (a rename the
    /// view shown has no variable for).
    Warning,
}

impl Level {
    /// Its word in a copied line.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// One entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// When it was last logged (Unix milliseconds).
    pub at: u64,
    /// How bad.
    pub level: Level,
    /// What it says.
    pub text: String,
    /// How many times it was logged in a row (1 for once).
    pub count: u32,
}

impl Entry {
    /// Its time of day in `zone`, to the second: `14:02:11`.
    pub fn clock(&self, zone: &TimeZone) -> String {
        i64::try_from(self.at)
            .ok()
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
            .map_or_else(String::new, |then| {
                then.to_zoned(zone.clone()).strftime("%H:%M:%S").to_string()
            })
    }

    /// It as one line of text, as copied: its time in `zone`, its level,
    /// its text (its lines joined), how many times if more than once.
    pub fn line(&self, zone: &TimeZone) -> String {
        let text = self.text.lines().collect::<Vec<_>>().join(" ");
        let count = if self.count > 1 {
            format!(" (\u{d7}{})", self.count)
        } else {
            String::new()
        };
        format!("{} {}: {text}{count}", self.clock(zone), self.level.word())
    }
}

/// The window's log.
#[derive(Clone, Debug, Default)]
pub struct Log {
    entries: VecDeque<Entry>,
    /// How many of the newest entries (or their counts) came since the
    /// log was last shown.
    unseen: usize,
}

impl Log {
    /// Logs `text` at `level` at `at` (Unix milliseconds): the newest
    /// entry counted once more if it says the same at the same level,
    /// else a new entry, the oldest dropped past [`MAX_ENTRIES`]. Unseen
    /// until [`Self::seen`].
    pub fn push(&mut self, level: Level, text: impl Into<String>, at: u64) {
        let text = text.into();
        self.unseen = self.unseen.saturating_add(1);
        if let Some(last) = self.entries.back_mut()
            && last.level == level
            && last.text == text
        {
            last.count = last.count.saturating_add(1);
            last.at = at;
            return;
        }
        if self.entries.len() == MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            at,
            level,
            text,
            count: 1,
        });
    }

    /// The entries, oldest first.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = &Entry> + ExactSizeIterator {
        self.entries.iter()
    }

    /// Whether nothing is logged.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The newest entry and how many more came with it, if any came since
    /// the log was last shown: what the status bar says.
    pub fn unseen(&self) -> Option<(&Entry, usize)> {
        (self.unseen > 0)
            .then(|| self.entries.back())
            .flatten()
            .map(|newest| (newest, self.unseen - 1))
    }

    /// Everything logged has been shown.
    pub fn seen(&mut self) {
        self.unseen = 0;
    }

    /// Drops every entry.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.unseen = 0;
    }

    /// The whole log as copied: one line an entry ([`Entry::line`]),
    /// oldest first.
    pub fn text(&self, zone: &TimeZone) -> String {
        self.entries
            .iter()
            .map(|entry| entry.line(zone))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 14:02:11 UTC on 2026-12-06, in milliseconds.
    const AT: u64 = 1_796_565_731_000;

    #[test]
    fn a_run_of_the_same_entry_is_one_entry_counted() {
        let mut log = Log::default();
        log.push(Level::Error, "cannot print", AT);
        log.push(Level::Error, "cannot print", AT + 1000);
        log.push(Level::Warning, "cannot print", AT + 2000);
        log.push(Level::Error, "cannot print", AT + 3000);
        let counts: Vec<(Level, u32, u64)> =
            log.entries().map(|e| (e.level, e.count, e.at)).collect();
        assert_eq!(
            counts,
            [
                (Level::Error, 2, AT + 1000),
                (Level::Warning, 1, AT + 2000),
                (Level::Error, 1, AT + 3000),
            ]
        );
    }

    #[test]
    fn the_status_bar_says_the_newest_unseen_until_the_log_is_shown() {
        let mut log = Log::default();
        assert_eq!(log.unseen(), None);
        log.push(Level::Error, "first", AT);
        log.push(Level::Warning, "second", AT);
        let (newest, more) = log.unseen().unwrap();
        assert_eq!((newest.text.as_str(), more), ("second", 1));
        log.seen();
        assert_eq!(log.unseen(), None);
        // A repeat after the log was shown is news again.
        log.push(Level::Warning, "second", AT);
        let (newest, more) = log.unseen().unwrap();
        assert_eq!((newest.text.as_str(), newest.count, more), ("second", 2, 0));
        log.clear();
        assert_eq!(log.unseen(), None);
        assert!(log.is_empty());
    }

    #[test]
    fn the_oldest_go_past_the_most_kept() {
        let mut log = Log::default();
        for i in 0..=MAX_ENTRIES {
            log.push(Level::Error, i.to_string(), AT);
        }
        assert_eq!(log.entries().len(), MAX_ENTRIES);
        assert_eq!(log.entries().next().unwrap().text, "1");
    }

    #[test]
    fn it_copies_as_one_line_an_entry_oldest_first() {
        let mut log = Log::default();
        log.push(Level::Error, "the project cannot be saved:\ndisk full", AT);
        log.push(Level::Warning, "a rename does not apply", AT + 1000);
        log.push(Level::Warning, "a rename does not apply", AT + 2000);
        assert_eq!(
            log.text(&TimeZone::UTC),
            "14:02:11 error: the project cannot be saved: disk full\n\
             14:02:13 warning: a rename does not apply (\u{d7}2)"
        );
    }
}

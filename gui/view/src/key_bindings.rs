//! The settings pane's Key Bindings page: the command registry as rows
//! (a command, where a menu holds it, where its keys work, its keys), the
//! commands bound to the same keys where both work, keys being recorded,
//! and a change written to `[keys]` in the settings file. The file stays
//! the truth: a command's keys made its defaults again leave it.

use std::collections::BTreeMap;

use crate::commands::{
    COMMANDS, Info, Scope, Submenu, bindings, in_palette, lookup, stroke_labels,
};
use crate::settings::{File, found_in};

/// A command as the page lists it.
#[derive(Clone, Debug)]
pub struct Row {
    /// The command.
    pub info: &'static Info,
    /// Its keys now: each a binding, GPUI's keystrokes (a sequence's
    /// strokes spaced).
    pub keys: Vec<String>,
    /// `[keys]` sets them, rather than the registry's defaults.
    pub changed: bool,
    /// The other commands bound to one of its keys where both work.
    pub conflicts: Vec<&'static Info>,
}

/// Whether the page lists `info`: what the palette lists, and the
/// commands with keys of their own (a view's cursor moves).
pub fn listed(info: &Info) -> bool {
    in_palette(info) || !info.keys.is_empty()
}

/// The page's rows under the user's `overrides` (`[keys]`): every listed
/// command, in the registry's order.
pub fn rows(overrides: &BTreeMap<String, Vec<String>>) -> Vec<Row> {
    rows_on(overrides, cfg!(target_os = "macos"))
}

fn rows_on(overrides: &BTreeMap<String, Vec<String>>, mac: bool) -> Vec<Row> {
    let (map, _) = bindings(overrides);
    let bound: Vec<(String, Scope, &Info)> = map
        .iter()
        .filter_map(|b| Some((normal(&b.keys, mac), b.scope, lookup(b.command)?)))
        .collect();
    COMMANDS
        .iter()
        .filter(|info| listed(info))
        .map(|info| {
            let keys: Vec<String> = map
                .iter()
                .filter(|b| b.command == info.command)
                .map(|b| b.keys.clone())
                .collect();
            let mut conflicts = Vec::new();
            for key in &keys {
                let key = normal(key, mac);
                for &(_, _, with) in bound.iter().filter(|(other, scope, with)| {
                    with.command != info.command && *other == key && overlap(*scope, info.scope)
                }) {
                    if !conflicts.iter().any(|c: &&Info| c.command == with.command) {
                        conflicts.push(with);
                    }
                }
            }
            Row {
                info,
                changed: overrides.contains_key(info.id),
                keys,
                conflicts,
            }
        })
        .collect()
}

/// Whether keys bound in `a` and in `b` can both be pressed at once: the
/// window holds every other scope; the find bar is never outside itself;
/// a code pane and a find bar can be one pane, but neither is the chat's
/// message box.
fn overlap(a: Scope, b: Scope) -> bool {
    use Scope::{Chat, Code, Find, OutsideFind};
    !matches!(
        (a, b),
        (OutsideFind, Find) | (Find, OutsideFind) | (Code | Find, Chat) | (Chat, Code | Find)
    )
}

/// `keys` as one spelling for the same keys: `secondary-` as this
/// platform's (`cmd-` on macOS, `ctrl-` elsewhere), each stroke's
/// modifiers in one order.
fn normal(keys: &str, mac: bool) -> String {
    const ORDER: [&str; 5] = ["ctrl", "alt", "shift", "cmd", "fn"];
    keys.split(' ')
        .map(|stroke| {
            let (modifiers, key) = match stroke.strip_suffix("--") {
                // `ctrl--`: the key is the minus.
                Some(rest) => (rest, "-"),
                None => stroke.rsplit_once('-').unwrap_or(("", stroke)),
            };
            let held: Vec<&str> = modifiers
                .split('-')
                .map(|modifier| match modifier {
                    "secondary" if mac => "cmd",
                    "secondary" | "control" => "ctrl",
                    "option" => "alt",
                    "super" | "win" | "platform" => "cmd",
                    "function" => "fn",
                    other => other,
                })
                .collect();
            ORDER
                .iter()
                .copied()
                .filter(|m| held.contains(m))
                .chain([key])
                .collect::<Vec<_>>()
                .join("-")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Where a menu holds `info`'s command (`Edit › Number`); none for a
/// command no menu holds.
pub fn menu_path(info: &Info) -> Option<String> {
    let menu = info.menu?;
    Some(match Submenu::of(info.command) {
        Some(sub) => format!("{} › {}", menu.title(), sub.title()),
        None => menu.title().to_owned(),
    })
}

/// Where keys bound in `scope` work, as the page says it.
pub fn scope_text(scope: Scope) -> &'static str {
    match scope {
        Scope::Window => "anywhere",
        Scope::Code => "in code panes",
        Scope::Find => "in the find bar",
        Scope::OutsideFind => "outside the find bar",
        Scope::Chat => "in the chat's message box",
    }
}

/// A row's description: its menu's path and where its keys work
/// (`Edit › Number · in code panes`).
pub fn description(info: &Info) -> String {
    let scope = scope_text(info.scope);
    match menu_path(info) {
        Some(path) => format!("{path} · {scope}"),
        None => format!("No menu · {scope}"),
    }
}

/// Whether `row` matches the settings pane's search `query`
/// ([`found_in`]): in its title, its description, its id or its keys,
/// each binding as the page shows it (`⇧⌘P` on macOS) and spelled as
/// typed (`shift-cmd-p`), so modifier names find it on every platform.
pub fn matches(row: &Row, query: &str) -> bool {
    matches_on(row, query, cfg!(target_os = "macos"))
}

fn matches_on(row: &Row, query: &str, mac: bool) -> bool {
    if query.trim().is_empty() {
        return true;
    }
    let description = description(row.info);
    let keys: Vec<String> = row
        .keys
        .iter()
        .flat_map(|keys| stroke_labels(keys).into_iter().chain([normal(keys, mac)]))
        .collect();
    found_in(
        [row.info.title, description.as_str(), row.info.id]
            .into_iter()
            .chain(keys.iter().map(String::as_str)),
        query,
    )
}

/// Command `info`'s keys made `keys`, in the settings `file` and the
/// `overrides` read from it: written to `[keys]`, or, when they are its
/// defaults again (as this platform reads them), taken out of it.
pub fn bind(
    file: &mut File,
    overrides: &mut BTreeMap<String, Vec<String>>,
    info: &Info,
    keys: Vec<String>,
) {
    bind_on(file, overrides, info, keys, cfg!(target_os = "macos"));
}

fn bind_on(
    file: &mut File,
    overrides: &mut BTreeMap<String, Vec<String>>,
    info: &Info,
    keys: Vec<String>,
    mac: bool,
) {
    let defaults = info.keys.iter().map(|keys| normal(keys, mac));
    if keys.iter().map(|keys| normal(keys, mac)).eq(defaults) {
        reset(file, overrides, info.id);
    } else {
        file.set_keys(info.id, &keys);
        overrides.insert(info.id.to_owned(), keys);
    }
}

/// Command `id` back to its default keys: out of `[keys]`.
pub fn reset(file: &mut File, overrides: &mut BTreeMap<String, Vec<String>>, id: &str) {
    file.reset_keys(id);
    overrides.remove(id);
}

/// The most strokes a recorded binding has (`Ctrl-K S`): one more starts
/// a new binding.
const MOST_STROKES: usize = 2;

/// Keys being recorded for a command: the strokes pressed so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recording {
    /// The command's id.
    pub id: &'static str,
    /// The strokes pressed, GPUI's keystrokes (`ctrl-k`).
    pub strokes: Vec<String>,
}

/// What a stroke pressed while recording does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Press {
    /// Escape: the recording ends, the keys unchanged.
    Cancel,
    /// Enter after a stroke: these keys are the command's.
    Save(String),
    /// Recorded (Enter with none yet: nothing).
    Recorded,
}

impl Recording {
    /// Recording keys for command `id`.
    pub const fn new(id: &'static str) -> Self {
        Self {
            id,
            strokes: Vec::new(),
        }
    }

    /// `stroke` (GPUI's keystroke, `ctrl-k`) pressed: Escape cancels,
    /// Enter saves what was pressed, any other stroke is recorded, the
    /// first of a new binding past [`MOST_STROKES`].
    pub fn press(&mut self, stroke: &str) -> Press {
        match stroke {
            "escape" => Press::Cancel,
            "enter" if self.strokes.is_empty() => Press::Recorded,
            "enter" => Press::Save(self.strokes.join(" ")),
            stroke => {
                if self.strokes.len() >= MOST_STROKES {
                    self.strokes.clear();
                }
                self.strokes.push(stroke.to_owned());
                Press::Recorded
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::by_id;

    fn row<'a>(rows: &'a [Row], id: &str) -> &'a Row {
        rows.iter().find(|r| r.info.id == id).unwrap()
    }

    fn strokes(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|&k| k.to_owned()).collect()
    }

    /// Keys recorded for a command are written to `[keys]` as the file
    /// writes them by hand, the user's comments kept, and read back the
    /// same; the defaults recorded again take the command out of it.
    #[test]
    fn bind_writes_keys_that_read_back() {
        let text = "# mine\n[keys]\n# the palette\n\"view.palette\" = \"f1\"\n";
        let (mut file, settings, problems) = File::parse(text).unwrap();
        assert_eq!(problems, Vec::new());
        let mut overrides = settings.keys;
        let open = by_id("file.open").unwrap();
        bind_on(
            &mut file,
            &mut overrides,
            open,
            strokes(&["ctrl-k o"]),
            false,
        );
        let rename = by_id("edit.rename").unwrap();
        bind_on(
            &mut file,
            &mut overrides,
            rename,
            strokes(&["r", "f2"]),
            false,
        );
        let text = file.text();
        assert!(text.starts_with("# mine\n[keys]\n# the palette\n\"view.palette\" = \"f1\"\n"));
        assert!(text.contains("\"file.open\" = \"ctrl-k o\"\n"), "{text}");
        assert!(
            text.contains("\"edit.rename\" = [\"r\", \"f2\"]\n"),
            "{text}"
        );
        let (_, read, problems) = File::parse(&text).unwrap();
        assert_eq!(problems, Vec::new());
        assert_eq!(read.keys, overrides);
        let rows = rows_on(&read.keys, false);
        assert_eq!(row(&rows, "file.open").keys, strokes(&["ctrl-k o"]));
        assert!(row(&rows, "file.open").changed);
        assert_eq!(row(&rows, "edit.rename").keys, strokes(&["r", "f2"]));

        // Its defaults, spelt as recorded on Linux (`ctrl-`, not
        // `secondary-`): out of the file.
        bind_on(&mut file, &mut overrides, open, strokes(&["ctrl-o"]), false);
        assert!(!file.text().contains("file.open"));
        assert!(!overrides.contains_key("file.open"));
        // On macOS `ctrl-o` is not `secondary-o`: kept.
        bind_on(&mut file, &mut overrides, open, strokes(&["ctrl-o"]), true);
        assert!(file.text().contains("\"file.open\" = \"ctrl-o\"\n"));
    }

    /// A reset takes the command out of `[keys]`, the rest of the file as
    /// it was: the row shows the defaults again, unchanged.
    #[test]
    fn reset_restores_the_defaults() {
        let text = "[keys]\n\"go.anywhere\" = \"ctrl-p\"\n# kept\n\"view.palette\" = \"f1\"\n";
        let (mut file, settings, _) = File::parse(text).unwrap();
        let mut overrides = settings.keys;
        assert!(row(&rows_on(&overrides, false), "go.anywhere").changed);
        reset(&mut file, &mut overrides, "go.anywhere");
        assert_eq!(file.text(), "[keys]\n# kept\n\"view.palette\" = \"f1\"\n");
        let (_, read, _) = File::parse(&file.text()).unwrap();
        assert_eq!(read.keys, overrides);
        let rows = rows_on(&read.keys, false);
        let anywhere = row(&rows, "go.anywhere");
        assert_eq!(anywhere.keys, strokes(&["g"]));
        assert!(!anywhere.changed);
    }

    /// Two commands on the same keys where both work are a conflict, shown
    /// on both; the same keys where one never works while the other does
    /// (the find bar and outside it, a code pane and the chat) are not;
    /// the registry's own keys have none.
    #[test]
    fn conflicts_are_keys_shared_where_both_work() {
        assert!(
            rows_on(&BTreeMap::new(), false)
                .iter()
                .all(|r| r.conflicts.is_empty())
        );
        let mut overrides = BTreeMap::new();
        // The palette (anywhere) on Go Anywhere's `g` (code panes), spelt
        // otherwise but the same keys.
        overrides.insert("view.palette".to_owned(), strokes(&["g"]));
        // Insert Location (the chat) on Hexadecimal's `h` (code panes).
        overrides.insert("chat.insert_location".to_owned(), strokes(&["h"]));
        // Open (anywhere) on `shift-ctrl-r`, Open Recent's `secondary-r`
        // with a shift: different keys.
        overrides.insert("file.open".to_owned(), strokes(&["shift-ctrl-r"]));
        let rows = rows_on(&overrides, false);
        let names =
            |id: &str| -> Vec<&str> { row(&rows, id).conflicts.iter().map(|c| c.id).collect() };
        assert_eq!(names("view.palette"), ["go.anywhere"]);
        assert_eq!(names("go.anywhere"), ["view.palette"]);
        let none: Vec<&str> = Vec::new();
        assert_eq!(names("chat.insert_location"), none);
        assert_eq!(names("edit.number_hex"), none);
        assert_eq!(names("file.open"), none);
        assert_eq!(names("search.previous"), none);

        // `alt-shift-x` and `shift-alt-x`, `secondary-` and `ctrl-`: one
        // spelling.
        assert_eq!(normal("shift-alt-x", false), normal("alt-shift-x", false));
        assert_eq!(normal("secondary-k s", false), "ctrl-k s");
        assert_eq!(normal("secondary-k s", true), "cmd-k s");
        assert_eq!(normal("ctrl--", false), "ctrl--");
    }

    /// Escape cancels; Enter saves the strokes pressed (nothing before a
    /// stroke); a third stroke starts a new binding.
    #[test]
    fn recording_takes_strokes_until_enter_or_escape() {
        let mut recording = Recording::new("file.open");
        assert_eq!(recording.press("enter"), Press::Recorded);
        assert_eq!(recording.strokes, Vec::<String>::new());
        assert_eq!(recording.press("ctrl-k"), Press::Recorded);
        assert_eq!(recording.press("s"), Press::Recorded);
        assert_eq!(recording.press("enter"), Press::Save("ctrl-k s".to_owned()));
        assert_eq!(recording.press("f5"), Press::Recorded);
        assert_eq!(recording.strokes, strokes(&["f5"]));
        assert_eq!(recording.press("escape"), Press::Cancel);
    }

    /// A row says where a menu holds it (a submenu's command under its
    /// menu and submenu), and the search finds it by that and by its
    /// keys; the analysis stages, marks rather than commands, are left out.
    #[test]
    fn rows_describe_and_match() {
        let hex = by_id("edit.number_hex").unwrap();
        assert_eq!(menu_path(hex).as_deref(), Some("Edit › Number"));
        let open = by_id("file.open").unwrap();
        assert_eq!(menu_path(open).as_deref(), Some("File"));
        assert_eq!(menu_path(by_id("chat.insert_location").unwrap()), None);
        let rows = rows_on(&BTreeMap::new(), false);
        let hex = row(&rows, "edit.number_hex");
        assert!(matches(hex, "hexadecimal"));
        assert!(matches(hex, "edit number"));
        assert!(!matches(hex, "palette"));
        assert!(matches(row(&rows, "view.palette"), "shift-p"));
        // On macOS the label is `⇧⌘P`: the spelled keys find it there too.
        let mac = rows_on(&BTreeMap::new(), true);
        let palette = row(&mac, "view.palette");
        assert!(matches_on(palette, "shift-p", true));
        assert!(matches_on(palette, "cmd", true));
        assert!(rows.iter().any(|r| r.info.id == "chat.insert_location"));
        assert!(!rows.iter().any(|r| r.info.id == "analysis.image"));
    }
}

//! How many duplicated tests ([`duplicated_tests`]) the goto-only bodies
//! of a corpus have: a measurement for the planner that will join them,
//! printed, not asserted.

use std::path::Path;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::decompile::lower_function;
use binbun_decompile::structure::duplicated_tests;
use binbun_loader::Image;

/// The corpora measured, under `$HOME/.cache`.
const CORPORA: [&str; 2] = [
    "decompile-corpus/bash/bash",
    "binbun-arm64/corpus/elf/bash/bash",
];

/// The functions whose sets are printed one by one (bash x86-64's
/// `gen_action_completions`, unnamed in the stripped binary, by its
/// address).
const SHOWN: [&str; 3] = ["gen_action_completions", "0x99010", "dispose_words"];

#[test]
#[ignore = "lowers every function of the bash corpora (x86-64, arm64) and prints counts"]
fn duplicated_tests_of_the_corpora() {
    let Some(home) = std::env::home_dir() else {
        return;
    };
    for corpus in CORPORA {
        let path = format!("{}/.cache/{corpus}", home.display());
        if !Path::new(&path).exists() {
            continue;
        }
        let data = std::fs::read(&path).unwrap_or_default();
        let Ok(image) = Image::parse(&data) else {
            continue;
        };
        let Ok(database) = Database::new(&image, Seeds::ALL) else {
            continue;
        };
        let prototypes = database.prototypes();
        let (mut sets, mut blocks, mut checkable, mut negated, mut functions) = (0, 0, 0, 0, 0);
        let (mut unprepared, mut unlowered, mut malformed) = (0, 0, 0);
        let mut by_function: Vec<(usize, usize, String)> = Vec::new();
        for (id, function) in database.functions() {
            let (prepared, interfaces) = database.prepare(id, &[]);
            let Ok(prepared) = prepared else {
                unprepared += 1;
                continue;
            };
            let Ok((l2, _, _)) =
                lower_function(&image, &prepared, &interfaces, &prototypes, database.data())
            else {
                unlowered += 1;
                continue;
            };
            let name = database
                .name(function.entry)
                .map_or_else(|| format!("{:#x}", function.entry), str::to_owned);
            if let Ok(dump) = std::env::var("BINBUN_DUMP")
                && dump == name
                && let Some(declarations) = database.declarations()
            {
                println!("{}", binbun_ast::text::print(&l2, declarations));
            }
            let Ok(found) = duplicated_tests(&l2) else {
                malformed += 1;
                continue;
            };
            if found.is_empty() {
                continue;
            }
            functions += 1;
            let own_blocks: usize = found.iter().map(|set| set.nodes.len()).sum();
            sets += found.len();
            blocks += own_blocks;
            checkable += found.iter().filter(|set| set.checkable).count();
            negated += found
                .iter()
                .filter(|set| set.negated.iter().any(|&n| n))
                .count();
            if SHOWN.contains(&name.as_str()) {
                for set in &found {
                    println!(
                        "  {name}: nodes {:?}, L1 blocks {:?}, negated {:?}, checkable {}",
                        set.nodes,
                        set.blocks
                            .iter()
                            .map(|block| block.map(|b| b.0))
                            .collect::<Vec<_>>(),
                        set.negated,
                        set.checkable
                    );
                }
            }
            by_function.push((found.len(), own_blocks, name));
        }
        by_function.sort_by(|a, b| b.cmp(a));
        println!(
            "{corpus}: {sets} sets of {blocks} blocks in {functions} functions; \
             {checkable} checkable, {negated} with a complement; not prepared {unprepared}, \
             not lowered {unlowered}, not in goto form {malformed}"
        );
        for (count, own_blocks, name) in by_function.iter().take(12) {
            println!("  {name}: {count} sets, {own_blocks} blocks");
        }
    }
}

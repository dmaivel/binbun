//! Switches structured from fixtures: what an arm that falls into the
//! next one runs.

use std::fs;

use binbun::Database;
use binbun::analysis::Seeds;
use binbun::decompile::{Assumptions, Options};
use binbun::queries::verify::{self, Verdict};
use binbun_loader::Image;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `dispatch` (`tests/fixtures/fallthrough.c`): case 0 adds to `a` and
/// falls into case 1, whose dispatch passes `a` as it came. The switch's
/// edge to case 1 copies `a` into the result, so case 0 does not fall
/// into it (it would overwrite its sum): the C keeps the sum, and agrees
/// with the machine code in both views.
#[test]
fn a_case_falls_into_the_next_only_past_the_copies_of_its_dispatch() {
    let data = fixture("fallthrough-x86_64.elf");
    let image = Image::parse(&data).unwrap();
    let database = Database::new(&image, Seeds::ALL).unwrap();
    let id = database.find_function("dispatch").unwrap();
    for assume in [Assumptions::NONE, Assumptions::ALL] {
        let options = Options {
            style: Some("kr".to_owned()),
            assume,
            ..Options::default()
        };
        let c = database.decompile(id, &options).result.unwrap().c.unwrap();
        let c: String = c.text.split_whitespace().collect();
        assert!(c.contains("result=a2+shared;"), "{c}");
        assert!(!c.contains("fallthrough));case1:result=a2;"), "{c}");
        let options = verify::Options {
            assume,
            ..verify::Options::default()
        };
        let verdict = verify::verify(&database, id, &options).verdict;
        assert!(
            matches!(verdict, Verdict::Agreed(_)),
            "{assume}: {verdict:?}"
        );
    }
}

#![allow(clippy::unwrap_used, reason = "test helpers fail loudly")]
//! Undo and redo through the host: a private bookmark's edit alone (the
//! GUI's, local) is a step like a change, told as an item of no change
//! rather than as nothing left to undo.

use std::fs;
use std::path::Path;
use std::process;
use std::sync::Arc;

use binbun_protocol::{Host, Write};
use binbun_session::journal::Origin;
use binbun_session::{Lineage, Options, Stage};

/// The fixture opened in a project of its own under a fresh directory
/// named `name`, analysed to its callers.
fn opened(name: &str) -> (Arc<Lineage>, std::path::PathBuf) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/program-x86_64.elf");
    let options = Options {
        project: Some(dir.join("project")),
        identity: Some(dir.join("identity")),
        warm: false,
        ..Options::default()
    };
    let lineage = Arc::new(Lineage::open(fixture, options).unwrap());
    lineage.session().wait(Stage::Callers, None);
    (lineage, dir)
}

#[test]
fn an_agents_undo_undoes_its_own_last_step_never_the_persons_after_it() {
    let (lineage, dir) = opened("undo-agent");
    let session = lineage.session();
    let host = Host::new(Arc::clone(&lineage), false);
    let agent = session.add_agent("Codex").unwrap();
    let comment = |address: u64, text: &str| Write::Comment {
        address,
        text: Some(text.to_owned()),
    };
    host.apply(1, &Origin::Agent, Some(agent), &comment(0x1194, "agent's"))
        .unwrap();
    // The person comments after it.
    session.comment(0x1190, Some("person's")).unwrap();

    let undone = host.undo_by(agent).unwrap().unwrap();
    assert_eq!(
        (undone.author.as_str(), undone.key.as_str()),
        ("undo", agent.to_string().as_str()),
        "the agent's undo is its own"
    );
    assert_eq!(session.edits().comment(0x1194), None);
    assert_eq!(session.edits().comment(0x1190), Some("person's"));
    assert_eq!(
        host.undo_by(agent).unwrap(),
        None,
        "nothing more of its own"
    );

    host.redo_by(agent).unwrap().unwrap();
    assert_eq!(session.edits().comment(0x1194), Some("agent's"));
    assert_eq!(host.redo_by(agent).unwrap(), None);
    // The person's undo takes the last step, whoever's: the agent's redo.
    host.undo().unwrap().unwrap();
    assert_eq!(session.edits().comment(0x1194), None);
    assert_eq!(session.edits().comment(0x1190), Some("person's"));
    drop((host, session));
    Arc::try_unwrap(lineage).unwrap().close();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_private_bookmarks_edit_alone_is_told_as_a_step_of_no_change() {
    let (lineage, dir) = opened("undo-private");
    let session = lineage.session();
    let host = Host::new(Arc::clone(&lineage), false);
    session.comment(0x1194, Some("shared")).unwrap();
    session.bookmark_private(0x1190, Some("mine")).unwrap();

    let undone = host.undo().unwrap().unwrap();
    assert_eq!(
        (undone.id.as_str(), undone.author.as_str(), undone.edits),
        ("", "undo", 0)
    );
    assert_eq!(undone.label, "Private bookmark");
    assert_eq!(undone.key, session.identity().to_string());
    assert!(session.private_bookmarks().is_empty());
    // The change under it comes next, as a change.
    let comment = host.undo().unwrap().unwrap();
    assert_eq!((comment.author.as_str(), comment.edits), ("undo", 1));
    assert_eq!(
        host.history().first().map(|newest| newest.id.as_str()),
        Some(comment.id.as_str())
    );
    assert_eq!(session.edits().comment(0x1194), None);
    assert_eq!(host.undo().unwrap(), None);

    host.redo().unwrap().unwrap();
    let redone = host.redo().unwrap().unwrap();
    assert_eq!((redone.id.as_str(), redone.author.as_str()), ("", "redo"));
    assert_eq!(
        session.private_bookmarks().get(&0x1190).map(String::as_str),
        Some("mine")
    );
    assert_eq!(host.redo().unwrap(), None);
    drop(host);
    Arc::try_unwrap(lineage).unwrap().close();
    let _ = fs::remove_dir_all(&dir);
}

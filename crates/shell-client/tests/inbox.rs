//! T39: the Gentle Shell feed inbox writer (`send_prompt` action files).
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use gentle_remote_shell_client::current_uid;
use gentle_remote_shell_client::inbox::{
    InboxError, MAX_PROMPT_BYTES, feed_name, inbox_dir, iso_utc, send_prompt, send_prompt_as,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ID: &str = "0123456789abcdef0123456789abcdef";

/// An agent directory with a live session's inbox (`.owner` present).
fn agent(session: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let inbox = inbox_dir(dir.path(), session);
    fs::create_dir_all(&inbox).unwrap();
    for path in [dir.path().join("desktop"), dir.path().join("desktop/inbox")] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(inbox.join(".owner"), "1234").unwrap();
    (dir, inbox)
}

fn entries(inbox: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(inbox)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != ".owner")
        .collect();
    names.sort();
    names
}

#[test]
fn it_writes_one_private_action_file_the_feed_can_parse() {
    let (dir, inbox) = agent("sess-1");
    send_prompt(
        dir.path(),
        "sess-1",
        ID,
        "Run the tests,\n\tplease. 🚀",
        1_700_000_000_123,
    )
    .unwrap();
    assert_eq!(entries(&inbox), [format!("{ID}.json")]);
    let file = inbox.join(format!("{ID}.json"));
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    let action: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        action,
        json!({
            "schema": "gentle-shell.desktop-action/v1",
            "id": ID,
            "sessionId": "sess-1",
            "kind": "send_prompt",
            "args": {"text": "Run the tests,\n\tplease. 🚀"},
            "createdAt": "2023-11-14T22:13:20.123Z",
        })
    );
}

#[test]
fn the_largest_prompt_stays_under_the_feeds_file_limit() {
    let (dir, inbox) = agent("sess-1");
    // Every line feed is escaped to two bytes in the JSON, the worst case for the size.
    let text = "a\n".repeat(MAX_PROMPT_BYTES / 2);
    send_prompt(dir.path(), "sess-1", ID, &text, 1).unwrap();
    let len = fs::metadata(inbox.join(format!("{ID}.json")))
        .unwrap()
        .len();
    assert!(len < 16 * 1024, "{len}");
}

#[test]
fn a_second_write_with_the_same_id_is_refused_and_the_first_stays() {
    let (dir, inbox) = agent("sess-1");
    send_prompt(dir.path(), "sess-1", ID, "first", 1).unwrap();
    let again = send_prompt(dir.path(), "sess-1", ID, "second", 2);
    assert!(matches!(again, Err(InboxError::Exists)), "{again:?}");
    let file = inbox.join(format!("{ID}.json"));
    let action: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(action["args"]["text"], "first");
    assert_eq!(entries(&inbox), [format!("{ID}.json")]);
}

#[test]
fn a_temp_file_that_another_writer_made_is_never_removed() {
    let (dir, inbox) = agent("sess-1");
    let theirs = inbox.join(format!(".{ID}.tmp"));
    fs::write(&theirs, "another writer's half-written action").unwrap();
    let sent = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(sent.is_ok(), "{sent:?}");
    assert_eq!(
        fs::read_to_string(&theirs).unwrap(),
        "another writer's half-written action"
    );
    assert_eq!(
        entries(&inbox),
        [format!(".{ID}.tmp"), format!("{ID}.json")]
    );
}

/// The checks the feed's `readActionFile` makes on a file it reads: a regular file with exactly
/// one link, owned by the user, within its size limit; and its inbox scan only looks at
/// `*.json` names that do not start with a dot.
fn feed_would_read(inbox: &Path, name: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(inbox.join(name)) else {
        return false;
    };
    name.ends_with(".json")
        && !name.starts_with('.')
        && meta.is_file()
        && meta.nlink() == 1
        && meta.uid() == current_uid()
        && meta.mode() & 0o077 == 0
        && meta.len() <= 16 * 1024
}

#[test]
fn the_written_file_passes_the_feeds_own_checks() {
    let (dir, inbox) = agent("sess-1");
    send_prompt(dir.path(), "sess-1", ID, "hi", 1).unwrap();
    assert!(feed_would_read(&inbox, &format!("{ID}.json")));
    // The temporary name is one the feed's scan never lists, in any state.
    for tmp in [format!(".{ID}.1.2.tmp"), format!(".{ID}.3.4.json.tmp")] {
        assert!(!feed_would_read(&inbox, &tmp));
    }
}

#[test]
fn the_published_file_never_has_two_links_not_even_for_an_instant() {
    let (dir, inbox) = agent("sess-1");
    let done = std::sync::atomic::AtomicBool::new(false);
    let worst = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let Ok(entries) = fs::read_dir(&inbox) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        if name.ends_with(".json")
                            && !name.starts_with('.')
                            && let Ok(meta) = fs::symlink_metadata(entry.path())
                        {
                            worst.fetch_max(meta.nlink(), std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            });
        }
        for n in 0..400 {
            let id = format!("{n:032x}");
            send_prompt(dir.path(), "sess-1", &id, "hi", 1).unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    assert_eq!(worst.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(entries(&inbox).len(), 400);
    assert!(entries(&inbox).iter().all(|n| feed_would_read(&inbox, n)));
}

#[test]
fn writers_racing_for_one_id_leave_one_action_and_no_temp_file() {
    let (dir, inbox) = agent("sess-1");
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let path = dir.path();
                scope.spawn(move || send_prompt(path, "sess-1", ID, &format!("text {n}"), 1))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{results:?}"
    );
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Ok(()) | Err(InboxError::Exists))),
        "{results:?}"
    );
    assert_eq!(entries(&inbox), [format!("{ID}.json")]);
}

#[test]
fn an_id_that_could_escape_the_folder_is_hashed_like_gentle_shell_does() {
    assert_eq!(feed_name("sess_1-A"), "sess_1-A");
    for unsafe_id in ["../x", "a/b", "has space", "", &"a".repeat(65)] {
        let digest: String = Sha256::digest(unsafe_id.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(feed_name(unsafe_id), digest, "{unsafe_id:?}");
    }
    assert_eq!(feed_name(&"a".repeat(64)), "a".repeat(64));
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        inbox_dir(dir.path(), "x"),
        dir.path().join("desktop/inbox/x")
    );
}

#[test]
fn a_session_without_a_live_inbox_is_not_live_and_nothing_is_created() {
    let dir = tempfile::tempdir().unwrap();
    let missing = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(matches!(missing, Err(InboxError::NotLive)), "{missing:?}");
    assert!(!dir.path().join("desktop").exists());
    let (dir, inbox) = agent("sess-1");
    fs::remove_file(inbox.join(".owner")).unwrap();
    let ownerless = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(
        matches!(ownerless, Err(InboxError::NotLive)),
        "{ownerless:?}"
    );
    assert!(entries(&inbox).is_empty());
}

#[test]
fn an_inbox_that_is_not_private_or_not_ours_is_refused() {
    // Group-readable session folder.
    let (dir, inbox) = agent("sess-1");
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o750)).unwrap();
    let loose = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(matches!(loose, Err(InboxError::Unsafe)), "{loose:?}");
    // Another user's folder.
    let (dir, inbox) = agent("sess-1");
    let other = send_prompt_as(dir.path(), "sess-1", ID, "hi", 1, current_uid() + 1);
    assert!(matches!(other, Err(InboxError::Unsafe)), "{other:?}");
    // A symlink in place of the session folder.
    let (dir, inbox2) = agent("sess-1");
    let real = dir.path().join("elsewhere");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(real.join(".owner"), "1").unwrap();
    fs::remove_file(inbox2.join(".owner")).unwrap();
    fs::remove_dir(&inbox2).unwrap();
    symlink(&real, &inbox2).unwrap();
    let linked = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(matches!(linked, Err(InboxError::Unsafe)), "{linked:?}");
    assert!(entries(&real).is_empty());
    // A parent that others can write to.
    let (dir, inbox3) = agent("sess-1");
    fs::set_permissions(
        dir.path().join("desktop/inbox"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let open = send_prompt(dir.path(), "sess-1", ID, "hi", 1);
    assert!(matches!(open, Err(InboxError::Unsafe)), "{open:?}");
    assert!(entries(&inbox3).is_empty());
    assert!(entries(&inbox).is_empty());
}

#[test]
fn text_the_feed_would_refuse_is_never_written() {
    let (dir, inbox) = agent("sess-1");
    let long = "a".repeat(MAX_PROMPT_BYTES + 1);
    for text in [
        "",
        "   \n\t ",
        "carriage\rreturn",
        "bell\u{7}",
        "nul\u{0}",
        "del\u{7f}",
        "escape\u{1b}",
        &long,
    ] {
        let result = send_prompt(dir.path(), "sess-1", ID, text, 1);
        assert!(matches!(result, Err(InboxError::BadInput)), "{text:?}");
    }
    assert!(entries(&inbox).is_empty());
    let exact = "a".repeat(MAX_PROMPT_BYTES);
    send_prompt(dir.path(), "sess-1", ID, &exact, 1).unwrap();
}

#[test]
fn an_action_id_the_feed_would_refuse_is_never_written() {
    let (dir, inbox) = agent("sess-1");
    for id in ["", "has space", "a/b", "..", "a.json", &"a".repeat(65)] {
        let result = send_prompt(dir.path(), "sess-1", id, "hi", 1);
        assert!(matches!(result, Err(InboxError::BadInput)), "{id:?}");
    }
    assert!(entries(&inbox).is_empty());
    send_prompt(dir.path(), "sess-1", &"A".repeat(64), "hi", 1).unwrap();
}

#[test]
fn iso_utc_is_the_millisecond_precision_utc_form_javascript_parses() {
    assert_eq!(iso_utc(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso_utc(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    assert_eq!(iso_utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(iso_utc(1_800_000_060_999), "2027-01-15T08:01:00.999Z");
    assert_eq!(iso_utc(4_102_444_799_999), "2099-12-31T23:59:59.999Z");
}

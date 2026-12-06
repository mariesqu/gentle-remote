//! The pre-connect file checks and the post-connect peer check.

mod common;

use std::fs::{Permissions, set_permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener as StdListener;

use common::{Fake, TempDir};
use gentle_remote_shell_client::{
    Client, Config, Error, check_peer, check_socket_file, current_uid, read_secret,
};
use tokio::net::UnixStream;

fn chmod(path: &std::path::Path, mode: u32) {
    set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn accepts_a_0600_socket_in_a_0700_dir_owned_by_the_user() {
    let fake = Fake::bind();
    check_socket_file(&fake.sock, current_uid()).expect("private socket");
}

#[tokio::test]
async fn refuses_loose_socket_modes() {
    let fake = Fake::bind();
    for mode in [0o666, 0o660, 0o644, 0o700, 0o400] {
        chmod(&fake.sock, mode);
        assert!(
            matches!(
                check_socket_file(&fake.sock, current_uid()),
                Err(Error::Insecure(_))
            ),
            "mode {mode:o}"
        );
    }
}

#[tokio::test]
async fn refuses_a_loose_directory() {
    let fake = Fake::bind();
    chmod(fake.dir.path(), 0o755);
    assert!(
        matches!(check_socket_file(&fake.sock, current_uid()), Err(Error::Insecure(m)) if m.contains("directory"))
    );
    chmod(fake.dir.path(), 0o700);
}

#[tokio::test]
async fn refuses_a_symlink_a_regular_file_and_a_missing_path() {
    let fake = Fake::bind();
    let link = fake.dir.path().join("link.sock");
    symlink(&fake.sock, &link).unwrap();
    assert!(
        matches!(
            check_socket_file(&link, current_uid()),
            Err(Error::Insecure(_))
        ),
        "symlink"
    );
    let file = fake.dir.path().join("f");
    std::fs::write(&file, "x").unwrap();
    chmod(&file, 0o600);
    assert!(
        matches!(
            check_socket_file(&file, current_uid()),
            Err(Error::Insecure(_))
        ),
        "regular file"
    );
    assert!(matches!(
        check_socket_file(&fake.dir.path().join("nope"), current_uid()),
        Err(Error::Io(_))
    ));
}

#[tokio::test]
async fn refuses_a_socket_owned_by_someone_else() {
    let fake = Fake::bind();
    let other = current_uid() + 1;
    assert!(
        matches!(check_socket_file(&fake.sock, other), Err(Error::Insecure(m)) if m.contains("owner"))
    );
}

#[tokio::test]
async fn refuses_a_symlinked_directory() {
    let fake = Fake::bind();
    let outer = TempDir::new();
    let dir_link = outer.path().join("d");
    symlink(fake.dir.path(), &dir_link).unwrap();
    assert!(matches!(
        check_socket_file(&dir_link.join("s-fake.sock"), current_uid()),
        Err(Error::Insecure(_))
    ));
}

#[tokio::test]
async fn peer_cred_accepts_our_uid_and_refuses_any_other() {
    let dir = TempDir::new();
    let sock = dir.path().join("p.sock");
    let listener = StdListener::bind(&sock).unwrap();
    let accept = std::thread::spawn(move || listener.accept().map(|(s, _)| s));
    let stream = UnixStream::connect(&sock).await.unwrap();
    let _server_side = accept.join().unwrap().unwrap();
    check_peer(&stream, current_uid()).expect("same uid");
    assert!(matches!(
        check_peer(&stream, current_uid() + 1),
        Err(Error::PeerMismatch { .. })
    ));
}

#[tokio::test]
async fn connect_refuses_an_insecure_socket_before_connecting() {
    let fake = Fake::bind();
    chmod(&fake.sock, 0o666);
    let result = Client::connect(&fake.sock, Config::default()).await;
    assert!(matches!(result, Err(Error::Insecure(_))), "{result:?}");
}

#[tokio::test]
async fn connect_refuses_when_the_expected_identity_is_not_the_socket_owner() {
    let fake = Fake::bind();
    let config = Config {
        expected_uid: current_uid() + 1,
        ..Config::default()
    };
    let result = Client::connect(&fake.sock, config).await;
    assert!(matches!(result, Err(Error::Insecure(_))), "{result:?}");
}

#[tokio::test]
async fn refuses_a_secret_file_whose_full_mode_is_not_exactly_0600() {
    let dir = TempDir::new();
    let path = dir.path().join("s-x.secret");
    std::fs::write(&path, [0u8; 32]).unwrap();
    // the permission bits are 0600, but the setuid bit makes the full mode 04600: refused
    chmod(&path, 0o4600);
    assert!(
        matches!(
            read_secret(&dir.path().join("s-x.sock"), current_uid()),
            Err(Error::Secret(m)) if m.contains("mode")
        ),
        "a user-owned 32-byte 04600 secret is refused"
    );
    chmod(&path, 0o600);
    read_secret(&dir.path().join("s-x.sock"), current_uid())
        .expect("the exactly-0600 32-byte secret is accepted");
}

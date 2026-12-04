//! Behaviour of the token issuer through its public API (library, HTTP JWKS endpoint, CLI).
use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    time::SystemTime,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{
    AUDIENCE, DEFAULT_TTL_SECS, Issuer, IssuerError, KeyStore, MAX_TTL_SECS, MintRequest,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde_json::{Value, json};

const ISSUER_URL: &str = "https://auth.example.test";
const HOST_ID: &str = "GutExPD1wgwE4-X9";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn req(org: Option<&str>) -> MintRequest {
    MintRequest {
        sub: "user-1".into(),
        prof: "profile-1".into(),
        org: org.map(Into::into),
        relay_host_id: HOST_ID.into(),
    }
}

fn store() -> (tempfile::TempDir, KeyStore) {
    let dir = tempfile::tempdir().unwrap();
    let ks = KeyStore::new(dir.path().join("keys").join("issuer-keys.json"));
    (dir, ks)
}

fn part(token: &str, i: usize) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(i).unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// Verifies signature, iss and aud against the published JWKS with an independent library.
fn verify(
    token: &str,
    jwks: &Value,
    validate_exp: bool,
) -> Result<Value, jsonwebtoken::errors::Error> {
    let set: JwkSet = serde_json::from_value(jwks.clone()).unwrap();
    let kid = jsonwebtoken::decode_header(token)?.kid.unwrap();
    let jwk = set
        .find(&kid)
        .ok_or(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat)?;
    let mut v = Validation::new(Algorithm::ES256);
    v.set_audience(&[AUDIENCE]);
    v.set_issuer(&[ISSUER_URL]);
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    v.validate_exp = validate_exp;
    jsonwebtoken::decode::<Value>(token, &DecodingKey::from_jwk(jwk)?, &v).map(|d| d.claims)
}

#[test]
fn header_and_claims_are_exactly_what_the_relay_verifier_reads() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let issuer = ks.load().unwrap();
    let kid = issuer.active_kid(1_000).unwrap();

    let t = issuer.mint(&req(None), DEFAULT_TTL_SECS, 1_000).unwrap();
    assert_eq!(part(&t, 0), json!({ "alg": "ES256", "kid": kid }));
    assert_eq!(
        part(&t, 1),
        json!({
            "iss": ISSUER_URL, "aud": "orca-relay", "sub": "user-1", "prof": "profile-1",
            "relayHostId": HOST_ID, "purpose": "host-control", "iat": 1_000, "exp": 1_300
        })
    );

    let t = issuer.mint(&req(Some("org-1")), 60, 1_000).unwrap();
    assert_eq!(part(&t, 1)["org"], "org-1");
    assert_eq!(part(&t, 1)["exp"], 1_060);
}

#[test]
fn minted_token_verifies_against_the_published_jwks_and_expires() {
    let (_d, ks) = store();
    let now = unix_now();
    ks.generate(ISSUER_URL, now - 7_200).unwrap();
    let issuer = ks.load().unwrap();
    let jwks = issuer.jwks(now);

    let t = issuer.mint(&req(None), DEFAULT_TTL_SECS, now).unwrap();
    assert_eq!(verify(&t, &jwks, true).unwrap()["relayHostId"], HOST_ID);

    let old = issuer.mint(&req(None), 1, now - 3_600).unwrap();
    assert!(
        verify(&old, &jwks, true).is_err(),
        "expired token must not verify"
    );

    let mut forged: Vec<_> = t.split('.').map(str::to_owned).collect();
    forged[1] = URL_SAFE_NO_PAD.encode(br#"{"iss":"x"}"#);
    assert!(verify(&forged.join("."), &jwks, false).is_err());
}

#[test]
fn jwks_publishes_only_public_ec_p256_signing_keys() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let issuer = ks.load().unwrap();
    let jwks = issuer.jwks(1_000);
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let k = keys[0].as_object().unwrap();
    let mut names: Vec<_> = k.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
    assert_eq!(
        (
            k["kty"].as_str(),
            k["crv"].as_str(),
            k["alg"].as_str(),
            k["use"].as_str()
        ),
        (Some("EC"), Some("P-256"), Some("ES256"), Some("sig"))
    );
    assert_eq!(k["kid"], issuer.active_kid(1_000).unwrap());
}

#[test]
fn rotation_keeps_old_tokens_valid_until_the_old_key_retires() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let old_kid = ks.load().unwrap().active_kid(1_000).unwrap();
    let old_token = ks
        .load()
        .unwrap()
        .mint(&req(None), MAX_TTL_SECS, 1_000)
        .unwrap();

    let rot = ks.rotate(1_100, 600).unwrap();
    assert_eq!(rot.active_from, 1_700);
    assert_ne!(rot.kid, old_kid);
    let issuer = ks.load().unwrap();

    // Published immediately so the relay can cache it, but not used for signing yet.
    let kids = |now| -> Vec<String> {
        issuer.jwks(now)["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(kids(1_100).contains(&rot.kid) && kids(1_100).contains(&old_kid));
    assert_eq!(issuer.active_kid(1_699).unwrap(), old_kid);
    assert_eq!(
        part(&issuer.mint(&req(None), 300, 1_699).unwrap(), 0)["kid"],
        old_kid.as_str()
    );

    // After activation new tokens carry the new kid and the old token still verifies.
    assert_eq!(issuer.active_kid(1_700).unwrap(), rot.kid);
    let new_token = issuer.mint(&req(None), 300, 1_700).unwrap();
    assert_eq!(part(&new_token, 0)["kid"], rot.kid.as_str());
    let jwks = issuer.jwks(1_700 + MAX_TTL_SECS);
    verify(&old_token, &jwks, false).expect("old token still verifies");
    verify(&new_token, &jwks, false).expect("new token verifies");

    // Far later the retired key is gone from the JWKS.
    let later = issuer.jwks(1_700 + 24 * 3_600);
    assert_eq!(later["keys"].as_array().unwrap().len(), 1);
    assert!(verify(&old_token, &later, false).is_err());
    verify(&new_token, &later, false).unwrap();

    // Persisted: a fresh load sees the same state.
    assert_eq!(ks.load().unwrap().active_kid(1_700).unwrap(), rot.kid);
}

#[test]
fn rotation_prunes_keys_that_already_retired() {
    let (_d, ks) = store();
    let first = ks.generate(ISSUER_URL, 0).unwrap();
    let r1 = ks.rotate(10, 0).unwrap();
    let r2 = ks.rotate(1_000_000, 0).unwrap();
    let jwks = ks.load().unwrap().jwks(1_000_000);
    let kids: Vec<_> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    // The first key retired long ago and is gone; r1 is still in its retirement window.
    assert_eq!(kids, [r1.kid.as_str(), r2.kid.as_str()]);
    assert!(!kids.contains(&first.as_str()));
}

#[test]
fn an_immediate_rotation_supersedes_a_still_pending_one() {
    let (_d, ks) = store();
    let first = ks.generate(ISSUER_URL, 0).unwrap();
    let pending = ks.rotate(1_100, 900).unwrap(); // would sign from 2_000
    let urgent = ks.rotate(1_200, 0).unwrap(); // signs from 1_200
    let issuer = ks.load().unwrap();
    // The newest rotation keeps signing; the pending key never takes signing back.
    for now in [1_200, 2_000, 2_459, 2_460, 5_000] {
        assert_eq!(issuer.active_kid(now).unwrap(), urgent.kid, "at {now}");
    }
    // The pending key never signed anything, so it is dropped rather than published.
    let kids = |now| -> Vec<String> {
        issuer.jwks(now)["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(!kids(1_200).contains(&pending.kid));
    assert!(!kids(2_000).contains(&pending.kid));
    // The key that was signing until now stays published for its tokens' lifetime.
    assert!(kids(1_200 + MAX_TTL_SECS).contains(&first));
}

/// The signing key must stay published until every token it can sign has expired, and some key
/// must be able to sign at every moment, even when a later rotation replaces a pending one.
fn assert_continuous_and_covered(ks: &KeyStore, from: u64, until: u64) {
    let issuer = ks.load().unwrap();
    for now in from..until {
        let kid = issuer
            .active_kid(now)
            .unwrap_or_else(|_| panic!("no signing key at {now}"));
        let published = issuer.jwks(now + MAX_TTL_SECS)["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == kid.as_str());
        assert!(
            published,
            "key signing at {now} left the JWKS before its tokens expired"
        );
    }
}

#[test]
fn a_later_rotation_replacing_a_pending_one_keeps_the_signing_key_published() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 0).unwrap();
    ks.rotate(0, 900).unwrap(); // pending from 900
    let later = ks.rotate(800, 900).unwrap(); // replaces it, from 1_700
    assert_continuous_and_covered(&ks, 800, 3_000);
    assert_eq!(ks.load().unwrap().active_kid(1_700).unwrap(), later.kid);
}

#[test]
fn a_much_later_rotation_leaves_no_window_without_a_signing_key() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 0).unwrap();
    ks.rotate(0, 900).unwrap();
    let later = ks.rotate(10, 3_600).unwrap(); // from 3_610
    assert_continuous_and_covered(&ks, 10, 5_000);
    assert_eq!(ks.load().unwrap().active_kid(3_610).unwrap(), later.kid);
}

#[test]
fn wrong_purpose_token_is_possible_only_through_the_test_helper_and_is_otherwise_valid() {
    let (_d, ks) = store();
    let now = unix_now();
    ks.generate(ISSUER_URL, now).unwrap();
    let issuer = ks.load().unwrap();
    let t = issuer
        .mint_with_purpose(&req(None), "wrong-purpose", 300, now)
        .unwrap();
    let claims = verify(&t, &issuer.jwks(now), true).expect("signed by a published key");
    assert_eq!(claims["purpose"], "wrong-purpose");
    assert_eq!(claims["aud"], "orca-relay");
}

#[test]
fn mint_rejects_bad_ttl_and_empty_identity() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let issuer = ks.load().unwrap();
    assert!(matches!(
        issuer.mint(&req(None), 0, 1_000),
        Err(IssuerError::InvalidRequest(_))
    ));
    assert!(matches!(
        issuer.mint(&req(None), MAX_TTL_SECS + 1, 1_000),
        Err(IssuerError::InvalidRequest(_))
    ));
    for bad in [
        MintRequest {
            sub: String::new(),
            ..req(None)
        },
        MintRequest {
            prof: String::new(),
            ..req(None)
        },
        MintRequest {
            relay_host_id: String::new(),
            ..req(None)
        },
        MintRequest {
            org: Some(String::new()),
            ..req(None)
        },
    ] {
        assert!(matches!(
            issuer.mint(&bad, 300, 1_000),
            Err(IssuerError::InvalidRequest(_))
        ));
    }
}

#[test]
fn key_file_is_0600_and_loading_refuses_loose_permissions_symlinks_and_overwrite() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(ks.path()), 0o600);
    assert_eq!(mode(ks.path().parent().unwrap()), 0o700);

    // keygen never overwrites existing key material.
    assert!(matches!(
        ks.generate(ISSUER_URL, 1_000),
        Err(IssuerError::AlreadyExists(_))
    ));

    ks.rotate(1_000, 0).unwrap();
    assert_eq!(mode(ks.path()), 0o600, "rotation keeps the file private");

    for loose in [0o640, 0o604, 0o660, 0o644] {
        std::fs::set_permissions(ks.path(), std::fs::Permissions::from_mode(loose)).unwrap();
        assert!(
            matches!(ks.load(), Err(IssuerError::InsecurePermissions { .. })),
            "{loose:o}"
        );
        assert!(matches!(
            ks.rotate(1_000, 0),
            Err(IssuerError::InsecurePermissions { .. })
        ));
    }
    std::fs::set_permissions(ks.path(), std::fs::Permissions::from_mode(0o400)).unwrap();
    ks.load().expect("owner-only read is fine");
    std::fs::set_permissions(ks.path(), std::fs::Permissions::from_mode(0o600)).unwrap();

    let link = ks.path().with_file_name("link.json");
    std::os::unix::fs::symlink(ks.path(), &link).unwrap();
    assert!(
        KeyStore::new(link).load().is_err(),
        "symlinked key file is refused"
    );
}

#[test]
fn debug_output_never_contains_key_material() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let raw: Value = serde_json::from_slice(&std::fs::read(ks.path()).unwrap()).unwrap();
    let secret = raw["keys"][0]["secret"].as_str().unwrap().to_owned();
    assert!(!secret.is_empty());
    let issuer: Issuer = ks.load().unwrap();
    assert!(!format!("{issuer:?}").contains(&secret));
}

#[tokio::test]
async fn http_endpoint_serves_the_current_jwks_and_follows_rotation() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, unix_now()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(gentle_remote_issuer::serve(
        listener,
        ks.path().to_path_buf(),
        async {
            let _ = stop_rx.await;
        },
    ));

    let url = format!("http://{addr}/jwks.json");
    let res = reqwest::get(&url).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/json");
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["keys"].as_array().unwrap().len(), 1);
    assert!(
        body["keys"][0].get("d").is_none(),
        "private scalar must never be served"
    );

    ks.rotate(unix_now(), 0).unwrap();
    let body: Value = reqwest::get(&url).await.unwrap().json().await.unwrap();
    assert_eq!(body["keys"].as_array().unwrap().len(), 2);

    assert_eq!(
        reqwest::get(format!("http://{addr}/other"))
            .await
            .unwrap()
            .status(),
        404
    );

    // A broken key file is an opaque 500, not a leak of the cause.
    std::fs::set_permissions(ks.path(), std::fs::Permissions::from_mode(0o666)).unwrap();
    let res = reqwest::get(&url).await.unwrap();
    assert_eq!(res.status(), 500);
    assert_eq!(res.text().await.unwrap(), "");

    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}

fn cli(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote-issuer"))
        .env_remove("GENTLE_REMOTE_ISSUER_KEY_FILE")
        .arg("--key-file")
        .arg(dir.join("k").join("keys.json"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn cli_keygen_mint_rotate_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let key_file: PathBuf = dir.path().join("k").join("keys.json");

    let out = cli(dir.path(), &["keygen", "--issuer", ISSUER_URL]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(key_file.exists());
    assert!(
        !cli(dir.path(), &["keygen", "--issuer", ISSUER_URL])
            .status
            .success(),
        "no overwrite"
    );

    let out = cli(
        dir.path(),
        &[
            "mint",
            "--sub",
            "u",
            "--prof",
            "p",
            "--host-id",
            HOST_ID,
            "--ttl",
            "120",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let token = String::from_utf8(out.stdout).unwrap();
    let token = token.trim_end();
    assert_eq!(token.matches('.').count(), 2, "stdout is exactly the JWT");
    let c = part(token, 1);
    assert_eq!(c["exp"].as_u64().unwrap() - c["iat"].as_u64().unwrap(), 120);

    let out = cli(dir.path(), &["rotate", "--activate-delay-secs", "0"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let jwks = KeyStore::new(key_file).load().unwrap().jwks(unix_now());
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
    verify(token, &jwks, true).expect("token minted before rotation still verifies");

    // Failures: non-zero exit, nothing on stdout, no key material on stderr.
    let out = cli(
        dir.path(),
        &[
            "mint",
            "--sub",
            "u",
            "--prof",
            "p",
            "--host-id",
            HOST_ID,
            "--ttl",
            "99999",
        ],
    );
    assert!(!out.status.success() && out.stdout.is_empty());
}

// ---- hardening (host-foundation L6) ----

fn lock_path(ks: &KeyStore) -> PathBuf {
    let mut name = ks.path().file_name().unwrap().to_os_string();
    name.push(".lock");
    ks.path().with_file_name(name)
}

fn hold_lock(ks: &KeyStore) -> std::fs::File {
    std::fs::create_dir_all(ks.path().parent().unwrap()).unwrap();
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(ks))
        .unwrap();
    rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).unwrap();
    f
}

#[test]
fn rotation_refuses_when_the_clock_is_behind_the_key_file_and_changes_nothing() {
    let (_d, ks) = store();
    let kid = ks.generate(ISSUER_URL, 10_000).unwrap();
    let before = std::fs::read(ks.path()).unwrap();
    // The clock stepped back: the only signing key looks like it is still in the future.
    for delay in [0, 900] {
        let err = ks.rotate(5_000, delay).unwrap_err();
        assert!(
            matches!(
                err,
                IssuerError::ClockBehindKeyFile {
                    now: 5_000,
                    key_valid_from: 10_000
                }
            ),
            "{err}"
        );
        assert!(err.to_string().contains("clock"), "{err}");
    }
    assert_eq!(
        std::fs::read(ks.path()).unwrap(),
        before,
        "the key file is untouched"
    );
    assert_eq!(ks.load().unwrap().active_kid(10_000).unwrap(), kid);
    // With the clock right again the same rotation works.
    ks.rotate(10_000, 0).unwrap();
}

#[test]
fn a_clock_step_back_after_a_normal_rotation_never_drops_the_signing_key() {
    let (_d, ks) = store();
    let first = ks.generate(ISSUER_URL, 0).unwrap();
    let second = ks.rotate(1_000, 0).unwrap(); // signs from 1_000, first retires at 2_260
    // The clock is stepped back to 500: first is still the signing key by that clock.
    let third = ks.rotate(500, 0).unwrap();
    let issuer = ks.load().unwrap();
    assert_eq!(issuer.active_kid(500).unwrap(), third.kid);
    let kids: Vec<String> = issuer.jwks(500)["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        kids.contains(&first),
        "the key that signed before stays published"
    );
    assert!(
        !kids.contains(&second.kid),
        "only a key that never signed by this clock is dropped"
    );
}

#[test]
fn concurrent_commands_serialise_on_an_advisory_lock() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let held = hold_lock(&ks);
    let before = std::fs::read(ks.path()).unwrap();
    let impatient =
        KeyStore::new(ks.path()).with_lock_timeout(std::time::Duration::from_millis(100));
    assert!(matches!(
        impatient.rotate(1_000, 0),
        Err(IssuerError::LockBusy(_))
    ));
    assert_eq!(std::fs::read(ks.path()).unwrap(), before);
    let fresh = KeyStore::new(ks.path().with_file_name("other.json"))
        .with_lock_timeout(std::time::Duration::from_millis(100));
    let _other = hold_lock(&fresh);
    assert!(matches!(
        fresh.generate(ISSUER_URL, 1_000),
        Err(IssuerError::LockBusy(_))
    ));
    assert!(!fresh.path().exists(), "a refused keygen creates nothing");
    drop(held);
    impatient.rotate(1_000, 0).expect("the lock was released");
}

#[test]
fn parallel_rotations_all_land_and_the_file_stays_valid() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    // All at the same instant: a rotation at an earlier time would, by design, drop keys
    // that are pending by its clock, which is not what this test is about.
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let ks = ks.clone();
            std::thread::spawn(move || ks.rotate(1_000, 0).unwrap().kid)
        })
        .collect();
    let kids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let jwks = ks.load().unwrap().jwks(1_100);
    let published: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    for kid in &kids {
        assert!(published.contains(&kid.as_str()), "a rotation was lost");
    }
    assert_eq!(published.len(), 9, "the original key plus eight rotations");
}

#[test]
fn keygen_and_rotate_leave_no_temp_files_and_keygen_never_replaces_a_key() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, 1_000).unwrap();
    let before = std::fs::read(ks.path()).unwrap();
    assert!(matches!(
        ks.generate(ISSUER_URL, 2_000),
        Err(IssuerError::AlreadyExists(_))
    ));
    assert_eq!(std::fs::read(ks.path()).unwrap(), before);
    ks.rotate(1_000, 0).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(ks.path().parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["issuer-keys.json", "issuer-keys.json.lock"]);
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&lock_path(&ks)), 0o600);
}

#[tokio::test]
async fn the_public_jwks_is_cached_on_the_key_file_identity_and_follows_any_change() {
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, unix_now()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(gentle_remote_issuer::serve(
        listener,
        ks.path().to_path_buf(),
        async {
            let _ = stop_rx.await;
        },
    ));
    let url = format!("http://{addr}/jwks.json");
    let first = reqwest::get(&url).await.unwrap().text().await.unwrap();

    // Same file identity (inode, size, mtime): the parsed public keys are reused, so a request
    // does not re-read the file. Proven by overwriting the content in place and restoring the mtime.
    let mtime = std::fs::metadata(ks.path()).unwrap().modified().unwrap();
    let len = std::fs::metadata(ks.path()).unwrap().len();
    let garbage = std::fs::OpenOptions::new()
        .write(true)
        .open(ks.path())
        .unwrap();
    std::io::Write::write_all(&mut &garbage, &vec![b'x'; len as usize]).unwrap();
    garbage.set_modified(mtime).unwrap();
    let cached = reqwest::get(&url).await.unwrap();
    assert_eq!(cached.status(), 200);
    assert_eq!(cached.text().await.unwrap(), first);

    // A different size or mtime is re-read (and the unreadable content is an opaque 500).
    garbage
        .set_modified(mtime + std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(reqwest::get(&url).await.unwrap().status(), 500);

    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// Starts `serve` on an ephemeral port; returns the child and the URL it announced on stderr.
fn spawn_serve(dir: &std::path::Path) -> (std::process::Child, String, std::process::ChildStderr) {
    use std::io::BufRead;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote-issuer"))
        .env_remove("GENTLE_REMOTE_ISSUER_KEY_FILE")
        .arg("--key-file")
        .arg(dir.join("k").join("keys.json"))
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    let url = line
        .trim()
        .strip_prefix("serving JWKS on ")
        .unwrap_or_else(|| panic!("unexpected first line {line:?}"))
        .to_owned();
    (child, url, stderr.into_inner())
}

#[tokio::test]
async fn serve_logs_why_a_jwks_request_failed_without_key_material_and_stops_cleanly_on_sigterm() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    assert!(
        cli(dir.path(), &["keygen", "--issuer", ISSUER_URL])
            .status
            .success()
    );
    let key_file = dir.path().join("k").join("keys.json");
    let secret = {
        let raw: Value = serde_json::from_slice(&std::fs::read(&key_file).unwrap()).unwrap();
        raw["keys"][0]["secret"].as_str().unwrap().to_owned()
    };
    let (mut child, url, mut stderr) = spawn_serve(dir.path());
    assert!(
        !url.ends_with(":0/jwks.json"),
        "the announced address is the bound port: {url}"
    );
    assert_eq!(reqwest::get(&url).await.unwrap().status(), 200);

    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let res = reqwest::get(&url).await.unwrap();
    assert_eq!(res.status(), 500);
    assert_eq!(
        res.text().await.unwrap(),
        "",
        "the response never carries the cause"
    );

    let term = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "SIGTERM is a graceful stop, got {status:?}"
    );
    let mut log = String::new();
    stderr.read_to_string(&mut log).unwrap();
    assert!(log.contains("jwks request failed"), "{log}");
    assert!(log.contains("owner-only"), "the cause is logged: {log}");
    assert!(!log.contains(&secret), "no key material in the log");
}

// ---- review follow-ups (host-foundation L8) ----

#[test]
fn a_directory_fsync_failure_after_publishing_does_not_fail_the_command() {
    let (_d, ks) = store();
    let ks = ks.with_failing_dir_sync();
    let kid = ks
        .generate(ISSUER_URL, 1_000)
        .expect("keygen published the key, so it succeeds");
    assert_eq!(ks.load().unwrap().active_kid(1_000).unwrap(), kid);
    let rotation = ks
        .rotate(1_000, 0)
        .expect("rotate published the key, so it succeeds");
    assert_eq!(
        ks.load().unwrap().active_kid(1_000).unwrap(),
        rotation.kid,
        "the rotated key is the one on disk"
    );
}

#[test]
fn an_enormous_lock_timeout_does_not_overflow() {
    let (_d, ks) = store();
    let ks = ks.with_lock_timeout(std::time::Duration::MAX);
    ks.generate(ISSUER_URL, 1_000).expect("no panic, lock free");
    ks.rotate(1_000, 0).expect("no panic, lock free");
}

#[test]
fn the_lock_file_must_be_a_regular_file() {
    let (_d, ks) = store();
    std::fs::create_dir_all(ks.path().parent().unwrap()).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(lock_path(&ks))
        .status()
        .unwrap();
    assert!(status.success());
    // A reader makes opening the FIFO for writing succeed; the type check must still refuse it.
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(lock_path(&ks))
        .unwrap();
    assert!(matches!(
        ks.generate(ISSUER_URL, 1_000),
        Err(IssuerError::NotRegularFile(_))
    ));
    assert!(!ks.path().exists(), "a refused keygen creates nothing");
}

#[test]
fn a_lock_file_nobody_reads_does_not_hang_the_command() {
    let (_d, ks) = store();
    std::fs::create_dir_all(ks.path().parent().unwrap()).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(lock_path(&ks))
            .status()
            .unwrap()
            .success()
    );
    assert!(ks.generate(ISSUER_URL, 1_000).is_err());
}

#[tokio::test]
async fn graceful_shutdown_drains_for_a_bounded_time_then_stops_with_a_stuck_connection() {
    use std::io::Write;
    let (_d, ks) = store();
    ks.generate(ISSUER_URL, unix_now()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(gentle_remote_issuer::serve_with_drain(
        listener,
        ks.path().to_path_buf(),
        async {
            let _ = stop_rx.await;
        },
        std::time::Duration::from_millis(300),
    ));
    // A client that never finishes its request keeps a plain graceful shutdown waiting forever.
    let mut stuck = std::net::TcpStream::connect(addr).unwrap();
    stuck
        .write_all(b"GET /jwks.json HTTP/1.1\r\nHost: x\r\n")
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    stop_tx.send(()).unwrap();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    assert!(
        matches!(outcome, Ok(Ok(Ok(())))),
        "serve returned within the drain cap: {outcome:?}"
    );
}

//! The revocation fetch: the pure body reader (status, size cap, total deadline, parse) and the
//! HTTP request against a local plain-HTTP server. No test sleeps and none touches the network.

use std::cell::Cell;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::time::Instant;

use super::*;
use crate::revocation::{MAX_BODY, read_status_body};

const DOC: &str = r#"{"entries":{"ab":{"status":"REVOKED"}}}"#;

fn never() -> bool {
    false
}

/// A valid status document of exactly `len` bytes (trailing JSON whitespace pads it).
fn padded(len: u64) -> Vec<u8> {
    let mut v = DOC.as_bytes().to_vec();
    v.resize(usize::try_from(len).unwrap(), b' ');
    v
}

fn class(r: Result<RevocationList, String>) -> String {
    r.expect_err("must fail")
}

/// A reader that must never be read.
struct Unread;
impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("the body of a rejected status must not be read");
    }
}

#[test]
fn non_success_status_is_rejected_without_reading_the_body() {
    for status in [100, 199, 300, 301, 302, 304, 400, 404, 429, 500, 503] {
        let err = class(read_status_body(status, Unread, never));
        assert!(err.starts_with("http-status:"), "{status}: {err}");
        assert!(err.contains(&status.to_string()), "{status}: {err}");
    }
    for status in [200, 201, 299] {
        assert!(read_status_body(status, Cursor::new(DOC), never).is_ok());
    }
}

#[test]
fn a_valid_document_is_parsed() {
    let l = read_status_body(200, Cursor::new(DOC), never).unwrap();
    assert!(l.is_listed(&[0xab]));
    assert!(!l.is_listed(&[0xac]));
}

#[test]
fn the_body_cap_is_exact() {
    // Exactly MAX_BODY bytes: accepted and parsed.
    let at_cap = padded(MAX_BODY);
    assert_eq!(at_cap.len() as u64, MAX_BODY);
    let l = read_status_body(200, Cursor::new(at_cap), never).unwrap();
    assert!(l.is_listed(&[0xab]));
    // One byte more: rejected before parsing (the document itself is still valid JSON).
    let over = padded(MAX_BODY + 1);
    let err = class(read_status_body(200, Cursor::new(over), never));
    assert!(err.starts_with("too-large:"), "{err}");
    // A body that never ends is cut off at the cap, not read to the end.
    struct Endless(u64);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            assert!(self.0 <= MAX_BODY + 2 * 16 * 1024, "read far past the cap");
            buf.fill(b' ');
            Ok(buf.len())
        }
    }
    let err = class(read_status_body(200, Endless(0), never));
    assert!(err.starts_with("too-large:"), "{err}");
}

#[test]
fn truncated_empty_and_garbage_bodies_are_parse_errors() {
    for body in [&DOC[..20], "", "not json", "{}", r#"{"entries":{}}x"#] {
        let err = class(read_status_body(200, Cursor::new(body), never));
        assert!(err.starts_with("parse:"), "{body:?}: {err}");
    }
}

/// Hands out one byte per read and counts the reads: a clock that only the reader moves.
struct Slow<'a> {
    data: Cursor<&'static str>,
    reads: &'a Cell<u32>,
}
impl Read for Slow<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        self.data.read(&mut buf[..1])
    }
}

#[test]
fn a_slow_body_hits_the_total_deadline() {
    let reads = Cell::new(0);
    let slow = Slow {
        data: Cursor::new(DOC),
        reads: &reads,
    };
    // The deadline passes after five reads; the document needs 39 more.
    let err = class(read_status_body(200, slow, || reads.get() >= 5));
    assert!(err.starts_with("deadline:"), "{err}");
    assert_eq!(reads.get(), 5, "no read after the deadline");
    // A deadline that has already passed stops before the first read.
    let err = class(read_status_body(200, Unread, || true));
    assert!(err.starts_with("deadline:"), "{err}");
}

#[test]
fn a_body_read_one_byte_at_a_time_within_the_deadline_is_accepted() {
    let reads = Cell::new(0);
    let slow = Slow {
        data: Cursor::new(DOC),
        reads: &reads,
    };
    let l = read_status_body(200, slow, || reads.get() >= 1000).unwrap();
    assert!(l.is_listed(&[0xab]));
}

#[test]
fn read_errors_are_transport_failures_and_interrupts_are_retried() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("connection reset"))
        }
    }
    let err = class(read_status_body(200, Broken, never));
    assert!(err.starts_with("transport:"), "{err}");

    struct Interrupted<'a>(Cursor<&'static str>, &'a Cell<bool>);
    impl Read for Interrupted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.1.replace(true) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.0.read(buf)
        }
    }
    let flag = Cell::new(false);
    assert!(read_status_body(200, Interrupted(Cursor::new(DOC), &flag), never).is_ok());
}

/// Serve one canned response on a local port; returns the URL.
fn serve(response: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = s.write_all(&response);
        }
    });
    format!("http://127.0.0.1:{port}/attestation/status")
}

fn http(status_line: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status_line}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn the_http_request_returns_the_parsed_list() {
    let src = HttpRevocationSource::for_test(serve(http("200 OK", "", DOC)), false);
    let l = src.fetch().unwrap();
    assert!(l.is_listed(&[0xab]));
}

#[test]
fn the_http_request_classifies_failures() {
    let not_found = HttpRevocationSource::for_test(serve(http("404 Not Found", "", "")), false);
    let err = class(not_found.fetch());
    assert!(
        err.starts_with("http-status:") && err.contains("404"),
        "{err}"
    );

    // A redirect is not followed.
    let redirect = HttpRevocationSource::for_test(
        serve(http("302 Found", "Location: http://127.0.0.1:1/\r\n", "")),
        false,
    );
    let err = class(redirect.fetch());
    assert!(
        err.starts_with("http-status:") && err.contains("302"),
        "{err}"
    );

    let garbage = HttpRevocationSource::for_test(serve(http("200 OK", "", "{")), false);
    assert!(class(garbage.fetch()).starts_with("parse:"));

    // No refused-port case: a released ephemeral port can be re-bound by another process before
    // the request, so it is not deterministic. The https-only refusal below is.

    // Plain HTTP is refused by the production setting, before any connection is made.
    let plain = HttpRevocationSource::for_test("http://127.0.0.1:1/".into(), true);
    assert!(class(plain.fetch()).starts_with("transport:"));
}

#[test]
fn the_production_source_targets_google_over_https_only() {
    let src = HttpRevocationSource::new().unwrap();
    assert_eq!(src.url(), REVOCATION_URL);
    assert!(src.https_only());
    assert!(REVOCATION_URL.starts_with("https://"));
}

/// A server that accepts the connection and never answers (the sockets are kept open).
fn stalled() -> (
    String,
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let h = std::thread::spawn(move || {
        let mut held = Vec::new();
        if let Ok((s, _)) = listener.accept() {
            held.push(s);
        }
        let _ = stopped.recv();
    });
    (format!("http://127.0.0.1:{port}/"), h, stop)
}

#[test]
fn a_server_that_never_answers_ends_in_a_deadline_error_within_the_budget() {
    let budget = Duration::from_millis(300);
    let (url, server, stop) = stalled();
    let src = HttpRevocationSource::for_test_with_budget(url, false, budget);
    let t = Instant::now();
    let err = class(src.fetch());
    let took = t.elapsed();
    assert!(err.starts_with("deadline:"), "{err}");
    assert!(took >= budget, "returned early: {took:?}");
    assert!(took < budget + Duration::from_millis(700), "{took:?}");
    stop.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn reqwest_timeouts_are_deadline_errors_not_transport() {
    // The client timeout is the budget too, so a stalled server makes the client time out on its
    // own as well; whichever fires first, the class is `deadline:`.
    let (url, server, stop) = stalled();
    let src = HttpRevocationSource::for_test_with_budget(url, false, Duration::from_millis(200));
    let err = class(src.fetch());
    assert!(err.starts_with("deadline:"), "{err}");
    assert!(!err.starts_with("transport:"), "{err}");
    stop.send(()).unwrap();
    server.join().unwrap();
}

/// Run `f` on a thread and give it `limit` to finish, so a hang fails the test instead of
/// hanging the suite. A thread that never finishes is left behind (the test has failed then).
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit)
        .unwrap_or_else(|_| panic!("still running after {limit:?}"))
}

#[test]
fn the_caller_returns_at_the_budget_when_the_worker_never_finishes() {
    use std::sync::mpsc::channel;
    use std::sync::{Arc, Mutex};
    let budget = Duration::from_millis(200);
    // A worker blocked on a channel nobody sends to (the sender is kept alive by the test).
    let (keep_open, never_sent) = channel::<()>();
    let never_sent = Arc::new(Mutex::new(never_sent));
    let src = HttpRevocationSource::for_test_with_exchange(
        budget,
        Arc::new(move |_, _| {
            let _ = never_sent.lock().unwrap().recv();
            Err("transport: unblocked".into())
        }),
    );
    let t = Instant::now();
    let result = within(Duration::from_secs(5), move || src.fetch());
    let took = t.elapsed();
    let err = class(result);
    assert!(err.starts_with("deadline:"), "{err}");
    assert!(took >= budget, "returned early: {took:?}");
    assert!(took < budget + Duration::from_millis(500), "{took:?}");
    drop(keep_open);
}

#[test]
fn the_exchange_result_and_a_worker_panic_are_passed_through() {
    let ok = HttpRevocationSource::for_test_with_exchange(
        Duration::from_secs(5),
        Arc::new(|_, _| RevocationList::parse(DOC.as_bytes())),
    );
    assert!(ok.fetch().unwrap().is_listed(&[0xab]));
    let bad = HttpRevocationSource::for_test_with_exchange(
        Duration::from_secs(5),
        Arc::new(|_, _| Err("parse: x".into())),
    );
    assert_eq!(class(bad.fetch()), "parse: x");
    let panics = HttpRevocationSource::for_test_with_exchange(
        Duration::from_secs(5),
        Arc::new(|_, _| panic!("worker")),
    );
    assert!(class(panics.fetch()).starts_with("transport:"));
}

/// `http_fetch` called directly has no caller-side wait, so only the client's own timeout
/// can end it against a server that never answers: a client built without the budget as its
/// total timeout hangs here. The send path classes the timeout `deadline:`.
#[test]
fn the_client_timeout_is_the_budget_and_a_send_timeout_is_a_deadline() {
    let budget = Duration::from_millis(200);
    let (url, server, stop) = stalled();
    let t = Instant::now();
    let r = within(Duration::from_secs(5), move || {
        crate::revocation::http_fetch(&url, false, Instant::now(), budget)
    });
    let took = t.elapsed();
    let err = class(r);
    assert!(err.starts_with("deadline:"), "{err}");
    assert!(err.contains("request timed out"), "{err}");
    assert!(took >= budget, "{took:?}");
    assert!(took < budget + Duration::from_millis(1500), "{took:?}");
    stop.send(()).unwrap();
    server.join().unwrap();
}

/// A response that promises a body, sends part of it and stalls: the body-read path.
#[test]
fn a_body_that_stalls_midway_is_a_deadline_not_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{\"entr");
            let _ = stopped.recv();
        }
    });
    let url = format!("http://127.0.0.1:{port}/");
    let budget = Duration::from_millis(200);
    let r = within(Duration::from_secs(5), move || {
        crate::revocation::http_fetch(&url, false, Instant::now(), budget)
    });
    let err = class(r);
    assert!(err.starts_with("deadline:"), "{err}");
    stop.send(()).unwrap();
    server.join().unwrap();
}

/// A real reqwest timeout error, obtained from a client that times out on a stalled server.
fn reqwest_timeout() -> reqwest::Error {
    let (url, server, stop) = stalled();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let e = client.get(url).send().expect_err("must time out");
    stop.send(()).unwrap();
    server.join().unwrap();
    e
}

#[test]
fn only_timeouts_are_classed_as_body_timeouts() {
    use crate::revocation::is_timeout_io;
    use std::io::{Error, ErrorKind};
    let e = reqwest_timeout();
    assert!(e.is_timeout());
    // The kind is not TimedOut: only the wrapped reqwest timeout can make this a timeout.
    assert!(is_timeout_io(&Error::other(e)));
    assert!(is_timeout_io(&Error::from(ErrorKind::TimedOut)));
    assert!(!is_timeout_io(&Error::other("connection reset")));
    assert!(!is_timeout_io(&Error::from(ErrorKind::ConnectionReset)));
    // The body reader turns them into the two classes.
    struct Fails(Option<Error>);
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(self.0.take().unwrap())
        }
    }
    let err = class(read_status_body(
        200,
        Fails(Some(Error::from(ErrorKind::TimedOut))),
        never,
    ));
    assert!(err.starts_with("deadline:"), "{err}");
    let err = class(read_status_body(
        200,
        Fails(Some(Error::from(ErrorKind::ConnectionReset))),
        never,
    ));
    assert!(err.starts_with("transport:"), "{err}");
}

#[test]
fn the_body_deadline_is_the_budget_measured_from_the_start() {
    use crate::revocation::{body_deadline, budget_spent};
    let b = Duration::from_secs(10);
    assert!(!budget_spent(Duration::ZERO, b));
    assert!(!budget_spent(b - Duration::from_nanos(1), b));
    assert!(budget_spent(b, b));
    assert!(budget_spent(b + Duration::from_nanos(1), b));
    let now = Instant::now();
    assert!(!body_deadline(now, b)());
    let past = now.checked_sub(Duration::from_secs(60)).unwrap();
    assert!(body_deadline(past, b)());
    // Wired into the reader: a start already past the budget stops before the first read.
    let err = class(read_status_body(200, Unread, body_deadline(past, b)));
    assert!(err.starts_with("deadline:"), "{err}");
}

/// `https_only` reaches the client: a live plain-HTTP server is refused when it is set and
/// served when it is not.
#[test]
fn https_only_refuses_a_live_plain_http_server() {
    let url = serve(http("200 OK", "", DOC));
    let strict = HttpRevocationSource::for_test(url, true);
    let err = class(strict.fetch());
    assert!(err.starts_with("transport:"), "{err}");
    let url = serve(http("200 OK", "", DOC));
    let lax = HttpRevocationSource::for_test(url, false);
    assert!(lax.fetch().unwrap().is_listed(&[0xab]));
}

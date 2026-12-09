import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import test from "node:test";
import { BridgeStartError, clearStaleSocket, ensureSocketDir, sessionSocketPath, socketDir, sweepStaleSockets, withSocketLock } from "../src/socket-path.ts";
import { leaveBehindSocket, scratchDir, until } from "./support.ts";

const SUN_PATH_LIMIT = 104;

test("socket path is per session, deterministic and below the sun_path limit for short and very long agent dirs", () => {
	const a = sessionSocketPath("/home/u/.pi/agent", "session-a");
	assert.equal(a, sessionSocketPath("/home/u/.pi/agent", "session-a"));
	assert.notEqual(a, sessionSocketPath("/home/u/.pi/agent", "session-b"), "two sessions never share a path");
	assert.match(a, /\/remote\/s-[0-9a-f]{12}\.sock$/);
	assert.ok(a.startsWith("/home/u/.pi/agent/remote/"), "short agent dirs keep the socket inside the agent dir");

	const env = { TMPDIR: "/var/folders/3r/r3j3kvxj4jqb4hzdlvlt92b00000gn/T/" }; // a typical per-user macOS TMPDIR
	const longDir = `/${"x".repeat(150)}/agent`;
	const long = sessionSocketPath(longDir, "session-a", env);
	assert.ok(Buffer.byteLength(long) < SUN_PATH_LIMIT, `fallback fits sun_path (${Buffer.byteLength(long)})`);
	assert.ok(long.startsWith("/var/folders/"), "the fallback lives under the per-user TMPDIR, not under shared /tmp");
	assert.equal(long, sessionSocketPath(longDir, "session-a", env), "the fallback is deterministic so the host can recompute it");
	assert.notEqual(socketDir(longDir, env), socketDir(`/${"y".repeat(150)}/agent`, env), "different agent dirs do not share a fallback dir");
	assert.ok(Buffer.byteLength(sessionSocketPath("/a".repeat(45), "s", env)) < SUN_PATH_LIMIT, "boundary agent dir also fits");
});

// The same vectors, with the same expected paths, run against the host's `socket_dir` in
// crates/shell-client/tests/discover.rs (`the_socket_directory_matches_the_bridge_vectors`).
// Change both together: the host finds the bridge's sockets only if they agree.
test("socketDir matches the vectors the Rust host checks, including the threshold and a trailing slash", () => {
	const a72 = `/${"a".repeat(72)}`;
	const a73 = `/${"a".repeat(73)}`;
	const vectors: [string, { TMPDIR?: string; XDG_RUNTIME_DIR?: string }, string][] = [
		["/home/u/.pi/agent", {}, "/home/u/.pi/agent/remote"],
		["/home/u/.pi/agent/", {}, "/home/u/.pi/agent/remote"],
		// 100 bytes with the socket name: still fits.
		[a72, { TMPDIR: "/run/t" }, `${a72}/remote`],
		[`${a72}/`, { TMPDIR: "/run/t" }, `${a72}/remote`],
		// 101 bytes: the fallback, hashed from the agent dir as given (a trailing slash changes the hash).
		[a73, { TMPDIR: "/run/t" }, "/run/t/gentle-remote/63aa963111"],
		[a73, { TMPDIR: "/run/t/" }, "/run/t/gentle-remote/63aa963111"],
		[a73, { XDG_RUNTIME_DIR: "/run/x" }, "/run/x/gentle-remote/63aa963111"],
		[a73, { TMPDIR: "/run/t", XDG_RUNTIME_DIR: "/run/x" }, "/run/t/gentle-remote/63aa963111"],
		[a73, { TMPDIR: "rel", XDG_RUNTIME_DIR: "/run/x" }, "/run/x/gentle-remote/63aa963111"],
		[`${a73}/`, { TMPDIR: "/run/t" }, "/run/t/gentle-remote/25bf4be20d"],
		// path.join normalizes the primary path before the length check: `..` brings a long path under the threshold,
		[`${a73}/../agent`, { TMPDIR: "/run/t" }, "/agent/remote"],
		// repeated separators and `./` segments collapse,
		["/home//u///.pi/agent", {}, "/home/u/.pi/agent/remote"],
		[`/${"/".repeat(80)}agent`, { TMPDIR: "/run/t" }, "/agent/remote"],
		["/home/./u/./agent", {}, "/home/u/agent/remote"],
		[`/agent${"/.".repeat(50)}`, { TMPDIR: "/run/t" }, "/agent/remote"],
		// `..` at the root goes nowhere, a relative path keeps a leading `..`, trailing slashes drop,
		["/../x", {}, "/x/remote"],
		["/../../x/..", {}, "/remote"],
		["rel/../x", {}, "x/remote"],
		["../x", {}, "../x/remote"],
		["/home/u/agent//", {}, "/home/u/agent/remote"],
		// and the fallback hashes the agent directory string exactly as given, not the normalized path.
		[`/${"a".repeat(80)}`, { TMPDIR: "/run/t" }, "/run/t/gentle-remote/585db4ff6d"],
		[`/${"a".repeat(80)}//./`, { TMPDIR: "/run/t" }, "/run/t/gentle-remote/f33786e1d7"],
		[`/${"a".repeat(80)}/../${"a".repeat(80)}`, { TMPDIR: "/run/t" }, "/run/t/gentle-remote/c125dc7901"],
	];
	for (const [agent, env, expected] of vectors) assert.equal(socketDir(agent, env), expected, `${agent.length} chars ${JSON.stringify(env)}`);
});

// The same layout runs against the host's `checked_socket_dir` in crates/shell-client/tests/discover.rs
// (`an_unsafe_fallback_base_is_skipped_like_the_bridge_does`). Change both together.
test("socketDir with verify skips an unsafe TMPDIR for a safe XDG_RUNTIME_DIR, as the host assumes", () => {
	const root = scratchDir();
	try {
		const agent = `/${"a".repeat(73)}`;
		const make = (name: string, mode: number): string => {
			const dir = join(root, name);
			mkdirSync(dir);
			chmodSync(dir, mode);
			return dir;
		};
		const [priv, shared, sticky, group, plain] = [make("private", 0o700), make("shared", 0o777), make("sticky", 0o1777), make("group", 0o770), make("plain", 0o755)];
		const file = join(root, "file");
		writeFileSync(file, "x");
		const link = join(root, "link");
		symlinkSync(priv, link);
		const fallback = (base: string): string => join(base, "gentle-remote", "63aa963111");
		const pick = (tmp: string, xdg: string): string => socketDir(agent, { TMPDIR: tmp, XDG_RUNTIME_DIR: xdg }, true);
		for (const unsafe of [shared, sticky, group, file, join(root, "absent"), "rel"]) assert.equal(pick(unsafe, priv), fallback(priv), unsafe);
		assert.equal(pick(plain, priv), fallback(plain));
		assert.equal(pick(link, plain), fallback(link));
		assert.equal(pick(priv, shared), fallback(priv));
		assert.throws(() => pick(shared, sticky), startError("unsafe_dir"), "no safe base: the bridge refuses to start");
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
});

test("ensureSocketDir creates a 0700 owned dir, tightens a loose one and refuses a symlink", () => {
	const root = scratchDir();
	try {
		const agent = join(root, "agent");
		const dir = ensureSocketDir(agent);
		assert.equal(dir, join(agent, "remote"));
		assert.equal(statSync(dir).mode & 0o777, 0o700);
		assert.equal(statSync(dir).uid, process.getuid!());

		chmodSync(dir, 0o755);
		ensureSocketDir(agent);
		assert.equal(statSync(dir).mode & 0o777, 0o700, "a loose mode on our own dir is tightened");

		const other = join(root, "other");
		mkdirSync(other, { mode: 0o700 });
		const hijacked = join(root, "agent2");
		mkdirSync(hijacked);
		symlinkSync(other, join(hijacked, "remote"));
		assert.throws(() => ensureSocketDir(hijacked), (error: unknown) => error instanceof BridgeStartError && error.code === "unsafe_dir");
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("clearStaleSocket: nothing there is fine; files and symlinks are refused and left alone", async () => {
	const root = scratchDir();
	try {
		const sock = join(root, "s.sock");
		await clearStaleSocket(sock);
		writeFileSync(sock, "precious");
		await assert.rejects(clearStaleSocket(sock), (error: unknown) => error instanceof BridgeStartError && error.code === "not_a_socket");
		assert.ok(existsSync(sock), "a regular file is never unlinked");
		rmSync(sock);
		symlinkSync(root, sock);
		await assert.rejects(clearStaleSocket(sock), (error: unknown) => error instanceof BridgeStartError && error.code === "not_a_socket");
		assert.ok(existsSync(sock), "a symlink is never followed or unlinked");
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("clearStaleSocket never unlinks a socket another live process still serves, but removes a dead one", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const live = join(root, "live.sock");
	const server = createServer();
	await new Promise<void>((resolve) => server.listen(live, resolve));
	t.after(() => server.close());
	await assert.rejects(clearStaleSocket(live), (error: unknown) => error instanceof BridgeStartError && error.code === "in_use");
	assert.ok(existsSync(live), "the live socket is untouched");

	// A process killed hard leaves its socket file behind: that one is stale.
	const stale = join(root, "stale.sock");
	const child = spawn(process.execPath, ["-e", `require("node:net").createServer().listen(process.argv[1], () => console.log("up"))`, stale], { stdio: ["ignore", "pipe", "inherit"] });
	await new Promise<void>((resolve) => child.stdout.once("data", () => resolve()));
	child.kill("SIGKILL");
	await new Promise((resolve) => child.once("exit", resolve));
	await until("the stale file", () => existsSync(stale));
	await clearStaleSocket(stale);
	assert.ok(!existsSync(stale), "a socket nobody listens on is removed");
});

const startError = (code: string) => (error: unknown) => error instanceof BridgeStartError && error.code === code;

test("the long-path fallback fails closed: no per-user temp dir, a relative one or a shared one is refused, never /tmp", () => {
	const longDir = `/${"x".repeat(150)}/agent`;
	assert.throws(() => socketDir(longDir, {}), startError("unsafe_dir"), "no TMPDIR and no XDG_RUNTIME_DIR");
	assert.throws(() => socketDir(longDir, { TMPDIR: "relative/tmp" }), startError("unsafe_dir"), "a relative TMPDIR");
	assert.throws(() => socketDir(longDir, { TMPDIR: `/${"t".repeat(90)}` }), startError("unsafe_dir"), "a base so long the socket cannot fit sun_path");
	// /tmp is shared and root-owned: another user could pre-create our directory there.
	assert.throws(() => ensureSocketDir(longDir, { TMPDIR: "/tmp" }), startError("unsafe_dir"));
	assert.ok(!existsSync("/tmp/gentle-remote"), "nothing was created in shared /tmp");

	const root = scratchDir();
	try {
		const dir = ensureSocketDir(longDir, { TMPDIR: root });
		assert.ok(dir.startsWith(root));
		assert.equal(statSync(dir).mode & 0o777, 0o700);
		assert.equal(socketDir(longDir, { XDG_RUNTIME_DIR: root }), dir, "XDG_RUNTIME_DIR is used when TMPDIR is unset");
		chmodSync(root, 0o777);
		assert.throws(() => ensureSocketDir(longDir, { TMPDIR: root }), startError("unsafe_dir"), "a group or world writable base is refused");
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("clearStaleSocket re-checks the file right before unlinking: a socket bound meanwhile survives", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s.sock");
	// A process killed hard leaves a stale socket node behind.
	const child = spawn(process.execPath, ["-e", `require("node:net").createServer().listen(process.argv[1], () => console.log("up"))`, sock], { stdio: ["ignore", "pipe", "inherit"] });
	await new Promise<void>((resolve) => child.stdout.once("data", () => resolve()));
	child.kill("SIGKILL");
	await new Promise((resolve) => child.once("exit", resolve));
	await until("the stale file", () => existsSync(sock));

	let live: ReturnType<typeof createServer> | undefined;
	await assert.rejects(clearStaleSocket(sock, {
		afterProbe: () => {
			// Someone else replaces the stale node with a live socket between our probe and our unlink.
			rmSync(sock);
			const server = createServer();
			t.after(() => server.close());
			live = server;
			server.listen(sock);
		},
	}), startError("in_use"));
	await until("the live socket", () => live?.listening === true);
	assert.ok(existsSync(sock), "the live replacement was not unlinked");
});

for (const timestamp of ["ctimeNs", "birthtimeNs"] as const) {
	test(`clearStaleSocket refuses a reused inode with different ${timestamp}`, async (t) => {
		const root = scratchDir();
		t.after(() => rmSync(root, { recursive: true, force: true }));
		const sock = join(root, "s.sock");
		await leaveBehindSocket(sock);
		let reads = 0;
		await assert.rejects(clearStaleSocket(sock, {
			lstat: (path) => {
				const stat = lstatSync(path, { bigint: true });
				// Some filesystems do not report birth time; simulate one that does.
				if (timestamp === "birthtimeNs" && stat.birthtimeNs === 0n) stat.birthtimeNs = 1n;
				if (++reads === 2) stat[timestamp] += 1n;
				return stat;
			},
		}), { name: "BridgeStartError", code: "in_use", message: `${sock} changed while it was being checked; refusing to replace it` });
		assert.equal(reads, 2);
		assert.ok(existsSync(sock), "the replacement node was not unlinked");
	});
}

test("withSocketLock serialises bridges of one path, refuses a live holder, takes over a dead holder's lock and always releases", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s.sock");
	const lock = `${sock}.lock`;

	let inside = 0;
	let release!: () => void;
	const held = withSocketLock(sock, () => new Promise<string>((resolve) => { inside += 1; release = () => resolve("first"); }));
	await until("the lock to be held", () => inside === 1);
	assert.equal(statSync(lock).mode & 0o777, 0o600);
	await assert.rejects(withSocketLock(sock, async () => "second"), startError("in_use"));
	assert.equal(inside, 1, "the second holder never ran");
	release();
	assert.equal(await held, "first");
	assert.ok(!existsSync(lock), "the lock is released");

	await assert.rejects(withSocketLock(sock, async () => { throw new Error("boom"); }), /boom/);
	assert.ok(!existsSync(lock), "the lock is released when the work throws");

	const child = spawn(process.execPath, ["-e", "0"]);
	const deadPid = child.pid!;
	await new Promise((resolve) => child.once("exit", resolve));
	writeFileSync(lock, String(deadPid), { mode: 0o600 });
	assert.match(await withSocketLock(sock, async () => readFileSync(lock, "utf8")), /^\d+:[0-9a-f]{16}$/, "a crashed holder's lock is replaced by ours");
	assert.ok(!existsSync(lock));
});

test("withSocketLock: a stale lock replaced by a live one between the check and the takeover is not stolen", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s.sock");
	const lock = `${sock}.lock`;
	const child = spawn(process.execPath, ["-e", "0"]);
	const deadPid = child.pid!;
	await new Promise((resolve) => child.once("exit", resolve));
	writeFileSync(lock, String(deadPid), { mode: 0o600 });
	let ran = false;
	const live = `${process.pid}:someone-elses-nonce`;
	await assert.rejects(withSocketLock(sock, async () => { ran = true; }, {
		afterStaleCheck: () => { rmSync(lock); writeFileSync(lock, live, { mode: 0o600 }); },
	}), startError("in_use"));
	assert.equal(ran, false);
	assert.equal(readFileSync(lock, "utf8"), live, "the live holder's lock is intact");
});

test("withSocketLock releases only a lock that is still ours", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s.sock");
	const lock = `${sock}.lock`;
	await withSocketLock(sock, async () => { rmSync(lock); writeFileSync(lock, `${process.pid}:another`, { mode: 0o600 }); });
	assert.equal(readFileSync(lock, "utf8"), `${process.pid}:another`, "a lock someone else now holds is left alone");
	rmSync(lock);
	await withSocketLock(sock, async () => undefined);
	assert.ok(!existsSync(lock), "our own lock is removed");
});

test("the long-path fallback skips an unsafe TMPDIR and falls through to XDG_RUNTIME_DIR before failing closed", () => {
	const longDir = `/${"x".repeat(150)}/agent`;
	const bad = scratchDir();
	const good = scratchDir();
	try {
		chmodSync(bad, 0o777);
		const dir = ensureSocketDir(longDir, { TMPDIR: bad, XDG_RUNTIME_DIR: good });
		assert.ok(dir.startsWith(good), `fell through to the second candidate: ${dir}`);
		assert.ok(!existsSync(join(bad, "gentle-remote")), "nothing was created in the unsafe candidate");
		assert.throws(() => ensureSocketDir(longDir, { TMPDIR: bad, XDG_RUNTIME_DIR: join(good, "missing") }), startError("unsafe_dir"));
		assert.throws(() => ensureSocketDir(longDir, { TMPDIR: bad }), startError("unsafe_dir"));
	} finally { rmSync(bad, { recursive: true, force: true }); rmSync(good, { recursive: true, force: true }); }
});

test("sweepStaleSockets removes dead s-*.sock sockets and keeps live, non-socket, symlink and unrelated entries", async () => {
	const root = scratchDir();
	try {
		const dir = join(root, "d");
		mkdirSync(dir, { mode: 0o700 });
		const bind = (path: string) => new Promise<ReturnType<typeof createServer>>((resolve) => { const s = createServer(); s.listen(path, () => resolve(s)); });
		const stale = join(dir, "s-stale.sock");
		await leaveBehindSocket(stale);
		assert.equal(existsSync(stale), true, "the killed process left its socket behind");
		const live = join(dir, "s-live.sock");
		const server = await bind(live);
		writeFileSync(join(dir, "s-file.sock"), "x");
		symlinkSync(live, join(dir, "s-link.sock"));
		writeFileSync(join(dir, "other.txt"), "x");
		try {
			const removed = await sweepStaleSockets(dir);
			assert.equal(existsSync(live), true, "a live socket is kept");
			assert.equal(existsSync(join(dir, "s-file.sock")), true);
			assert.equal(existsSync(join(dir, "s-link.sock")), true);
			assert.equal(existsSync(join(dir, "other.txt")), true);
			assert.equal(existsSync(stale), false, "the stale socket is removed");
			assert.equal(removed, 1);
		} finally { server.close(); }
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("sweepStaleSockets never touches the skipped path (the caller's own socket) and caps probes, not names", async () => {
	const root = scratchDir();
	try {
		const dir = join(root, "d");
		mkdirSync(dir, { mode: 0o700 });
		const leaveBehind = leaveBehindSocket;
		const own = join(dir, "s-aaa-own.sock");
		const other = join(dir, "s-zzz-other.sock");
		await leaveBehind(own);
		await leaveBehind(other);
		// Many non-socket entries that sort first must not use up the cap.
		for (let i = 0; i < 70; i += 1) writeFileSync(join(dir, `s-b${String(i).padStart(3, "0")}.sock`), "x");
		const removed = await sweepStaleSockets(dir, { skip: own });
		assert.equal(existsSync(own), true, "the skipped path is left for its owner");
		assert.equal(existsSync(other), false, "a stale socket after 70 kept non-sockets is still reached");
		assert.equal(removed, 1);
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("sweepStaleSockets skips the caller's path by basename and directory, however the path is spelled", async () => {
	const root = scratchDir();
	try {
		const dir = join(root, "d");
		mkdirSync(dir, { mode: 0o700 });
		const own = join(dir, "s-own.sock");
		await leaveBehindSocket(own);
		// Deliberately NOT built with join(): join() would normalize the ./ and x/../ segments away, and the
		// old exact-string comparison would then pass too.
		assert.equal(await sweepStaleSockets(dir, { skip: `${dir}/./x/../s-own.sock` }), 0);
		assert.equal(existsSync(own), true, "an equivalent spelling of the skipped path is still skipped");
		assert.equal(await sweepStaleSockets(dir, { skip: join(root, "s-own.sock") }), 1, "the same name in another directory is not skipped");
		assert.equal(existsSync(own), false);
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("sweepStaleSockets stops after 64 probes, live or stale", async () => {
	const root = scratchDir();
	try {
		const dir = join(root, "d");
		mkdirSync(dir, { mode: 0o700 });
		const servers: Array<ReturnType<typeof createServer>> = [];
		try {
			await Promise.all(Array.from({ length: 65 }, (_, i) => new Promise<void>((resolve, reject) => {
				const s = createServer();
				servers.push(s);
				s.once("error", reject);
				s.listen(join(dir, `s-a${String(i).padStart(3, "0")}.sock`), () => resolve());
			})));
			const stale = join(dir, "s-z-stale.sock");
			await leaveBehindSocket(stale);
			assert.equal(await sweepStaleSockets(dir), 0);
			assert.equal(existsSync(stale), true, "the stale socket after 65 live ones is beyond the cap of 64 probes");
		} finally { for (const s of servers) s.close(); }
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("withSocketLock waits for a briefly held lock, but an in_use raised inside work is final and never retried", async () => {
	const root = scratchDir();
	try {
		const sock = join(root, "s-w.sock");
		let runs = 0;
		const started = performance.now();
		await assert.rejects(
			withSocketLock(sock, async () => { runs += 1; throw new BridgeStartError("in_use", "live socket"); }, { waitMs: 1_000 }),
			(error: unknown) => error instanceof BridgeStartError && error.code === "in_use",
		);
		assert.equal(runs, 1, "work ran exactly once");
		assert.ok(performance.now() - started < 500, "no waiting on an in_use from work");
		assert.equal(existsSync(`${sock}.lock`), false, "the lock was released");
		// A short bound on a lock held past it fails in_use after roughly that bound.
		let release!: () => void;
		let entered!: () => void;
		const inside = new Promise<void>((resolve) => { entered = resolve; });
		const held = withSocketLock(sock, () => new Promise<void>((resolve) => { release = resolve; entered(); }));
		await inside;
		try {
			const t0 = performance.now();
			await assert.rejects(withSocketLock(sock, async () => "never", { waitMs: 100 }), (error: unknown) => error instanceof BridgeStartError && error.code === "in_use");
			const waited = performance.now() - t0;
			assert.ok(waited >= 90 && waited < 1_000, `bounded wait (${Math.round(waited)} ms)`);
		} finally { release(); await held; }
	} finally { rmSync(root, { recursive: true, force: true }); }
});

test("sweepStaleSockets does not throw on a missing directory", async () => {
	const root = scratchDir();
	try {
		assert.equal(await sweepStaleSockets(join(root, "nope")), 0);
	} finally { rmSync(root, { recursive: true, force: true }); }
});

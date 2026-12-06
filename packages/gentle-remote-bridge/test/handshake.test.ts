import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, fstatSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { basename, dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { MAC_BYTES, parseAuthProof } from "../src/handshake.ts";
import { BridgeServer, type BridgeServerOptions } from "../src/server.ts";
import { BridgeStartError } from "../src/socket-path.ts";
import { scratchDir, TestClient } from "./support.ts";

// The ADR-0018 local-channel handshake on the bridge side. The MAC below is hand-built from
// the ADR text (T || role || H || B || C), independent of src/handshake.ts, so this suite
// cross-checks the implementation instead of agreeing with it.

const DOMAIN = "gentle-remote/v1/local-channel";
const b64 = (bytes: Buffer): string => bytes.toString("base64url");
const unb64 = (text: unknown): Buffer | undefined => (typeof text === "string" && /^[A-Za-z0-9_-]{43}$/.test(text)) ? Buffer.from(text, "base64url") : undefined;
const mac = (secret: Buffer, role: "host" | "bridge", hostNonce: Buffer, bridgeNonce: Buffer, channel: string): Buffer =>
	createHmac("sha256", secret).update(DOMAIN, "ascii").update(role, "ascii").update(hostNonce).update(bridgeNonce).update(channel, "utf8").digest();

const secretPathOf = (sock: string): string => join(dirname(sock), `${basename(sock).slice(0, -".sock".length)}.secret`);

async function open(t: TestContext, options: Partial<BridgeServerOptions> = {}): Promise<{ server: BridgeServer; sock: string; root: string }> {
	const root = scratchDir();
	const sock = join(root, "remote", "s-test.sock");
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "session-1", ...options });
	t.after(() => { server.close(); rmSync(root, { recursive: true, force: true }); });
	return { server, sock, root };
}

/** One connection's received lines; `next` fails the test when the bridge stays silent past `ms`. */
class Lines {
	private buffer = "";
	readonly lines: string[] = [];
	readonly socket: Socket;
	constructor(socket: Socket) {
		this.socket = socket;
		socket.setEncoding("utf8");
		socket.on("data", (chunk: string) => {
			this.buffer += chunk;
			let index: number;
			while ((index = this.buffer.indexOf("\n")) >= 0) {
				this.lines.push(this.buffer.slice(0, index));
				this.buffer = this.buffer.slice(index + 1);
			}
		});
	}
	async next(label: string, ms = 3000): Promise<Record<string, unknown>> {
		const deadline = Date.now() + ms;
		for (;;) {
			if (this.lines.length > 0) return JSON.parse(this.lines.shift()!) as Record<string, unknown>;
			if (this.socket.destroyed) throw new Error(`the connection closed while waiting for ${label}`);
			if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
			await new Promise((resolve) => setTimeout(resolve, 10));
		}
	}
	async waitClosed(ms = 3000): Promise<void> {
		const deadline = Date.now() + ms;
		while (!this.socket.destroyed) {
			if (Date.now() > deadline) throw new Error("timed out waiting for the connection to close");
			await new Promise((resolve) => setTimeout(resolve, 10));
		}
	}
	write(frame: Record<string, unknown>): void { this.socket.write(`${JSON.stringify(frame)}\n`); }
}

/** Connects, sends auth.init and returns the bridge's proof, verified against the local MAC. */
async function startAuth(t: TestContext, sock: string, secret: Buffer, channel: string): Promise<{ lines: Lines; hostNonce: Buffer; bridgeNonce: Buffer }> {
	const lines = new Lines(connect(sock));
	t.after(() => lines.socket.destroy());
	const hostNonce = randomBytes(32);
	lines.write({ t: "auth.init", v: 1, nonce: b64(hostNonce) });
	const proof = await lines.next("auth.proof");
	assert.equal(proof["t"], "auth.proof");
	assert.equal(proof["v"], 1);
	const bridgeNonce = unb64(proof["nonce"]);
	const presented = unb64(proof["mac"]);
	assert.ok(bridgeNonce && presented, "the proof carries 32-byte base64url nonce and mac");
	assert.ok(timingSafeEqual(presented!, mac(secret, "bridge", hostNonce, bridgeNonce!, channel)), "the bridge's MAC verifies");
	return { lines, hostNonce, bridgeNonce: bridgeNonce! };
}

test("the bridge writes a 0600 32-byte secret next to the socket and removes it on stop", async (t) => {
	const { server, sock } = await open(t);
	const secretPath = secretPathOf(sock);
	const stat = lstatSync(secretPath);
	assert.ok(stat.isFile(), "a plain file, never a symlink");
	assert.equal(stat.uid, process.getuid!());
	assert.equal(stat.mode & 0o777, 0o600);
	assert.equal(stat.size, 32);
	server.close();
	assert.ok(!existsSync(secretPath), "the secret is removed on stop");
});

test("the greeting hello arrives only after the host proof verifies; nothing is sent before it", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const secret = readFileSync(secretPathOf(sock));
	const { lines, hostNonce, bridgeNonce } = await startAuth(t, sock, secret, basename(sock));
	await new Promise((resolve) => setTimeout(resolve, 150));
	assert.equal(lines.lines.length, 0, "no frame before the host proof");
	lines.write({ t: "auth.proof", v: 1, mac: b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock))) });
	const hello = await lines.next("hello");
	assert.equal(hello["type"], "hello");
	assert.equal(hello["sessionId"], "session-1");
});

test("a wrong host MAC closes the connection and hello is never sent", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const secret = readFileSync(secretPathOf(sock));
	const { lines, hostNonce, bridgeNonce } = await startAuth(t, sock, secret, basename(sock));
	lines.write({ t: "auth.proof", v: 1, mac: b64(mac(secret, "bridge", hostNonce, bridgeNonce, basename(sock))) }); // the wrong role: a reflected proof
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "hello is never sent after a failed handshake");
});

test("a MAC whose last character carries non-zero unused bits is refused as non-canonical", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const secret = readFileSync(secretPathOf(sock));
	const { lines, hostNonce, bridgeNonce } = await startAuth(t, sock, secret, basename(sock));
	const hostMac = b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock)));
	// 43 base64url characters hold 258 bits for 32 bytes (256): the last character's low two
	// bits are unused. Setting them yields a different string that Node still decodes to the
	// very same 32 bytes, so only a canonicality check can refuse it — as the Rust decoder does.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	const last = hostMac[hostMac.length - 1];
	const nonCanonical = `${hostMac.slice(0, -1)}${alphabet[alphabet.indexOf(last) + 1]}`;
	assert.notEqual(nonCanonical, hostMac);
	assert.deepEqual(Buffer.from(nonCanonical, "base64url"), Buffer.from(hostMac, "base64url"), "Node decodes both strings to the same bytes");
	assert.equal(parseAuthProof(JSON.stringify({ t: "auth.proof", v: 1, mac: nonCanonical })), undefined, "the production parser refuses the non-canonical MAC");
	assert.notEqual(parseAuthProof(JSON.stringify({ t: "auth.proof", v: 1, mac: hostMac })), undefined, "the canonical encoding of the same MAC is accepted");
	// End to end: the bridge too refuses the proof and hello is never sent.
	lines.write({ t: "auth.proof", v: 1, mac: nonCanonical });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "hello is never sent after a failed handshake");
});

test("a failed handshake rejects connect exactly once, with no unhandled rejection", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const unhandled: unknown[] = [];
	const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
	process.on("unhandledRejection", onUnhandled);
	t.after(() => { process.off("unhandledRejection", onUnhandled); });
	let rejections = 0;
	await assert.rejects(
		TestClient.connect(sock, { secret: Buffer.alloc(MAC_BYTES, 0x5a) }), // the wrong secret: the bridge's proof cannot verify
		() => { rejections += 1; return true; },
	);
	assert.equal(rejections, 1, "connect rejects exactly once");
	// A rejection left floating by the test client would surface during this wait.
	await new Promise((resolve) => setTimeout(resolve, 150));
	assert.equal(unhandled.length, 0, "no rejection escaped the test client");
});

test("a client that never sends auth.init is closed at the deadline without any frame", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 150 });
	const lines = new Lines(connect(sock));
	t.after(() => lines.socket.destroy());
	await lines.waitClosed(1000);
	assert.equal(lines.lines.length, 0, "no frame was sent to the unauthenticated peer");
});

test("a frame that is not auth.init closes the connection without any frame", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const lines = new Lines(connect(sock));
	t.after(() => lines.socket.destroy());
	lines.write({ cmd: "hello", id: "x" });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "no frame was sent to the unauthenticated peer");
});

test("a secret path held by a foreign file is refused; our own leftover is replaced by a fresh secret", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "remote", "s-hs.sock");
	const secretPath = secretPathOf(sock);
	mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
	const target = join(root, "target");
	writeFileSync(target, "x");
	symlinkSync(target, secretPath); // not a plain file of ours: refused, never replaced
	await assert.rejects(
		BridgeServer.open({ sockPath: sock, sessionId: "hs" }),
		(error: unknown) => error instanceof BridgeStartError && error.code === "unsafe_secret",
	);
	rmSync(secretPath);
	writeFileSync(secretPath, Buffer.alloc(32, 1), { mode: 0o600 }); // a crash leftover of ours
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "hs" });
	t.after(() => server.close());
	const fresh = readFileSync(secretPath);
	assert.notDeepEqual(fresh, Buffer.alloc(32, 1), "every start writes a fresh secret");
	assert.equal(lstatSync(secretPath).mode & 0o777, 0o600);
});

test("an existing secret file is replaced only when its full mode is exactly 0600", async (t) => {
	const cases = [
		{ name: "a 0644 file of 32 bytes", bytes: 32, mode: 0o644, replaced: false },
		{ name: "a 0600 file of 31 bytes", bytes: 31, mode: 0o600, replaced: false },
		{ name: "a 0600 file of 33 bytes", bytes: 33, mode: 0o600, replaced: false },
		{ name: "a 04600 file of 32 bytes", bytes: 32, mode: 0o4600, replaced: false }, // the permission bits are 0600, the full mode is not
		{ name: "a 0600 file of 32 bytes", bytes: 32, mode: 0o600, replaced: true },
	];
	for (const one of cases) {
		const root = scratchDir();
		t.after(() => rmSync(root, { recursive: true, force: true }));
		const sock = join(root, "remote", "s-coll.sock");
		const secretPath = secretPathOf(sock);
		mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
		const original = Buffer.alloc(one.bytes, 7);
		writeFileSync(secretPath, original, { mode: one.mode });
		chmodSync(secretPath, one.mode); // umask can only have removed bits: force the case's mode exactly
		if (one.replaced) {
			const server = await BridgeServer.open({ sockPath: sock, sessionId: "coll" });
			t.after(() => server.close());
			assert.notDeepEqual(readFileSync(secretPath), original, `${one.name}: replaced by a fresh secret`);
		} else {
			await assert.rejects(
				BridgeServer.open({ sockPath: sock, sessionId: "coll" }),
				(error: unknown) => error instanceof BridgeStartError && error.code === "unsafe_secret",
				`${one.name}: the start is refused`,
			);
			assert.deepEqual(readFileSync(secretPath), original, `${one.name}: left untouched`);
		}
	}
});

test("a failed secret write keeps the failing operation and its errno in the error", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "remote", "s-wr.sock");
	mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
	const secretWriter = () => {
		throw Object.assign(new Error("no space"), { code: "ENOSPC" });
	};
	await assert.rejects(
		BridgeServer.open({ sockPath: sock, sessionId: "wr", secretWriter }),
		(error: unknown) => {
			assert.ok(error instanceof BridgeStartError, "a typed start error");
			assert.equal(error.code, "unsafe_secret");
			assert.match(error.message, /the write failed \(ENOSPC\)/, "the failing operation and its errno are kept");
			return true;
		},
	);
});

test("an auth.init with an extra key closes the connection without any frame", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const lines = new Lines(connect(sock));
	t.after(() => lines.socket.destroy());
	lines.write({ t: "auth.init", v: 1, nonce: b64(randomBytes(32)), extra: "x" });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "no frame was sent to the refused peer");
});

test("a host proof with an extra key closes the connection without any frame", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const secret = readFileSync(secretPathOf(sock));
	const { lines, hostNonce, bridgeNonce } = await startAuth(t, sock, secret, basename(sock));
	// a correct MAC plus an extra nonce key: the MAC alone must not be enough
	lines.write({ t: "auth.proof", v: 1, nonce: b64(hostNonce), mac: b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock))) });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "hello is never sent after a refused proof");
});

test("a frame whose version is not 1 is refused in both positions without any frame", async (t) => {
	const { sock } = await open(t, { authDeadlineMs: 2000 });
	const lines = new Lines(connect(sock));
	t.after(() => lines.socket.destroy());
	lines.write({ t: "auth.init", v: 2, nonce: b64(randomBytes(32)) });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "no frame was sent to the refused peer");
	const secret = readFileSync(secretPathOf(sock));
	const second = new Lines(connect(sock));
	t.after(() => second.socket.destroy());
	const hostNonce = randomBytes(32);
	second.write({ t: "auth.init", v: 1, nonce: b64(hostNonce) });
	const proof = await second.next("auth.proof");
	const bridgeNonce = unb64(proof["nonce"])!;
	second.write({ t: "auth.proof", v: 2, mac: b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock))) });
	await second.waitClosed();
	assert.equal(second.lines.length, 0, "hello is never sent after a refused proof");
});

test("the secret is written in full across short writes, so the file holds the very secret the MACs use", async (t) => {
	const { sock } = await open(t, { secretWriter: (fd, data) => writeSync(fd, data.subarray(0, 10)) }); // 10 bytes at a time
	assert.equal(lstatSync(secretPathOf(sock)).size, 32, "all 32 bytes reached the file");
	const client = await TestClient.connect(sock); // full host role against the file's secret
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
});

test("a writer that cannot finish the secret fails the start and removes the incomplete file", async (t) => {
	const writers: Array<(fd: number, data: Buffer) => number> = [
		() => {
			throw Object.assign(new Error("no space"), { code: "ENOSPC" });
		},
		() => 0, // no progress at all
	];
	for (const secretWriter of writers) {
		const root = scratchDir();
		t.after(() => rmSync(root, { recursive: true, force: true }));
		const sock = join(root, "remote", "s-sw.sock");
		const secretPath = secretPathOf(sock);
		mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
		await assert.rejects(
			BridgeServer.open({ sockPath: sock, sessionId: "sw", secretWriter }),
			(error: unknown) => error instanceof BridgeStartError && error.code === "unsafe_secret",
		);
		assert.ok(!existsSync(secretPath), "the incomplete secret file was removed");
		assert.ok(readdirSync(dirname(sock)).every((name) => !name.includes(".tmp")), "the temp of the failed write was removed too");
	}
});

test("a socket still pending its proof receives no event; after the proof, hello is its first stream frame", async (t) => {
	const { server, sock } = await open(t, { authDeadlineMs: 2000 });
	const secret = readFileSync(secretPathOf(sock));
	const authed = await TestClient.connect(sock);
	t.after(() => authed.close());
	await authed.waitFor((frame) => frame.type === "hello");
	// a peer that stops after auth.init: it has seen the bridge's proof but has not proven itself
	const pending = new Lines(connect(sock));
	t.after(() => pending.socket.destroy());
	const hostNonce = randomBytes(32);
	pending.write({ t: "auth.init", v: 1, nonce: b64(hostNonce) });
	const proof = await pending.next("auth.proof");
	const bridgeNonce = unb64(proof["nonce"])!;
	server.emit("agent", { n: 1 }); // a revision lands while the peer is still pending
	await authed.waitFor((frame) => frame.type === "event" && frame.rev === 1);
	await new Promise((resolve) => setTimeout(resolve, 150));
	assert.equal(pending.lines.length, 0, "no event reached the pending socket");
	pending.write({ t: "auth.proof", v: 1, mac: b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock))) });
	const hello = await pending.next("hello");
	assert.equal(hello["type"], "hello", "hello is the first stream frame after the proof");
	assert.equal(hello["rev"], 1, "the greeting reflects the revision the peer missed while pending");
	assert.equal(pending.lines.length, 0, "nothing but hello was sent");
});

test("a socket that never authenticates receives no event, not even the final one, before the deadline closes it", async (t) => {
	const { server, sock } = await open(t, { authDeadlineMs: 1000 });
	const pending = new Lines(connect(sock));
	t.after(() => pending.socket.destroy());
	const authed = await TestClient.connect(sock);
	t.after(() => authed.close());
	await authed.waitFor((frame) => frame.type === "hello");
	server.emit("agent", { n: 1 });
	await authed.waitFor((frame) => frame.type === "event" && frame.rev === 1);
	server.close({ kind: "session", data: {} }); // the final event must not leak to the pending peer
	await pending.waitClosed(2000);
	assert.equal(pending.lines.length, 0, "no frame reached the unauthenticated peer");
});

test("the secret is removed before the listener closes, so the next start on the same path owns a clean path", async (t) => {
	const { server, sock } = await open(t);
	const secretPath = secretPathOf(sock);
	server.close();
	// close() returns once the path can be reused: the secret must already be gone by then
	assert.ok(!existsSync(secretPath), "the secret is removed before the listener releases the socket path");
	const successor = await BridgeServer.open({ sockPath: sock, sessionId: "session-1" });
	t.after(() => successor.close());
	const stat = lstatSync(secretPath);
	assert.ok(stat.isFile() && stat.size === 32, "the successor wrote its own fresh secret");
});

test("close() never removes a secret another file has put in the old one's place", async (t) => {
	const { server, sock } = await open(t);
	const secretPath = secretPathOf(sock);
	// a successor or the user replaced the file at the path: a different inode, not our creation
	const successor = Buffer.alloc(32, 9);
	unlinkSync(secretPath);
	writeFileSync(secretPath, successor, { mode: 0o600 });
	chmodSync(secretPath, 0o600);
	server.close();
	assert.ok(lstatSync(secretPath).isFile(), "the replacement still exists after close()");
	assert.deepEqual(readFileSync(secretPath), successor, "the file we did not create is left in place");
});

test("close() never removes a replacement secret written at the freed path", async (t) => {
	const { server, sock } = await open(t);
	const secretPath = secretPathOf(sock);
	unlinkSync(secretPath); // the identity's inode is freed once nothing holds it open
	const replacement = Buffer.alloc(32, 4);
	writeFileSync(secretPath, replacement, { mode: 0o600 }); // a successor's file, which on an inode-reusing fs takes the very inode the identity still names
	server.close();
	assert.ok(existsSync(secretPath), "the replacement still exists after close()");
	assert.deepEqual(readFileSync(secretPath), replacement, "the file we did not create is left in place");
});

test("the secret's fd is held open until close() releases it, so its inode can never be reused", async (t) => {
	const { server, sock } = await open(t);
	const secretPath = secretPathOf(sock);
	const stat = lstatSync(secretPath);
	const fdsOnSecret = (): number[] => {
		const found: number[] = [];
		for (const name of readdirSync("/dev/fd")) {
			try {
				const fdStat = fstatSync(Number(name));
			if (fdStat.dev === stat.dev && fdStat.ino === stat.ino) found.push(Number(name));
			} catch { /* a fd closed between the listing and the fstat is not ours */ }
		}
		return found;
	};
	assert.equal(fdsOnSecret().length, 1, "the secret's fd is held open from the create until the cleanup: while it is, no new file can take its freed inode");
	server.close();
	await new Promise((resolve) => setTimeout(resolve, 100));
	assert.equal(fdsOnSecret().length, 0, "close() released the secret's fd");
});

test("no fd leaks across open/close cycles", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "remote", "s-fd.sock");
	const settle = () => new Promise((resolve) => setTimeout(resolve, 100)); // libuv releases the listener asynchronously
	await new Promise((resolve) => setTimeout(resolve, 600)); // let the fds of the earlier tests settle
	const first = await BridgeServer.open({ sockPath: sock, sessionId: "fd" });
	first.close();
	await settle();
	const baseline = readdirSync("/dev/fd").length; // one full, settled cycle
	for (let i = 0; i < 5; i += 1) {
		const server = await BridgeServer.open({ sockPath: sock, sessionId: "fd" });
		server.close();
		await settle();
	}
	assert.equal(readdirSync("/dev/fd").length, baseline, "five open/close cycles leave no fd behind");
});

test("a crash between the create and the write never leaves a short file at the final path; the next start sweeps the leftover temp", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "remote", "s-crash.sock");
	const secretPath = secretPathOf(sock);
	mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
	// A child performs the secret write and is killed (SIGKILL) mid-write, the way a crash does: no cleanup runs.
	const driver = join(root, "crash-writer.mts");
	writeFileSync(driver, [
		'import { writeSync } from "node:fs";',
		"const [secretPath, source] = process.argv.slice(2);",
		"const { writeSessionSecret } = await import(source);",
		"writeSessionSecret(secretPath, {",
		"	write: (fd, data) => {",
		"		const count = writeSync(fd, data.subarray(0, 10));",
		'		process.kill(process.pid, "SIGKILL");',
		"		return count;",
		"	},",
		"});",
		"",
	].join("\n"));
	const source = new URL("../src/handshake.ts", import.meta.url).href;
	const child = spawn(process.execPath, ["--experimental-strip-types", driver, secretPath, source], { stdio: ["ignore", "ignore", "pipe"] });
	let stderr = "";
	child.stderr!.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
	await new Promise<void>((resolve, reject) => {
		child.once("exit", (code, signal) => signal === "SIGKILL" ? resolve() : reject(new Error(`the writer did not crash mid-write (code ${code}, signal ${signal})${stderr ? `: ${stderr.trim()}` : ""}`)));
		child.once("error", reject);
	});
	assert.ok(!existsSync(secretPath), "no short file was left at the final path");
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "crash" }); // the leftover temp must not block it
	t.after(() => server.close());
	assert.equal(lstatSync(secretPath).size, 32, "the start wrote a fresh full secret");
	assert.ok(readdirSync(dirname(sock)).every((name) => !name.includes(".tmp")), "the stale temp of the crash was swept");
});

test("a 0-byte stale temp leftover does not block a later start and is swept away", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "remote", "s-tmp.sock");
	const secretPath = secretPathOf(sock);
	mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
	const stale = join(dirname(sock), "s-tmp.secret.0123456789abcdef.tmp");
	writeFileSync(stale, Buffer.alloc(0), { mode: 0o600 });
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "tmp" });
	t.after(() => server.close());
	assert.equal(lstatSync(secretPath).size, 32, "the start wrote its own secret");
	assert.ok(!existsSync(stale), "the stale temp of ours was removed");
});

test("a proof that arrives after the deadline is refused while the timer has not fired", async (t) => {
	let now = 1_000;
	const { sock } = await open(t, { authDeadlineMs: 2_000, now: () => now });
	const secret = readFileSync(secretPathOf(sock));
	const { lines, hostNonce, bridgeNonce } = await startAuth(t, sock, secret, basename(sock));
	now = 3_001; // past the deadline recorded at the accept, while the real timer is still far away
	lines.write({ t: "auth.proof", v: 1, mac: b64(mac(secret, "host", hostNonce, bridgeNonce, basename(sock))) });
	await lines.waitClosed();
	assert.equal(lines.lines.length, 0, "the late proof was refused without a frame");
});

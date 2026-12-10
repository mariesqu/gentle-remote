import assert from "node:assert/strict";
import { existsSync, rmSync, statSync } from "node:fs";
import { connect as rawConnect } from "node:net";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { BridgeServer, type BridgeServerOptions, resolveLockWaitMs, START_LOCK_WAIT_MS } from "../src/server.ts";
import { permissionResultFrame } from "../src/protocol.ts";
import { BridgeStartError, withSocketLock } from "../src/socket-path.ts";
import { scratchDir, TestClient, until } from "./support.ts";

async function open(t: TestContext, options: Partial<BridgeServerOptions> = {}): Promise<{ server: BridgeServer; sock: string; root: string }> {
	const root = scratchDir();
	const sock = join(root, "remote", "s-test.sock");
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "session-1", ...options });
	t.after(() => { server.close(); rmSync(root, { recursive: true, force: true }); });
	return { server, sock, root };
}
const connect = async (t: TestContext, sock: string) => {
	const client = await TestClient.connect(sock);
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
	return client;
};

test("the socket is private: dir 0700, socket 0600, owned by this user, path under the sun_path limit", async (t) => {
	const { sock } = await open(t);
	assert.equal(statSync(sock).mode & 0o777, 0o600);
	assert.equal(statSync(dirname(sock)).mode & 0o777, 0o700);
	assert.equal(statSync(sock).uid, process.getuid!());
	assert.ok(Buffer.byteLength(sock) < 104);
});

test("a connection gets hello with epoch, rev, oldest_rev and sessionId; an explicit hello is answered with the same state", async (t) => {
	const { server, sock } = await open(t, { state: () => ({ working: true, questionOpen: false }), clock: () => 1000 });
	assert.match(server.epoch, /^[0-9a-f]{16}$/);
	const client = await connect(t, sock);
	const hello = client.frames[0]!;
	assert.deepEqual(hello, { type: "hello", epoch: server.epoch, rev: 0, oldest_rev: 1, sessionId: "session-1", working: true, question_open: false });
	server.emit("agent", { state: "start" });
	const again = await client.request({ cmd: "hello" });
	assert.equal(again.type, "hello");
	assert.deepEqual([again.epoch, again.rev, again.oldest_rev, again.sessionId], [server.epoch, 1, 1, "session-1"]);
});

test("the hello reports the cwd and title the session gives and the last event time, which advances on events", async (t) => {
	let clock = 1000;
	const { server, sock } = await open(t, { state: () => ({ working: false, questionOpen: false, cwd: "/work/app", title: "Fix\nlogin" }), clock: () => clock });
	const client = await connect(t, sock);
	assert.deepEqual([client.frames[0]!.cwd, client.frames[0]!.title], ["/work/app", "Fix login"]);
	assert.ok(!("lastActivityMs" in client.frames[0]!), "no event yet: no activity is reported");
	clock = 2500;
	assert.ok(!("lastActivityMs" in await client.request({ cmd: "hello" })), "time passing is not activity");
	server.emit("message", { phase: "end" });
	assert.equal((await client.request({ cmd: "hello" })).lastActivityMs, 2500);
	clock = 4000;
	server.emit("agent", { state: "start" });
	assert.equal((await client.request({ cmd: "hello" })).lastActivityMs, 4000);
	assert.ok(!JSON.stringify(client.frames[0]).includes("phase"), "no event content in the hello");
});

test("a hello without session metadata has no cwd or title, and a throwing state reader does not break it", async (t) => {
	const { server, sock } = await open(t, { state: () => { throw new Error("stale ctx"); } });
	const client = await connect(t, sock);
	assert.ok(!("cwd" in client.frames[0]!) && !("title" in client.frames[0]!));
	assert.ok(!("lastActivityMs" in client.frames[0]!));
	server.emit("agent", { state: "start" });
	assert.equal(typeof (await client.request({ cmd: "hello" })).lastActivityMs, "number");
});

test("the hello carries the pending approvals the state gives, and has no field when there are none", async (t) => {
	const offers = [{ revision: 3, data: { request_id: "r1", type: "tool", digest: "ab" } }];
	let current: { revision: number; data: Record<string, unknown> }[] = offers;
	const { sock } = await open(t, { state: () => ({ working: true, questionOpen: true, approvals: current }) });
	const client = await connect(t, sock);
	assert.deepEqual(client.frames[0]!.approvals, offers);
	current = [];
	assert.ok(!("approvals" in await client.request({ cmd: "hello" })), "an empty list is omitted, so older fixtures stay as they are");
	current = [{ revision: -1, data: {} }, { revision: 1, data: [] as never }, { revision: 2, data: { ok: true } }];
	assert.deepEqual((await client.request({ cmd: "hello" })).approvals, [{ revision: 2, data: { ok: true } }]);
});

test("an event emitted with countsAsActivity=false does not set lastActivityMs", async (t) => {
	const { server, sock } = await open(t, { clock: () => 7 });
	const client = await connect(t, sock);
	server.emit("session", { phase: "start" }, false);
	assert.ok(!("lastActivityMs" in await client.request({ cmd: "hello" })));
	server.emit("session", { phase: "compact" });
	assert.equal((await client.request({ cmd: "hello" })).lastActivityMs, 7);
});

test("events stream in order with the epoch and a contiguous revision, to every client", async (t) => {
	const { server, sock } = await open(t);
	const a = await connect(t, sock);
	const b = await connect(t, sock);
	for (let i = 0; i < 20; i++) server.emit("message", { phase: "end", n: i });
	await until("both clients to see 20 events", () => a.events.length === 20 && b.events.length === 20);
	for (const client of [a, b]) {
		assert.deepEqual(client.events.map((e) => e.rev), Array.from({ length: 20 }, (_, i) => i + 1));
		assert.ok(client.events.every((e) => e.epoch === server.epoch && e.kind === "message"));
		assert.deepEqual(client.events.map((e) => e.data.n), Array.from({ length: 20 }, (_, i) => i));
	}
});

test("replay{after} returns the missing frames in order; after=rev is empty; a future or foreign request is an error", async (t) => {
	const { server, sock } = await open(t);
	const client = await connect(t, sock);
	for (let i = 0; i < 6; i++) server.emit("agent", { i });
	const some = await client.request({ cmd: "replay", after: 3 });
	assert.equal(some.type, "replay");
	assert.equal(some.gap, false);
	assert.deepEqual(some.frames.map((f: any) => f.rev), [4, 5, 6]);
	assert.ok(some.frames.every((f: any) => f.epoch === server.epoch && f.kind === "agent" && !("type" in f)));
	const none = await client.request({ cmd: "replay", after: 6 });
	assert.deepEqual([none.type, none.gap, none.frames], ["replay", false, []]);
	const future = await client.request({ cmd: "replay", after: 7 });
	assert.deepEqual([future.type, future.code], ["error", "invalid"]);
	for (const after of [-1, 1.5, "3", undefined]) {
		const bad = await client.request({ cmd: "replay", after });
		assert.deepEqual([bad.type, bad.code], ["error", "invalid"], String(after));
	}
	const stale = await client.request({ cmd: "replay", after: 1, epoch: "deadbeefdeadbeef" });
	assert.deepEqual([stale.type, stale.code], ["error", "stale_epoch"]);
	assert.equal(server.rev, 6, "no request changed the stream");
});

test("the replay ring is bounded by bytes: old frames are evicted, oldest_rev moves and replay reports gap:true", async (t) => {
	const { server, sock } = await open(t, { ringMaxBytes: 3000 });
	const filler = "x".repeat(200);
	for (let i = 0; i < 50; i++) server.emit("message", { filler });
	const stats = server.stats();
	assert.ok(stats.ringBytes <= 3000, `ring bytes ${stats.ringBytes}`);
	assert.ok(stats.ringFrames > 0 && stats.ringFrames < 50);
	const client = await connect(t, sock);
	const hello = client.frames[0]!;
	assert.equal(hello.rev, 50);
	assert.equal(hello.oldest_rev, 50 - stats.ringFrames + 1);
	const evicted = await client.request({ cmd: "replay", after: 0 });
	assert.deepEqual([evicted.type, evicted.gap, evicted.frames], ["replay", true, []]);
	const edge = await client.request({ cmd: "replay", after: hello.oldest_rev - 1 });
	assert.equal(edge.gap, false, "the oldest retained frame is still replayable");
	assert.equal(edge.frames.length, stats.ringFrames);
	assert.equal(edge.frames[0].rev, hello.oldest_rev);
});

test("permission_respond without a handler is read_only, like every command the bridge does not serve", async (t) => {
	const { sock } = await open(t);
	const client = await connect(t, sock);
	const reply = await client.request({ cmd: "permission_respond", device_fingerprint: "1".repeat(64), request: {} });
	assert.deepEqual([reply.type, reply.code], ["error", "read_only"]);
});

test("permission_respond goes to the injected handler, whose frame is the reply, answered on the command's id", async (t) => {
	const seen: Array<Record<string, unknown>> = [];
	const { server, sock } = await open(t, { permissions: (command) => { seen.push(command); return permissionResultFrame({ id: command.id as string, status: "resolved" }); } });
	const client = await connect(t, sock);
	const reply = await client.request({ cmd: "permission_respond", device_fingerprint: "1".repeat(64), request: { a: 1 } });
	assert.deepEqual(reply, { type: "permission_result", id: "c1", status: "resolved" });
	assert.deepEqual(seen.map((c) => [c.cmd, c.device_fingerprint]), [["permission_respond", "1".repeat(64)]]);
	assert.equal(server.rev, 0, "answering does not touch the stream");
	// The other mutating commands still never reach it.
	for (const cmd of ["prompt", "steer", "abort", "permission.resolve"]) assert.equal((await client.request({ cmd })).code, "read_only", cmd);
	assert.equal(seen.length, 1);
});

test("a handler that throws gets an invalid error frame and the connection stays usable", async (t) => {
	const { sock } = await open(t, { permissions: () => { throw new Error("boom with a secret"); } });
	const client = await connect(t, sock);
	const reply = await client.request({ cmd: "permission_respond" });
	assert.deepEqual([reply.type, reply.code, reply.id], ["error", "invalid", "c1"]);
	assert.ok(!JSON.stringify(reply).includes("secret"));
	assert.equal((await client.request({ cmd: "hello" })).type, "hello");
});

test("M1 is read-only: every command is rejected with an error, the connection stays usable and nothing changes", async (t) => {
	const { server, sock } = await open(t);
	const client = await connect(t, sock);
	for (const cmd of ["prompt", "steer", "abort", "permission.resolve"]) {
		const reply = await client.request({ cmd, text: "do it", decision: "allow" });
		assert.deepEqual([reply.type, reply.code], ["error", "read_only"], cmd);
	}
	assert.equal((await client.request({ cmd: "frobnicate" })).code, "unknown_command");
	client.socket.write("not json\n");
	await client.waitFor((frame) => frame.type === "error" && frame.code === "invalid" && !("id" in frame));
	assert.equal((await client.request({ cmd: "hello" })).type, "hello", "still usable");
	assert.equal(server.rev, 0);
	assert.equal(client.events.length, 0);
});

test("a command line over 64 KiB closes the connection; other clients are unaffected", async (t) => {
	const { server, sock } = await open(t);
	const bad = await connect(t, sock);
	const good = await connect(t, sock);
	bad.socket.write(`${"x".repeat(70 * 1024)}\n`);
	await bad.waitClosed();
	server.emit("agent", { state: "start" });
	await good.waitFor((frame) => frame.type === "event");
	assert.equal(server.stats().clients, 1);
});

test("clients beyond maxClients are refused", async (t) => {
	const { server, sock } = await open(t, { maxClients: 2 });
	await connect(t, sock);
	await connect(t, sock);
	// A raw socket: the refused peer never authenticates, so it is not a TestClient (which
	// speaks the ADR-0018 host role and writes the first frame).
	const third = rawConnect(sock);
	let refused = false;
	third.on("close", () => { refused = true; });
	third.on("error", () => { refused = true; }); // EPIPE: the bridge destroyed the socket
	t.after(() => third.destroy());
	await until("the refused client to be disconnected", () => refused);
	assert.equal(server.stats().clients, 2);
});

test("backpressure: a client that stops reading is dropped from the live stream with bounded buffering, then told about the gap", async (t) => {
	const limit = 256 * 1024;
	const { server, sock } = await open(t, { maxBufferedBytes: limit, ringMaxBytes: 1024 * 1024 });
	const slow = await connect(t, sock);
	const fast = await connect(t, sock);
	slow.socket.pause();
	const big = "y".repeat(100 * 1024);
	for (let i = 0; i < 100; i++) {
		server.emit("message", { big, i });
		await until("the fast client to keep up", () => fast.events.length === i + 1); // yields so only the stalled client backs up
	}
	const stats = server.stats();
	assert.ok(stats.bufferedBytes <= limit * 2, `buffered ${stats.bufferedBytes} stays bounded (limit ${limit} per client)`);
	assert.ok(stats.droppedFrames > 0, "frames were dropped for the stalled client");
	await until("the fast client to see everything", () => fast.events.length === 100);

	slow.socket.resume();
	const gap = await slow.waitFor((frame) => frame.type === "gap");
	assert.deepEqual([gap.epoch, gap.rev], [server.epoch, 100]);
	const lastSeen = slow.events.at(-1)?.rev ?? 0;
	assert.ok(lastSeen < 100, "the slow client missed events");
	const replay = await slow.request({ cmd: "replay", after: lastSeen });
	assert.equal(replay.type, "replay");
	assert.equal(replay.gap, true, "the ring (1 MiB) no longer holds the missing range: the client must resync");
	assert.equal(server.stats().clients, 2, "the slow client was not disconnected");
});

test("backpressure: after a short stall the marker lets the client replay the dropped range from the ring", async (t) => {
	const limit = 64 * 1024;
	const { server, sock } = await open(t, { maxBufferedBytes: limit });
	const slow = await connect(t, sock);
	slow.socket.pause();
	const filler = "z".repeat(20 * 1024);
	for (let i = 0; i < 40; i++) server.emit("message", { filler, i });
	slow.socket.resume();
	const gap = await slow.waitFor((frame) => frame.type === "gap");
	const lastSeen = slow.events.at(-1)?.rev ?? 0;
	const replay = await slow.request({ cmd: "replay", after: lastSeen });
	assert.equal(replay.gap, false);
	assert.deepEqual(replay.frames.map((f: any) => f.rev), Array.from({ length: gap.rev - lastSeen }, (_, i) => lastSeen + 1 + i));
});

test("close sends a session shutdown event then EOF, removes the socket and stops the stream; a reopen has a new epoch", async (t) => {
	const { server, sock } = await open(t);
	const client = await connect(t, sock);
	const firstEpoch = server.epoch;
	server.close({ kind: "session", data: { phase: "shutdown", reason: "new" } });
	await client.waitClosed();
	const last = client.events.at(-1)!;
	assert.deepEqual([last.kind, last.data], ["session", { phase: "shutdown", reason: "new" }]);
	assert.ok(!existsSync(sock), "socket file removed");
	assert.equal(server.emit("agent", {}), undefined, "a closed bridge emits nothing");
	const next = await BridgeServer.open({ sockPath: sock, sessionId: "session-1" });
	t.after(() => next.close());
	assert.notEqual(next.epoch, firstEpoch);
	assert.equal(next.rev, 0);
});

test("a second bridge on the same path fails loudly and never unlinks the live socket", async (t) => {
	const { server, sock } = await open(t);
	await assert.rejects(BridgeServer.open({ sockPath: sock, sessionId: "session-1" }), (error: unknown) => error instanceof BridgeStartError && error.code === "in_use");
	const client = await connect(t, sock);
	server.emit("agent", { state: "start" });
	await client.waitFor((frame) => frame.type === "event");
});

test("a single event larger than the per-client bound is delivered when nothing is queued and never leaves the client stuck dropping", async (t) => {
	const { server, sock } = await open(t, { maxBufferedBytes: 1000 });
	const client = await connect(t, sock);
	server.emit("message", { big: "q".repeat(5000) });
	await client.waitFor((frame) => frame.type === "event" && frame.rev === 1);
	await until("the queue to drain", () => server.stats().bufferedBytes === 0);
	server.emit("agent", { n: 2 });
	await client.waitFor((frame) => frame.type === "event" && frame.rev === 2);
	assert.equal(server.stats().droppedFrames, 0);
	assert.ok(!client.frames.some((frame) => frame.type === "gap"));
});

test("a replay answer larger than the per-client bound is delivered and the healthy client is not disconnected", async (t) => {
	const { server, sock } = await open(t, { maxBufferedBytes: 32 * 1024, ringMaxBytes: 1024 * 1024 });
	const client = await connect(t, sock);
	const filler = "r".repeat(40 * 1024);
	for (let i = 0; i < 20; i++) server.emit("message", { filler, i });
	await client.waitFor((frame) => frame.type === "gap"); // the burst overflowed the live bound
	client.socket.pause();
	// Two requests back to back while the first answer (~800 KiB) is still queued.
	client.socket.write(`${JSON.stringify({ cmd: "replay", id: "a", after: 0 })}\n${JSON.stringify({ cmd: "hello", id: "b" })}\n`);
	await until("both requests to be handled", () => server.stats().bufferedBytes > 600 * 1024);
	client.socket.resume();
	const replay = await client.waitFor((frame) => frame.id === "a");
	assert.deepEqual([replay.type, replay.gap, replay.frames.length], ["replay", false, 20]);
	assert.equal((await client.waitFor((frame) => frame.id === "b")).type, "hello");
	assert.equal(server.stats().clients, 1);
	assert.ok(!client.closed);
});

test("a peer that keeps asking for replays without reading is still disconnected", async (t) => {
	const { server, sock } = await open(t, { maxBufferedBytes: 32 * 1024, ringMaxBytes: 256 * 1024 });
	for (let i = 0; i < 6; i++) server.emit("message", { filler: "s".repeat(40 * 1024), i });
	const client = await connect(t, sock);
	client.socket.pause();
	const ask = JSON.stringify({ cmd: "replay", id: "x", after: 0 });
	for (let i = 0; i < 60 && !client.closed; i++) { client.socket.write(`${ask}\n`); await new Promise((resolve) => setTimeout(resolve, 5)); }
	await until("the abusive peer to be disconnected", () => server.stats().clients === 0);
	assert.ok(server.stats().bufferedBytes < 4 * 1024 * 1024);
});

test("an event that cannot be encoded does not advance the revision or break the stream", async (t) => {
	const { server, sock } = await open(t);
	const client = await connect(t, sock);
	const circular: Record<string, unknown> = {};
	circular.self = circular;
	assert.doesNotThrow(() => server.emit("agent", circular));
	server.emit("agent", { ok: true });
	await until("both events", () => client.events.length === 2);
	assert.deepEqual(client.events.map((e) => e.rev), [1, 2], "revisions stay contiguous");
	assert.deepEqual(client.events[0]!.data, { truncated: true });
	assert.equal(server.rev, 2);
	assert.equal((await client.request({ cmd: "replay", after: 0 })).frames.length, 2, "the ring has the same two events");
});

test("start waits for a briefly held socket lock (another session's stale-socket sweep) instead of failing in_use", async (t) => {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s-resumed.sock");
	// Hold the path's lock the way a sweep probing this socket does, for about the sweep probe timeout.
	let entered!: () => void;
	const inside = new Promise<void>((resolve) => { entered = resolve; });
	const held = withSocketLock(sock, async () => { entered(); await new Promise((resolve) => setTimeout(resolve, 300)); });
	await inside;
	const server = await BridgeServer.open({ sockPath: sock, sessionId: "resumed" });
	t.after(() => server.close());
	await held;
	assert.equal(statSync(sock).isSocket(), true, "the bridge bound its socket once the lock was released");
});

/** Holds the start lock of a fresh socket path for the rest of the test and returns that path. */
async function heldLock(t: TestContext): Promise<string> {
	const root = scratchDir();
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const sock = join(root, "s-busy.sock");
	let release!: () => void;
	let entered!: () => void;
	const inside = new Promise<void>((resolve) => { entered = resolve; });
	const held = withSocketLock(sock, () => new Promise<void>((resolve) => { release = resolve; entered(); }));
	t.after(async () => { release(); await held; });
	await inside;
	return sock;
}

/** Opens against a held lock; returns how long it took to fail with in_use. */
async function timeInUse(sockPath: string, lockWaitMs?: number): Promise<number> {
	const started = Date.now();
	await assert.rejects(BridgeServer.open({ sockPath, sessionId: "busy", lockWaitMs }), (error: unknown) => error instanceof BridgeStartError && error.code === "in_use");
	return Date.now() - started;
}

test("start still fails in_use when the lock stays held past the bounded wait", async (t) => {
	const waited = await timeInUse(await heldLock(t), 100);
	// The upper bound stays well below the default wait, so an ignored lockWaitMs would fail this test.
	assert.ok(waited >= 50 && waited < START_LOCK_WAIT_MS / 2, `the wait is bounded by lockWaitMs (${waited} ms)`);
});

test("without lockWaitMs the start waits the default before failing in_use (about 2 s of real time)", async (t) => {
	const waited = await timeInUse(await heldLock(t));
	assert.ok(waited >= START_LOCK_WAIT_MS * 0.75 && waited < START_LOCK_WAIT_MS * 2.5, `the default wait applies (${waited} ms)`);
});

test("lockWaitMs 0 and negative values fail at once; NaN and Infinity use the default", async (t) => {
	const sock = await heldLock(t);
	for (const value of [0, -5_000]) {
		const waited = await timeInUse(sock, value);
		assert.ok(waited < START_LOCK_WAIT_MS / 2, `lockWaitMs ${value} does not wait (${waited} ms)`);
	}
	assert.equal(resolveLockWaitMs(0), 0);
	assert.equal(resolveLockWaitMs(-5_000), 0);
	assert.equal(resolveLockWaitMs(250), 250);
	assert.equal(resolveLockWaitMs(undefined), START_LOCK_WAIT_MS);
	assert.equal(resolveLockWaitMs(Number.NaN), START_LOCK_WAIT_MS);
	assert.equal(resolveLockWaitMs(Number.POSITIVE_INFINITY), START_LOCK_WAIT_MS, "Infinity never means an unbounded wait");
});

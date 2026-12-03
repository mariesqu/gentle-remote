import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import test from "node:test";
import { BridgeStartError, clearStaleSocket, ensureSocketDir, sessionSocketPath, socketDir } from "../src/socket-path.ts";
import { scratchDir, until } from "./support.ts";

const SUN_PATH_LIMIT = 104;

test("socket path is per session, deterministic and below the sun_path limit for short and very long agent dirs", () => {
	const a = sessionSocketPath("/home/u/.pi/agent", "session-a");
	assert.equal(a, sessionSocketPath("/home/u/.pi/agent", "session-a"));
	assert.notEqual(a, sessionSocketPath("/home/u/.pi/agent", "session-b"), "two sessions never share a path");
	assert.match(a, /\/remote\/s-[0-9a-f]{12}\.sock$/);
	assert.ok(a.startsWith("/home/u/.pi/agent/remote/"), "short agent dirs keep the socket inside the agent dir");

	const longDir = `/${"x".repeat(150)}/agent`;
	const long = sessionSocketPath(longDir, "session-a");
	assert.ok(Buffer.byteLength(long) < SUN_PATH_LIMIT, `fallback fits sun_path (${Buffer.byteLength(long)})`);
	assert.equal(long, sessionSocketPath(longDir, "session-a"), "the fallback is deterministic so the host can recompute it");
	assert.notEqual(socketDir(longDir), socketDir(`/${"y".repeat(150)}/agent`), "different agent dirs do not share a fallback dir");
	assert.ok(Buffer.byteLength(sessionSocketPath("/a".repeat(45), "s")) < SUN_PATH_LIMIT, "boundary agent dir also fits");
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

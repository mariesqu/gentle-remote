import assert from "node:assert/strict";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { createBridgeExtension } from "../src/extension.ts";
import { sessionSocketPath } from "../src/socket-path.ts";
import { leaveBehindSocket, scratchDir, TestClient, until } from "./support.ts";

// Extension wiring against a fake pi: no Gentle Shell, no network. The e2e test covers the real one.

type Handler = (event: unknown, ctx: unknown) => unknown;
class FakePi {
	private readonly handlers = new Map<string, Handler[]>();
	on(name: string, handler: Handler): void { this.handlers.set(name, [...(this.handlers.get(name) ?? []), handler]); }
	async fire(name: string, event: unknown, ctx: unknown): Promise<void> { for (const handler of this.handlers.get(name) ?? []) await handler(event, ctx); }
	fireSync(name: string, event: unknown, ctx: unknown): void { for (const handler of this.handlers.get(name) ?? []) void handler(event, ctx); }
	names(): string[] { return [...this.handlers.keys()]; }
}

interface Ctx { hasUI: boolean; mode: string; sessionManager: { getSessionId: () => string; getCwd?: () => string; getSessionName?: () => string | undefined }; isIdle: () => boolean; ui: { notify: (message: string) => void } }

function setup(t: TestContext, options: { agentDir?: string; env?: NodeJS.ProcessEnv; failLifecycle?: boolean; clock?: () => number } = {}) {
	const root = scratchDir("gre-");
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const agentDir = options.agentDir ?? join(root, "agent");
	const env = options.env ?? {};
	const pi = new FakePi();
	const errors: string[] = [];
	const notices: string[] = [];
	const lifecycle: Array<{ kind: string; epoch: string; sessionId: string; sockPath: string }> = [];
	createBridgeExtension({ agentDir, env, clock: options.clock, onError: (m) => errors.push(m), onLifecycle: (e) => { if (options.failLifecycle && e.kind === "open") throw new Error("lifecycle boom"); lifecycle.push(e); } })(pi as never);
	const ctx = (sessionId: string, extra: Partial<Ctx> = {}): Ctx => ({
		hasUI: true, mode: "tui", sessionManager: { getSessionId: () => sessionId }, isIdle: () => true, ui: { notify: (m) => notices.push(m) }, ...extra,
	});
	const sock = (sessionId: string) => sessionSocketPath(agentDir, sessionId, env);
	const connect = async (sessionId: string) => {
		const client = await TestClient.connect(sock(sessionId));
		t.after(() => client.close());
		await client.waitFor((frame) => frame.type === "hello");
		return client;
	};
	t.after(() => pi.fireSync("session_shutdown", { reason: "quit" }, ctx("x")));
	return { pi, ctx, errors, notices, lifecycle, sock, connect, agentDir };
}

test("the extension subscribes to the session and agent events it streams", (t) => {
	const { pi } = setup(t);
	for (const name of ["session_start", "session_shutdown", "agent_start", "agent_settled", "message_start", "message_end", "tool_execution_start", "tool_execution_end", "ui_prompt_start", "ui_prompt_end", "session_compact", "session_compact_failed", "session_tree"]) {
		assert.ok(pi.names().includes(name), name);
	}
});

test("print mode without a UI never opens a socket", async (t) => {
	const { pi, ctx, lifecycle, sock, errors } = setup(t);
	await pi.fire("session_start", { reason: "startup" }, ctx("s1", { hasUI: false, mode: "print" }));
	assert.deepEqual(lifecycle, []);
	assert.deepEqual(errors, []);
	assert.ok(!existsSync(sock("s1")));
	// A headless non-print mode (rpc) still streams.
	await pi.fire("session_start", { reason: "startup" }, ctx("s2", { hasUI: false, mode: "rpc" }));
	assert.equal(lifecycle.filter((e) => e.kind === "open").length, 1);
});

test("events are redacted and clipped (surrogate safe) before they reach the socket", async (t) => {
	const { pi, ctx, connect } = setup(t);
	const c = ctx("s1");
	await pi.fire("session_start", { reason: "startup" }, c);
	const client = await connect("s1");
	pi.fireSync("message_end", { message: { role: "user", content: "use password=hunter2hunter2 and Bearer abcDEF1234567890xyz" } }, c);
	pi.fireSync("message_end", { message: { role: "assistant", content: [{ type: "text", text: "😀".repeat(1500) }] } }, c);
	pi.fireSync("tool_execution_start", { toolName: "bash", toolCallId: "t1", args: { command: "curl -H 'Authorization: Bearer abcDEF1234567890xyz' postgres://a:s3cr3tpass@h/db" } }, c);
	await until("three events", () => client.events.length === 3);
	const [user, assistant, tool] = client.events;
	assert.ok(!JSON.stringify(user).includes("hunter2hunter2") && !JSON.stringify(user).includes("abcDEF1234567890xyz"), JSON.stringify(user));
	assert.match(user!.data.text, /\[REDACTED\]/);
	assert.ok(assistant!.data.text.isWellFormed(), "no lone surrogate on the wire");
	assert.ok(assistant!.data.text.endsWith("…"));
	assert.ok(!JSON.stringify(tool).includes("abcDEF1234567890xyz") && !JSON.stringify(tool).includes("s3cr3tpass"), JSON.stringify(tool));
	assert.equal(tool!.data.toolName, "bash");
});

test("overlapping ui prompts keep question_open until the last one ends, and a stray end never goes negative", async (t) => {
	const { pi, ctx, connect } = setup(t);
	const c = ctx("s1");
	await pi.fire("session_start", { reason: "startup" }, c);
	const client = await connect("s1");
	const open = async () => (await client.request({ cmd: "hello" })).question_open;
	assert.equal(await open(), false);
	pi.fireSync("ui_prompt_start", { kind: "confirm", title: "a" }, c);
	pi.fireSync("ui_prompt_start", { kind: "select", title: "b" }, c);
	assert.equal(await open(), true);
	pi.fireSync("ui_prompt_end", {}, c);
	assert.equal(await open(), true, "one prompt is still open");
	pi.fireSync("ui_prompt_end", {}, c);
	assert.equal(await open(), false);
	pi.fireSync("ui_prompt_end", {}, c);
	pi.fireSync("ui_prompt_start", { kind: "confirm", title: "c" }, c);
	assert.equal(await open(), true, "a stray end did not leave a negative count");
	pi.fireSync("session_start", { reason: "new" }, c);
});

test("a session that shuts down while the socket is still binding never goes live", async (t) => {
	const { pi, ctx, lifecycle, sock } = setup(t);
	const c = ctx("s1");
	const starting = pi.fire("session_start", { reason: "startup" }, c);
	pi.fireSync("session_shutdown", { reason: "quit" }, c); // arrives before the bind finished
	await starting;
	assert.deepEqual(lifecycle.filter((e) => e.kind === "open"), [], "the stale open was discarded");
	await until("the discarded socket to be removed", () => !existsSync(sock("s1")));
});

test("a replaced session closes its predecessor's stream and starts a new epoch; a stale ctx is ignored", async (t) => {
	const { pi, ctx, lifecycle, connect } = setup(t);
	const first = ctx("s1");
	await pi.fire("session_start", { reason: "startup" }, first);
	const a = await connect("s1");
	await pi.fire("session_start", { reason: "new" }, ctx("s2"));
	await a.waitClosed();
	const opens = lifecycle.filter((e) => e.kind === "open");
	assert.equal(opens.length, 2);
	assert.notEqual(opens[0]!.epoch, opens[1]!.epoch);
	const b = await connect("s2");
	pi.fireSync("agent_start", {}, first); // the old session's context must not write into the new stream
	pi.fireSync("agent_start", {}, ctx("s2"));
	await b.waitFor((frame) => frame.type === "event" && frame.kind === "agent");
	assert.equal(b.events.filter((e) => e.kind === "agent").length, 1);
});

test("session_shutdown ends the stream with a clipped reason and removes the socket", async (t) => {
	const { pi, ctx, connect, sock } = setup(t);
	const c = ctx("s1");
	await pi.fire("session_start", { reason: "startup" }, c);
	const client = await connect("s1");
	await pi.fire("session_shutdown", { reason: "reload" }, c);
	await client.waitClosed();
	const last = client.events.at(-1)!;
	assert.deepEqual([last.kind, last.data], ["session", { phase: "shutdown", reason: "reload" }]);
	assert.ok(!existsSync(sock("s1")));
});

test("session start with its own kill -9 leftover succeeds, and the sweep then removes only another session's leftover", async (t) => {
	const { pi, ctx, sock, errors } = setup(t);
	mkdirSync(dirname(sock("own")), { recursive: true, mode: 0o700 });
	await leaveBehindSocket(sock("own"));
	await leaveBehindSocket(sock("other"));
	await pi.fire("session_start", { reason: "startup" }, ctx("own"));
	assert.deepEqual(errors, []);
	await until("the other session's leftover is swept", () => !existsSync(sock("other")));
	const client = await TestClient.connect(sock("own"));
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
});

test("the sweep still runs when a step after the bind throws", async (t) => {
	const { pi, ctx, sock, errors } = setup(t, { failLifecycle: true });
	mkdirSync(dirname(sock("own")), { recursive: true, mode: 0o700 });
	await leaveBehindSocket(sock("other"));
	await pi.fire("session_start", { reason: "startup" }, ctx("own"));
	assert.equal(errors.length, 1, "the failure is surfaced");
	assert.match(errors[0]!, /lifecycle boom/);
	await until("the other session's leftover is swept", () => !existsSync(sock("other")));
});

test("a startup failure is surfaced (onError and the UI), never thrown into the session", async (t) => {
	// A long agent dir needs the per-user temp fallback; with none available the bridge refuses to start.
	const { pi, ctx, errors, notices, lifecycle } = setup(t, { agentDir: `/${"x".repeat(150)}/agent`, env: {} });
	await assert.doesNotReject(pi.fire("session_start", { reason: "startup" }, ctx("s1")));
	assert.equal(errors.length, 1);
	assert.match(errors[0]!, /could not start/);
	assert.match(errors[0]!, /TMPDIR/);
	assert.equal(notices.length, 1);
	assert.deepEqual(lifecycle, []);
});

test("a missed ui_prompt_end does not leave question_open stuck: agent_settled and a new session reset it", async (t) => {
	const { pi, ctx, connect } = setup(t);
	const c = ctx("s1");
	await pi.fire("session_start", { reason: "startup" }, c);
	const client = await connect("s1");
	const open = async () => (await client.request({ cmd: "hello" })).question_open;
	pi.fireSync("ui_prompt_start", { kind: "confirm", title: "a" }, c);
	assert.equal(await open(), true);
	pi.fireSync("agent_settled", {}, c); // the end event was lost
	assert.equal(await open(), false, "settling the agent clears the prompt count");
	pi.fireSync("ui_prompt_start", { kind: "confirm", title: "b" }, c);
	assert.equal(await open(), true);
	await pi.fire("session_start", { reason: "reload" }, c);
	const again = await connect("s1");
	assert.equal((await again.request({ cmd: "hello" })).question_open, false, "a new session starts with no open prompt");
});

test("the hello carries the session's cwd, name and last activity, and an older session manager still works", async (t) => {
	let now = 1000;
	const { pi, ctx, connect } = setup(t, { clock: () => now });
	const c = ctx("s1", { sessionManager: { getSessionId: () => "s1", getCwd: () => "/work/app", getSessionName: () => "Fix login" } });
	await pi.fire("session_start", { reason: "startup" }, c);
	const client = await connect("s1");
	const first = client.frames[0]!;
	assert.deepEqual([first.cwd, first.title], ["/work/app", "Fix login"]);
	// The bridge's own session-start event is not activity: nothing is reported until a real event.
	assert.ok(!("lastActivityMs" in first));
	now = 5000;
	pi.fireSync("agent_start", {}, c);
	await until("an event", () => client.events.length === 1);
	assert.equal((await client.request({ cmd: "hello" })).lastActivityMs, 5000);
	now = 9000;
	pi.fireSync("agent_settled", {}, c);
	await until("a second event", () => client.events.length === 2);
	assert.equal((await client.request({ cmd: "hello" })).lastActivityMs, 9000);
	// No getCwd/getSessionName at all (older host), and an unnamed session: both fields are omitted.
	const bare = ctx("s2");
	await pi.fire("session_start", { reason: "startup" }, bare);
	const other = await connect("s2");
	assert.ok(!("cwd" in other.frames[0]!) && !("title" in other.frames[0]!));
	const unnamed = ctx("s3", { sessionManager: { getSessionId: () => "s3", getCwd: () => "/work/x", getSessionName: () => undefined } });
	await pi.fire("session_start", { reason: "startup" }, unnamed);
	const third = await connect("s3");
	assert.deepEqual([third.frames[0]!.cwd, "title" in third.frames[0]!], ["/work/x", false]);
});

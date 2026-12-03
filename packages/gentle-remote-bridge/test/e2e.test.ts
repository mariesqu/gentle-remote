import assert from "node:assert/strict";
import { existsSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { createHost, createWorld, bashCall } from "./harness.ts";
import { TestClient, until } from "./support.ts";

// End to end against a real pi AgentSession (faux model, no network) with the real Gentle AI
// extension. Run `pnpm run link-upstream` first (see scripts/link-upstream.mjs).

const settled = (client: TestClient, from = 0) => client.waitFor((f) => f.kind === "agent" && f.data.state === "settled" && client.frames.indexOf(f) >= from);

test("a live session streams ordered, epoch-stamped events over a private per-session socket", async (t) => {
	const world = createWorld(t);
	const host = await createHost(t, world, "one");
	await until("the bridge socket", () => existsSync(host.sock()));
	const sock = host.sock();
	assert.equal(statSync(sock).mode & 0o777, 0o600);
	assert.equal(statSync(dirname(sock)).mode & 0o777, 0o700);
	assert.equal(statSync(sock).uid, process.getuid!());
	assert.ok(Buffer.byteLength(sock) < 104);

	const client = await TestClient.connect(sock);
	t.after(() => client.close());
	const hello = await client.waitFor((f) => f.type === "hello");
	assert.equal(hello.sessionId, host.runtime.session.sessionId);
	assert.match(hello.epoch, /^[0-9a-f]{16}$/);
	assert.equal(hello.oldest_rev, 1);
	assert.ok(hello.rev >= 1, "the session start event is already in the stream");

	host.script.push(bashCall("echo ok"));
	await host.runtime.session.prompt("run a command");
	await settled(client);
	const events = client.events;
	assert.deepEqual(events.map((e) => e.rev), events.map((_, i) => events[0]!.rev + i), "revisions are contiguous");
	assert.ok(events.every((e) => e.epoch === hello.epoch));
	for (const kind of ["agent", "message", "tool_execution"]) assert.ok(events.some((e) => e.kind === kind), `has ${kind} events`);
	assert.ok(events.some((e) => e.kind === "message" && e.data.role === "assistant" && e.data.text === "done"));
	assert.ok(events.some((e) => e.kind === "tool_execution" && e.data.phase === "start" && e.data.toolName === "bash"));
	assert.ok(events.some((e) => e.kind === "tool_execution" && e.data.phase === "end" && e.data.isError === false));

	const replay = await client.request({ cmd: "replay", after: events[2]!.rev });
	assert.equal(replay.gap, false);
	assert.equal(replay.frames[0].rev, events[3]!.rev);
});

test("M1 is read-only: socket commands are refused and never reach the model", async (t) => {
	const world = createWorld(t);
	const host = await createHost(t, world, "ro");
	await until("the bridge socket", () => existsSync(host.sock()));
	const client = await TestClient.connect(host.sock());
	t.after(() => client.close());
	await client.waitFor((f) => f.type === "hello");
	for (const cmd of ["prompt", "steer", "abort", "permission.resolve"]) {
		const reply = await client.request({ cmd, text: "say hi", decision: "allow" });
		assert.deepEqual([reply.type, reply.code], ["error", "read_only"], cmd);
	}
	assert.equal(host.requests, 0);
	assert.ok(host.runtime.session.isIdle);
});

test("ui prompts are streamed and reflected in hello", async (t) => {
	const world = createWorld(t);
	const host = await createHost(t, world, "ui");
	await until("the bridge socket", () => existsSync(host.sock()));
	const client = await TestClient.connect(host.sock());
	t.after(() => client.close());
	assert.equal((await client.waitFor((f) => f.type === "hello")).question_open, false);
	const runner = host.runtime.session.extensionRunner;
	await runner.emit({ type: "ui_prompt_start", reason: "ui_prompt", kind: "select", title: "Pick one" } as never);
	const start = await client.waitFor((f) => f.kind === "ui_prompt" && f.data.phase === "start");
	assert.deepEqual([start.data.kind, start.data.title], ["select", "Pick one"]);
	assert.equal((await client.request({ cmd: "hello" })).question_open, true);
	await runner.emit({ type: "ui_prompt_end", reason: "ui_prompt" } as never);
	await client.waitFor((f) => f.kind === "ui_prompt" && f.data.phase === "end");
	assert.equal((await client.request({ cmd: "hello" })).question_open, false);
});

test("/new, session switch and reload close the stream with a shutdown event and reopen with a new epoch", async (t) => {
	const world = createWorld(t);
	const host = await createHost(t, world, "life");
	await until("the bridge socket", () => existsSync(host.sock()));
	const firstSock = host.sock();
	const firstFile = host.runtime.session.sessionFile!;
	const firstSessionId = host.runtime.session.sessionId;
	const epochs: string[] = [];
	const clients: TestClient[] = [];
	t.after(() => clients.forEach((client) => client.close()));
	const connectFresh = async () => {
		await until("the socket", () => existsSync(host.sock()));
		const client = await TestClient.connect(host.sock());
		clients.push(client);
		const hello = await client.waitFor((f) => f.type === "hello");
		epochs.push(hello.epoch);
		return { client, hello };
	};
	let current = await connectFresh();
	await host.runtime.session.prompt("persist this session so it can be switched back to");

	const replace = async (label: string, change: () => Promise<unknown>) => {
		const previous = current.client;
		const oldSock = host.sock();
		await change();
		await host.bind();
		await previous.waitClosed();
		const last = previous.events.at(-1)!;
		assert.deepEqual([last.kind, last.data.phase], ["session", "shutdown"], `${label}: the old stream ends with a shutdown event`);
		current = await connectFresh();
		assert.equal(new Set(epochs).size, epochs.length, `${label}: the epoch is new`);
		assert.equal(current.hello.rev >= 1, true);
		if (oldSock !== host.sock()) assert.ok(!existsSync(oldSock), `${label}: the old session's socket is gone`);
		return current.hello;
	};
	const afterNew = await replace("new", () => host.runtime.newSession());
	assert.notEqual(afterNew.sessionId, firstSessionId);
	assert.notEqual(host.sock(), firstSock, "a different session has a different socket");
	const afterSwitch = await replace("switch", () => host.runtime.switchSession(firstFile));
	assert.equal(afterSwitch.sessionId, firstSessionId);
	assert.equal(host.sock(), firstSock);
	await replace("reload", () => host.runtime.session.reload());
	assert.equal(statSync(host.sock()).mode & 0o777, 0o600);
	const opens = host.lifecycle.filter((e) => e.kind === "open").length;
	const closes = host.lifecycle.filter((e) => e.kind === "close").length;
	assert.equal(opens, closes + 1, "exactly one bridge is live at a time");
});

test("two sessions in one agentDir get separate sockets, epochs and streams and do not interfere", async (t) => {
	const world = createWorld(t);
	const a = await createHost(t, world, "a");
	const b = await createHost(t, world, "b");
	await until("both sockets", () => existsSync(a.sock()) && existsSync(b.sock()));
	assert.notEqual(a.sock(), b.sock());
	assert.equal(dirname(a.sock()), dirname(b.sock()), "same agentDir");
	const ca = await TestClient.connect(a.sock());
	const cb = await TestClient.connect(b.sock());
	t.after(() => { ca.close(); cb.close(); });
	const ha = await ca.waitFor((f) => f.type === "hello");
	const hb = await cb.waitFor((f) => f.type === "hello");
	assert.notEqual(ha.epoch, hb.epoch);
	assert.notEqual(ha.sessionId, hb.sessionId);

	await a.runtime.session.prompt("only for a");
	await settled(ca);
	assert.ok(ca.events.some((e) => e.kind === "message" && e.data.role === "assistant"));
	assert.ok(!cb.events.some((e) => e.kind === "message"), "a's events never reach b's clients");
	assert.equal(b.requests, 0);

	// Replacing a's session (/new) must not touch b's socket, stream or epoch.
	await a.runtime.newSession();
	await a.bind();
	await ca.waitClosed();
	assert.ok(existsSync(b.sock()), "b's socket survives a's replacement");
	await b.runtime.session.prompt("now b");
	await settled(cb);
	assert.ok(cb.events.every((e) => e.epoch === hb.epoch), "b kept its epoch");

	// Closing a entirely leaves b serving.
	await a.dispose();
	assert.ok(existsSync(b.sock()));
	assert.equal((await cb.request({ cmd: "hello" })).epoch, hb.epoch);
});

test("a bind failure is surfaced to the user and the session keeps working", async (t) => {
	const world = createWorld(t);
	writeFileSync(join(world.agentDir, "remote"), "in the way"); // the socket dir cannot be created
	const host = await createHost(t, world, "fail");
	assert.equal(host.errors.length, 1, "reported once through onError");
	assert.match(host.errors[0]!, /gentle-remote-bridge could not start/);
	assert.deepEqual(host.notices, host.errors, "and shown in the UI");
	assert.ok(!host.lifecycle.some((e) => e.kind === "open"));
	await host.runtime.session.prompt("still works");
	assert.ok(host.requests >= 1, "the session runs without the bridge");
});

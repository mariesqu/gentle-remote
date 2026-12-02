import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { fauxAssistantMessage, fauxProvider, fauxToolCall, type AssistantMessage, type FauxResponseFactory } from "@earendil-works/pi-ai";
import {
	createAgentSessionFromServices,
	createAgentSessionRuntime,
	createAgentSessionServices,
	ModelRuntime,
	SessionManager,
	SettingsManager,
	type AgentSessionRuntime,
	type ExtensionAPI,
	type ExtensionContext,
} from "@earendil-works/pi-coding-agent";
import { createGentleAiExtension } from "../.upstream/gentle-shell/extensions/gentle-ai.ts";
import { createBridgeExtension, bridgeSocketPath } from "./bridge-extension.ts";
import { BridgeClient } from "./client.ts";

// THROWAWAY end-to-end proof, no paid model calls: a real pi AgentSession with a faux
// provider, the real Gentle AI extension (with the spike approval hook) and the spike
// bridge extension, driven by a Node socket client. Scratch lives under ./scratch
// (git-ignored); the user's real agent home is never touched.

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRATCH = join(HERE, "scratch");
const git = (cwd: string, ...args: string[]) => execFileSync("git", ["-c", "user.name=spike", "-c", "user.email=spike@example.invalid", ...args], { cwd, encoding: "utf8" });
const until = async (label: string, condition: () => boolean, ms = 5000) => {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
		await new Promise((resolve) => setTimeout(resolve, 10));
	}
};

interface Dialog { title: string; options: string[]; resolve(value: string | undefined): void; aborted: boolean }

interface Host {
	runtime: AgentSessionRuntime;
	agentDir: string;
	project: string;
	remote: string;
	sock: string;
	dialogs: Dialog[];
	probes: Array<{ pi: ExtensionAPI; ctx: ExtensionContext }>;
	lifecycle: Array<{ kind: string; epoch: string }>;
	script: AssistantMessage[];
	requests: number;
	summaries: number;
	gate: { reached: () => void; released: Promise<void> } | undefined;
	bind(): Promise<void>;
}

async function createHost(t: TestContext): Promise<Host> {
	mkdirSync(SCRATCH, { recursive: true });
	const root = realpathSync(mkdtempSync(join(SCRATCH, "h-")));
	const agentDir = join(root, "a");
	const project = join(root, "p");
	const remote = join(root, "r.git");
	const config = join(root, "c");
	for (const dir of [agentDir, project, config]) mkdirSync(dir, { recursive: true });
	git(project, "init", "--quiet", "-b", "main");
	writeFileSync(join(project, "f.txt"), "x");
	git(project, "add", "f.txt");
	git(project, "commit", "--quiet", "-m", "init");
	execFileSync("git", ["init", "--quiet", "--bare", remote]);
	git(project, "remote", "add", "origin", remote);

	const bindings = { PI_CODING_AGENT_DIR: agentDir, GENTLE_PI_AGENT_HOME: agentDir, GENTLE_PI_CONFIG_HOME: config, PI_CODING_AGENT_SESSION_DIR: join(root, "s") };
	const previous = Object.fromEntries(Object.keys(bindings).map((key) => [key, process.env[key]]));
	Object.assign(process.env, bindings);
	t.after(() => {
		for (const [key, value] of Object.entries(previous)) if (value === undefined) delete process.env[key]; else process.env[key] = value;
	});

	const host = { agentDir, project, remote, sock: bridgeSocketPath(agentDir), dialogs: [], probes: [], lifecycle: [], script: [], requests: 0, summaries: 0, gate: undefined } as unknown as Host;
	const faux = fauxProvider({ provider: "spike-faux" });
	const respond: FauxResponseFactory = async (context) => {
		faux.appendResponses([respond]);
		const system = context.messages.filter((message) => message.role === "system").map((message) => JSON.stringify(message.content)).join("\n");
		if (/summar/i.test(system) || /<conversation>/.test(JSON.stringify(context.messages))) {
			host.summaries += 1;
			const gate = host.gate;
			host.gate = undefined;
			if (gate) { gate.reached(); await gate.released; }
			return fauxAssistantMessage("## Summary\nnothing important");
		}
		host.requests += 1;
		const last = context.messages[context.messages.length - 1] as { role?: string } | undefined;
		if (last?.role === "toolResult") return fauxAssistantMessage("done");
		return host.script.shift() ?? fauxAssistantMessage("acknowledged");
	};
	faux.setResponses([respond]);
	const modelRuntime = await ModelRuntime.create({ authPath: join(agentDir, "auth.json"), modelsPath: null, modelsStorePath: join(agentDir, "models-store.json"), allowModelNetwork: false });
	modelRuntime.registerNativeProvider(faux.provider);
	await modelRuntime.setRuntimeApiKey(faux.provider.id, "faux-key");
	const model = faux.getModel();
	const settingsManager = SettingsManager.inMemory({ compaction: { enabled: false, keepRecentTokens: 1 }, retry: { enabled: false }, cacheWarming: "off", packages: [] } as never);

	const probe = (pi: ExtensionAPI) => { pi.on("session_start", (_event, ctx) => { host.probes.push({ pi, ctx }); }); };
	const gentleAi = (pi: ExtensionAPI) => createGentleAiExtension({ nativeReviewCli: null, candidateViews: null, processEnv: bindings, resolveTelemetryTriggerBinary: () => { throw new Error("fixture"); } } as never)(pi);
	const bridge = createBridgeExtension({ env: bindings, heldPollMs: 20, onLifecycle: (event) => host.lifecycle.push({ kind: event.kind, epoch: event.epoch }) });

	const runtime = await createAgentSessionRuntime(async ({ cwd, sessionManager, sessionStartEvent }) => {
		const services = await createAgentSessionServices({
			cwd, agentDir, modelRuntime, settingsManager,
			resourceLoaderOptions: { noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true, extensionFactories: [probe, gentleAi, bridge] },
		});
		return { ...(await createAgentSessionFromServices({ services, sessionManager, sessionStartEvent, model, tools: ["bash"] })), services, diagnostics: services.diagnostics };
	}, { cwd: project, agentDir, sessionManager: SessionManager.create(project) });
	host.runtime = runtime;

	// A TUI stand-in: dialogs stay open until a test answers them or their signal aborts.
	const dialog = (title: string, options: string[], opts?: { signal?: AbortSignal }) => new Promise<string | undefined>((resolve) => {
		const entry: Dialog = { title, options, aborted: false, resolve };
		opts?.signal?.addEventListener("abort", () => { entry.aborted = true; resolve(undefined); }, { once: true });
		host.dialogs.push(entry);
	});
	const noop = () => undefined;
	const ui: Record<string, unknown> = { select: dialog, confirm: async (title: string, message: string, opts?: { signal?: AbortSignal }) => (await dialog(`${title}\n${message}`, ["Yes", "No"], opts)) === "Yes", theme: {} };
	for (const key of ["input", "notify", "onTerminalInput", "setStatus", "setWorkingMessage", "setWorkingVisible", "setWorkingIndicator", "setHiddenThinkingLabel", "setWidget", "setFooter", "setHeader", "setTitle", "custom", "pasteToEditor", "setEditorText", "getEditorText", "editor", "addAutocompleteProvider", "setEditorComponent", "getEditorComponent", "getAllThemes", "getTheme", "setTheme", "getToolsExpanded", "setToolsExpanded"]) ui[key] = noop;
	host.bind = async () => { await runtime.session.bindExtensions({ uiContext: ui as never, mode: "tui" as never, onError: (error) => { throw new Error(String(error.error)); } }); };
	await host.bind();
	t.after(async () => {
		try { await runtime.session.abort(); } catch { /* idle */ }
		try { await runtime.dispose(); } catch { /* already down */ }
		rmSync(root, { recursive: true, force: true });
	});
	await until("the bridge socket", () => existsSync(host.sock));
	return host;
}

const bashCall = (command: string) => fauxAssistantMessage([fauxToolCall("bash", { command })], { stopReason: "toolUse" });
const tick = () => new Promise((resolve) => setTimeout(resolve, 60));

test("socket is private, authenticated by filesystem ownership, and streams ordered events with epoch and revision", async (t) => {
	const host = await createHost(t);
	assert.equal(statSync(host.sock).mode & 0o777, 0o600, "socket mode 0600");
	assert.equal(statSync(dirname(host.sock)).mode & 0o777, 0o700, "remote dir mode 0700");
	assert.equal(statSync(host.sock).uid, process.getuid!());
	assert.ok(host.sock.length < 104, `socket path fits sun_path (${host.sock.length})`);
	const client = await BridgeClient.connect(host.sock);
	t.after(() => client.close());
	const hello = await client.waitFor((frame) => frame.type === "hello");
	assert.match(hello.epoch, /^[0-9a-f]{16}$/);
	const reply = await client.request({ cmd: "prompt", text: "say hi", epoch: hello.epoch });
	assert.equal(reply.ok, true, JSON.stringify(reply));
	await client.waitFor((frame) => frame.kind === "agent" && frame.data.state === "settled");
	const events = client.events;
	assert.ok(events.length >= 4);
	assert.deepEqual(events.map((e) => e.rev), events.map((_, i) => events[0]!.rev + i), "revisions are contiguous");
	assert.ok(events.every((e) => e.epoch === hello.epoch));
	for (const kind of ["agent", "message"]) assert.ok(events.some((e) => e.kind === kind), `has ${kind} events`);
	assert.ok(events.some((e) => e.kind === "message" && e.data.role === "assistant" && e.data.text === "acknowledged"));
	const replay = await client.request({ cmd: "replay", after: events[1]!.rev });
	assert.equal(replay.ok, true);
	assert.deepEqual(replay.frames.map((f: any) => f.rev), events.slice(2).map((e) => e.rev).filter((r) => r <= replay.frames.at(-1).rev));
	const stale = await client.request({ cmd: "abort", epoch: "deadbeefdeadbeef" });
	assert.deepEqual([stale.ok, stale.error], [false, "stale_epoch"]);
});

test("command guards: no ! or / commands, size limit, held during compaction, refused while a question is open", async (t) => {
	const host = await createHost(t);
	const client = await BridgeClient.connect(host.sock);
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
	for (const text of ["!ls", "  !ls", "/new", "/gentle:status"]) {
		const reply = await client.request({ cmd: "prompt", text });
		assert.deepEqual([reply.ok, reply.error], [false, "terminal_command"], text);
	}
	assert.equal((await client.request({ cmd: "prompt", text: "" })).error, "invalid");
	assert.equal((await client.request({ cmd: "prompt", text: "x".repeat(4001) })).error, "too_long");
	assert.equal(host.requests, 0, "refused prompts never reached the model");

	// A real manual compaction (the faux summarizer is held open): the prompt is held, then delivered.
	assert.equal((await client.request({ cmd: "prompt", text: "some history" })).ok, true);
	await until("history turn", () => host.requests >= 1 && host.runtime.session.isIdle);
	let reached!: () => void;
	let release!: () => void;
	const reachedPromise = new Promise<void>((resolve) => { reached = resolve; });
	host.gate = { reached, released: new Promise<void>((resolve) => { release = resolve; }) };
	const turnsBefore = host.requests;
	const compaction = host.runtime.session.compact();
	await reachedPromise;
	const held = await client.request({ cmd: "prompt", text: "after compaction" });
	assert.deepEqual([held.ok, held.queued, held.after], [true, true, "compaction"]);
	assert.equal((await client.request({ cmd: "prompt", text: "second" })).error, "session_compacting");
	await tick();
	assert.equal(host.requests, turnsBefore, "held while compacting");
	release();
	await compaction;
	await until("the held prompt reaches the model", () => host.requests > turnsBefore);
	const runner = host.runtime.session.extensionRunner;

	// A question open in the terminal (ui prompt) blocks remote prompts.
	await until("idle", () => host.runtime.session.isIdle);
	await runner.emit({ type: "ui_prompt_start", reason: "ui_prompt", kind: "select", title: "Pick one" } as never);
	assert.equal((await client.request({ cmd: "prompt", text: "hello" })).error, "question_open");
	await runner.emit({ type: "ui_prompt_end", reason: "ui_prompt" } as never);
	assert.equal((await client.request({ cmd: "prompt", text: "hello" })).ok, true);
});

test("abort from a socket callback interrupts a running turn", async (t) => {
	const host = await createHost(t);
	const client = await BridgeClient.connect(host.sock);
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
	host.script.push(bashCall("sleep 30"));
	assert.equal((await client.request({ cmd: "prompt", text: "run something slow" })).ok, true);
	await client.waitFor((frame) => frame.kind === "tool_execution" && frame.data.phase === "start");
	assert.equal((await client.request({ cmd: "abort" })).ok, true);
	await until("the turn to stop", () => host.runtime.session.isIdle, 8000);
	await client.waitFor((frame) => frame.kind === "agent" && frame.data.state === "settled");
});

test("a remote approval resolves the real Normal-mode permission prompt; terminal and first-wins still hold", async (t) => {
	const host = await createHost(t);
	const client = await BridgeClient.connect(host.sock);
	t.after(() => client.close());
	await client.waitFor((frame) => frame.type === "hello");
	const remoteRefs = () => git(host.remote, "for-each-ref", "--format=%(refname)");
	const push = (branch: string) => ["git", "push", "origin", `HEAD:refs/heads/${branch}`].join(" ");
	const pendingRequest = async (n: number) => (await client.waitFor((f) => f.kind === "ui_prompt" && f.data.phase === "permission_request" && client.events.filter((e) => e.data.phase === "permission_request").indexOf(f) === n)).data;

	// 1. remote allow
	host.script.push(bashCall(push("allowed")));
	await client.request({ cmd: "prompt", text: "publish the allowed branch" });
	const first = await pendingRequest(0);
	assert.match(first.digest, /^[0-9a-f]{64}$/);
	assert.equal(host.dialogs.length, 1, "the terminal dialog is open too");
	assert.equal((await client.request({ cmd: "prompt", text: "while asking" })).error, "question_open");
	assert.equal((await client.request({ cmd: "permission.resolve", requestId: first.requestId, nonce: "00", digest: first.digest, decision: "allow" })).error, "mismatch");
	assert.equal((await client.request({ cmd: "permission.resolve", requestId: first.requestId, nonce: first.nonce, digest: first.digest, decision: "allow" })).ok, true);
	await client.waitFor((f) => f.kind === "ui_prompt" && f.data.phase === "permission_closed" && f.data.state === "approved");
	await until("idle after approval", () => host.runtime.session.isIdle);
	assert.ok(host.dialogs[0]!.aborted, "the terminal dialog was dismissed");
	assert.ok(remoteRefs().includes("refs/heads/allowed"), "the approved tool call ran");
	assert.equal((await client.request({ cmd: "permission.resolve", requestId: first.requestId, nonce: first.nonce, digest: first.digest, decision: "deny" })).error, "no_pending");

	// 2. remote deny
	host.script.push(bashCall(push("denied")));
	await client.request({ cmd: "prompt", text: "publish the denied branch" });
	const second = await pendingRequest(1);
	assert.equal((await client.request({ cmd: "permission.resolve", requestId: second.requestId, nonce: second.nonce, digest: second.digest, decision: "deny" })).ok, true);
	await until("idle after denial", () => host.runtime.session.isIdle);
	assert.ok(!remoteRefs().includes("refs/heads/denied"), "the denied tool call did not run");

	// 3. terminal answers first: a late remote answer is refused
	host.script.push(bashCall(push("terminal")));
	await client.request({ cmd: "prompt", text: "publish the terminal branch" });
	const third = await pendingRequest(2);
	const dialog = host.dialogs[2]!;
	assert.deepEqual(dialog.options.slice(0, 1), ["Allow once"]);
	dialog.resolve("Allow once");
	await client.waitFor((f) => f.kind === "ui_prompt" && f.data.phase === "permission_closed" && f.data.requestId === third.requestId);
	const late = await client.request({ cmd: "permission.resolve", requestId: third.requestId, nonce: third.nonce, digest: third.digest, decision: "deny" });
	assert.equal(late.ok, false);
	await until("idle after terminal approval", () => host.runtime.session.isIdle);
	assert.ok(remoteRefs().includes("refs/heads/terminal"), "the terminal approval ran the call");
});

test("lifecycle: /new, session switch and reload replace the extension instance; stale pi/ctx throw, the new bridge takes over", async (t) => {
	const host = await createHost(t);
	const epochs: string[] = [];
	const clients: BridgeClient[] = [];
	const connectFresh = async () => {
		const client = await BridgeClient.connect(host.sock);
		clients.push(client);
		const hello = await client.waitFor((frame) => frame.type === "hello");
		epochs.push(hello.epoch);
		return { client, hello };
	};
	t.after(() => clients.forEach((client) => client.close()));
	const first = await connectFresh();
	const firstFile = host.runtime.session.sessionFile;
	const firstSessionId = first.hello.sessionId;
	assert.equal((await first.client.request({ cmd: "prompt", text: "before new" })).ok, true);
	await until("idle", () => host.runtime.session.isIdle);

	const check = async (label: string, replace: () => Promise<unknown>) => {
		const staleBefore = host.probes.at(-1)!;
		const previous = clients.at(-1)!;
		await replace();
		await host.bind();
		await previous.waitClosed();
		await until(`${label}: the new socket`, () => existsSync(host.sock));
		// The old extension instance's pi/ctx are stale: using them from a socket callback would throw.
		assert.throws(() => staleBefore.pi.sendUserMessage("stale"), undefined, `${label}: stale pi.sendUserMessage`);
		assert.throws(() => staleBefore.ctx.abort(), undefined, `${label}: stale ctx.abort`);
		const next = await connectFresh();
		assert.notEqual(next.hello.epoch, epochs.at(-2), `${label}: new epoch`);
		const before = host.requests;
		assert.equal((await next.client.request({ cmd: "prompt", text: `after ${label}` })).ok, true);
		await until(`${label}: the new session answers`, () => host.requests > before && host.runtime.session.isIdle);
		return next.hello;
	};

	const afterNew = await check("new", () => host.runtime.newSession());
	assert.notEqual(afterNew.sessionId, firstSessionId);
	const afterSwitch = await check("switch", () => host.runtime.switchSession(firstFile!));
	assert.equal(afterSwitch.sessionId, firstSessionId);
	await check("reload", () => host.runtime.session.reload());
	assert.equal(new Set(epochs).size, epochs.length, "every replacement gets a fresh epoch");
	assert.equal(statSync(host.sock).mode & 0o777, 0o600);
	assert.deepEqual(host.lifecycle.map((e) => e.kind).filter((kind) => kind === "open").length, host.lifecycle.filter((e) => e.kind === "close").length + 1, "one live bridge at a time");
});

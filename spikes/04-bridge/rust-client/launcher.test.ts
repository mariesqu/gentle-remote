import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { execFileSync } from "node:child_process";
import { fauxAssistantMessage, fauxProvider, fauxToolCall, type AssistantMessage, type FauxResponseFactory } from "@earendil-works/pi-ai";
import {
	createAgentSessionFromServices, createAgentSessionRuntime, createAgentSessionServices, ModelRuntime, SessionManager, SettingsManager,
	type AgentSessionRuntime, type ExtensionAPI,
} from "@earendil-works/pi-coding-agent";
import { createGentleAiExtension } from "../../.upstream/gentle-shell/extensions/gentle-ai.ts";
import { createBridgeExtension, bridgeSocketPath } from "../bridge-extension.ts";
import { BridgeClient } from "../client.ts";

// THROWAWAY (T6): starts the same faux-model harness as ../e2e.test.ts (copied and trimmed), then
// runs the Rust client binary against the live bridge socket. No network, no paid model calls.
// Prerequisite: `cargo build` in this directory.

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRATCH = join(HERE, "scratch");
const BIN = join(HERE, "target", "debug", "bridge-client");
const run = promisify(execFile);
const until = async (label: string, condition: () => boolean, ms = 5000) => {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
		await new Promise((resolve) => setTimeout(resolve, 10));
	}
};

interface Host { bind(): Promise<void>; runtime: AgentSessionRuntime; sock: string; script: AssistantMessage[]; requests: number }

async function createHost(t: TestContext): Promise<Host> {
	mkdirSync(SCRATCH, { recursive: true });
	const root = realpathSync(mkdtempSync(join(SCRATCH, "h-")));
	const agentDir = join(root, "a");
	const project = join(root, "p");
	const config = join(root, "c");
	for (const dir of [agentDir, project, config]) mkdirSync(dir, { recursive: true });
	const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=spike", "-c", "user.email=spike@example.invalid", ...args], { cwd: project, encoding: "utf8" });
	git("init", "--quiet", "-b", "main");
	writeFileSync(join(project, "f.txt"), "x");
	git("add", "f.txt");
	git("commit", "--quiet", "-m", "init");

	const bindings = { PI_CODING_AGENT_DIR: agentDir, GENTLE_PI_AGENT_HOME: agentDir, GENTLE_PI_CONFIG_HOME: config, PI_CODING_AGENT_SESSION_DIR: join(root, "s") };
	const previous = Object.fromEntries(Object.keys(bindings).map((key) => [key, process.env[key]]));
	Object.assign(process.env, bindings);
	t.after(() => { for (const [key, value] of Object.entries(previous)) if (value === undefined) delete process.env[key]; else process.env[key] = value; });

	const host = { sock: bridgeSocketPath(agentDir), script: [], requests: 0 } as unknown as Host;
	const faux = fauxProvider({ provider: "spike-faux" });
	const respond: FauxResponseFactory = async (context) => {
		faux.appendResponses([respond]);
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
	const gentleAi = (pi: ExtensionAPI) => createGentleAiExtension({ nativeReviewCli: null, candidateViews: null, processEnv: bindings, resolveTelemetryTriggerBinary: () => { throw new Error("fixture"); } } as never)(pi);
	const bridge = createBridgeExtension({ env: bindings, heldPollMs: 20 });
	const runtime = await createAgentSessionRuntime(async ({ cwd, sessionManager, sessionStartEvent }) => {
		const services = await createAgentSessionServices({
			cwd, agentDir, modelRuntime, settingsManager,
			resourceLoaderOptions: { noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true, extensionFactories: [gentleAi, bridge] },
		});
		return { ...(await createAgentSessionFromServices({ services, sessionManager, sessionStartEvent, model, tools: ["bash"] })), services, diagnostics: services.diagnostics };
	}, { cwd: project, agentDir, sessionManager: SessionManager.create(project) });
	host.runtime = runtime;
	const dialog = () => new Promise<string | undefined>(() => undefined);
	const noop = () => undefined;
	const ui: Record<string, unknown> = { select: dialog, confirm: dialog, theme: {} };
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

async function rust(args: string[]): Promise<{ summary: any; stderr: string }> {
	const { stdout, stderr } = await run(BIN, args, { timeout: 30000 });
	console.log(`$ bridge-client ${args.map((a) => (a.startsWith("/") ? "<sock>" : a)).join(" ")}\n  stdout: ${stdout.trim()}\n  stderr: ${stderr.trim().split("\n").join("\n          ")}`);
	return { summary: JSON.parse(stdout.trim().split("\n").at(-1)!), stderr };
}

test("rust client: guard refuses a socket with mode 0666", async (t) => {
	mkdirSync(SCRATCH, { recursive: true });
	const dir = realpathSync(mkdtempSync(join(SCRATCH, "g-")));
	chmodSync(dir, 0o700);
	const sock = join(dir, "x.sock");
	const server = createServer();
	await new Promise<void>((resolve) => server.listen(sock, resolve));
	chmodSync(sock, 0o666);
	t.after(() => { server.close(); rmSync(dir, { recursive: true, force: true }); });
	const { summary } = await rust([sock, "refuse"]);
	assert.equal(summary.refused, true);
	assert.match(summary.error, /mode 666/);
});

test("rust client: hello, ordered stream, prompt/steer, refusals, gap detection and replay against the real bridge", async (t) => {
	const host = await createHost(t);
	const { summary } = await rust([host.sock, "basic", "--drop-nth", "3"]);
	assert.equal(summary.contiguous, true);
	assert.equal(summary.dropped_for_test, 1, "one live event was discarded to simulate loss");
	assert.equal(summary.gaps, 1, "the gap was detected");
	assert.ok(summary.replays >= 1 && summary.replayed_frames >= 1, "replay{after} recovered it");
	assert.equal(summary.resync_required, false);
	assert.equal(summary.extra.prompt_ok, true);
	assert.equal(summary.extra.steer_ok, true);
	assert.equal(summary.extra.assistant_answered, true);
	assert.equal(summary.extra.stale_error, "stale_epoch");
	assert.equal(summary.extra.bang_error, "terminal_command");
});

test("rust client: abort interrupts a running tool turn", async (t) => {
	const host = await createHost(t);
	host.script.push(fauxAssistantMessage([fauxToolCall("bash", { command: "sleep 30" })], { stopReason: "toolUse" }));
	const { summary } = await rust([host.sock, "abort"]);
	assert.equal(summary.extra.prompt_ok, true);
	assert.equal(summary.extra.abort_ok, true);
	await until("idle", () => host.runtime.session.isIdle, 8000);
});

test("rust client: reconnect resume = replay while in the ring, gap=true once the ring overflowed, new epoch after /new", async (t) => {
	const host = await createHost(t);
	const node = await BridgeClient.connect(host.sock);
	t.after(() => node.close());
	const hello = await node.waitFor((f) => f.type === "hello");
	assert.equal((await node.request({ cmd: "prompt", text: "first" })).ok, true);
	await node.waitFor((f) => f.kind === "agent" && f.data.state === "settled");
	const epoch = hello.epoch as string;

	const inRing = await rust([host.sock, "resume", epoch, String(hello.rev)]);
	assert.match(inRing.summary.extra.resume, /^replayed:[1-9]/, "missing range still in the ring");

	for (let i = 0; i < 60; i++) {
		const before = node.events.length;
		assert.equal((await node.request({ cmd: "prompt", text: `spam ${i}` })).ok, true);
		await node.waitFor((f) => f.kind === "agent" && f.data.state === "settled" && node.events.indexOf(f) >= before);
	}
	const overflowed = await rust([host.sock, "resume", epoch, String(hello.rev)]);
	assert.equal(overflowed.summary.extra.resume, "gap");
	assert.ok(overflowed.summary.extra.hello_rev > 256);

	const bogus = await rust([host.sock, "resume", "0000000000000000", "5"]);
	assert.equal(bogus.summary.extra.resume, "new_epoch");

	await host.runtime.newSession();
	await host.bind();
	await until("new socket after /new", () => existsSync(host.sock));
	await new Promise((resolve) => setTimeout(resolve, 200));
	const afterNew = await rust([host.sock, "resume", epoch, "5"]);
	assert.equal(afterNew.summary.extra.resume, "new_epoch", "a replaced session has a new epoch: the old position is meaningless");
});

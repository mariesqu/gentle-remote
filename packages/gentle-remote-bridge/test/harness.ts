import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type TestContext } from "node:test";
import { fauxAssistantMessage, fauxProvider, fauxToolCall, type AssistantMessage, type FauxResponseFactory } from "@earendil-works/pi-ai";
import {
	createAgentSessionFromServices, createAgentSessionRuntime, createAgentSessionServices, ModelRuntime, SessionManager, SettingsManager,
	type AgentSessionRuntime, type ExtensionAPI,
} from "@earendil-works/pi-coding-agent";
import { createGentleAiExtension } from "../../../spikes/.upstream/gentle-shell/extensions/gentle-ai.ts";
import { createBridgeExtension, type BridgeOptions } from "../src/extension.ts";
import { sessionSocketPath } from "../src/socket-path.ts";
import { scratchDir } from "./support.ts";

// Faux-model harness (no network, no paid model call), the approach of EPIC-0B spike 4: a real pi
// AgentSession, the real Gentle AI extension from the pinned checkout (read-only) and the bridge.
// Everything lives in a scratch dir under /tmp; the user's real agent home is never touched.

export interface World { root: string; agentDir: string; bindings: Record<string, string> }

export function createWorld(t: TestContext): World {
	const root = scratchDir("grw-");
	const agentDir = join(root, "a");
	mkdirSync(agentDir, { recursive: true });
	const bindings = { PI_CODING_AGENT_DIR: agentDir, GENTLE_PI_AGENT_HOME: agentDir, GENTLE_PI_CONFIG_HOME: join(root, "c"), PI_CODING_AGENT_SESSION_DIR: join(root, "s") };
	const previous = Object.fromEntries(Object.keys(bindings).map((key) => [key, process.env[key]]));
	Object.assign(process.env, bindings);
	t.after(() => {
		for (const [key, value] of Object.entries(previous)) if (value === undefined) delete process.env[key]; else process.env[key] = value;
		rmSync(root, { recursive: true, force: true });
	});
	return { root, agentDir, bindings };
}

export interface Host {
	runtime: AgentSessionRuntime;
	world: World;
	script: AssistantMessage[];
	requests: number;
	notices: string[];
	errors: string[];
	lifecycle: Array<{ kind: string; epoch: string; sessionId: string; sockPath: string }>;
	/** The socket path of the session that is current now. */
	sock(): string;
	bind(): Promise<void>;
	dispose(): Promise<void>;
}

export const bashCall = (command: string) => fauxAssistantMessage([fauxToolCall("bash", { command })], { stopReason: "toolUse" });

export async function createHost(t: TestContext, world: World, name: string, bridgeOptions: BridgeOptions = {}): Promise<Host> {
	const project = join(world.root, `p-${name}`);
	mkdirSync(project, { recursive: true });
	const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: project, encoding: "utf8" });
	git("init", "--quiet", "-b", "main");
	writeFileSync(join(project, "f.txt"), "x");
	git("add", "f.txt");
	git("commit", "--quiet", "-m", "init");

	const host = { world, script: [], requests: 0, notices: [], errors: [], lifecycle: [] } as unknown as Host;
	const faux = fauxProvider({ provider: `faux-${name}` });
	const respond: FauxResponseFactory = async (context) => {
		faux.appendResponses([respond]);
		host.requests += 1;
		const last = context.messages[context.messages.length - 1] as { role?: string } | undefined;
		if (last?.role === "toolResult") return fauxAssistantMessage("done");
		return host.script.shift() ?? fauxAssistantMessage("acknowledged");
	};
	faux.setResponses([respond]);
	const modelRuntime = await ModelRuntime.create({ authPath: join(world.agentDir, `auth-${name}.json`), modelsPath: null, modelsStorePath: join(world.agentDir, `models-store-${name}.json`), allowModelNetwork: false });
	modelRuntime.registerNativeProvider(faux.provider);
	await modelRuntime.setRuntimeApiKey(faux.provider.id, "faux-key");
	const model = faux.getModel();
	const settingsManager = SettingsManager.inMemory({ compaction: { enabled: false, keepRecentTokens: 1 }, retry: { enabled: false }, cacheWarming: "off", packages: [] } as never);

	const gentleAi = (pi: ExtensionAPI) => createGentleAiExtension({ nativeReviewCli: null, candidateViews: null, processEnv: world.bindings, resolveTelemetryTriggerBinary: () => { throw new Error("fixture"); } } as never)(pi);
	const bridge = createBridgeExtension({
		env: world.bindings, ...bridgeOptions,
		onError: (message) => host.errors.push(message),
		onLifecycle: (event) => host.lifecycle.push(event),
	});
	const runtime = await createAgentSessionRuntime(async ({ cwd, sessionManager, sessionStartEvent }) => {
		const services = await createAgentSessionServices({
			cwd, agentDir: world.agentDir, modelRuntime, settingsManager,
			resourceLoaderOptions: { noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true, extensionFactories: [gentleAi, bridge] },
		});
		return { ...(await createAgentSessionFromServices({ services, sessionManager, sessionStartEvent, model, tools: ["bash"] })), services, diagnostics: services.diagnostics };
	}, { cwd: project, agentDir: world.agentDir, sessionManager: SessionManager.create(project) });
	host.runtime = runtime;

	// A TUI stand-in whose dialogs never answer; notify is recorded.
	const dialog = () => new Promise<string | undefined>(() => undefined);
	const noop = () => undefined;
	const ui: Record<string, unknown> = { select: dialog, confirm: dialog, theme: {}, notify: (message: string) => { host.notices.push(message); } };
	for (const key of ["input", "onTerminalInput", "setStatus", "setWorkingMessage", "setWorkingVisible", "setWorkingIndicator", "setHiddenThinkingLabel", "setWidget", "setFooter", "setHeader", "setTitle", "custom", "pasteToEditor", "setEditorText", "getEditorText", "editor", "addAutocompleteProvider", "setEditorComponent", "getEditorComponent", "getAllThemes", "getTheme", "setTheme", "getToolsExpanded", "setToolsExpanded"]) ui[key] = noop;
	host.bind = async () => { await runtime.session.bindExtensions({ uiContext: ui as never, mode: "tui" as never, onError: (error) => { throw new Error(String(error.error)); } }); };
	host.sock = () => sessionSocketPath(world.agentDir, runtime.session.sessionId);
	let disposed = false;
	host.dispose = async () => {
		if (disposed) return;
		disposed = true;
		try { await runtime.session.abort(); } catch { /* idle */ }
		try { await runtime.dispose(); } catch { /* already down */ }
	};
	await host.bind();
	t.after(() => host.dispose());
	return host;
}

export const socketExists = (path: string): boolean => existsSync(path);

import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Approvals } from "./approvals.ts";
import { errorFrame } from "./protocol.ts";
import { BridgeServer, type BridgeServerOptions, type SessionState } from "./server.ts";
import { clip, safeText } from "./redact.ts";
import { BridgeStartError, ensureSocketDir, sessionSocketName, sweepStaleSockets } from "./socket-path.ts";
import { TrustStore } from "./trust.ts";

// gentle-remote-bridge: an ordered event stream for one Gentle Shell session, read-only except for
// signed approvals (T41): with GENTLE_REMOTE_REGISTRY_FILE and GENTLE_REMOTE_IDENTITY_FILE set, pending
// tool and ask_user decisions are offered to a phone and a signed answer, verified here against the
// signed registry, resolves them. `prompt`, `steer` and `abort` stay refused. It exposes only the
// explicit DTOs below, never raw Pi events.

export interface BridgeOptions {
	env?: NodeJS.ProcessEnv;
	agentDir?: string;
	ringMaxBytes?: number;
	maxBufferedBytes?: number;
	/** Startup/bind failures. Defaults to console.error; the UI is notified as well when there is one. */
	onError?: (message: string) => void;
	/** Wall clock in epoch ms for the hello's `lastActivityMs` (default `Date.now`); tests inject one. */
	clock?: () => number;
	/** Observes lifecycle for tests and diagnostics. */
	onLifecycle?: (event: { kind: "open" | "close"; epoch: string; sessionId: string; sockPath: string }) => void;
}

type Json = Record<string, unknown>;

const textOf = (content: unknown): string => typeof content === "string"
	? content
	: Array.isArray(content) ? content.map((part) => (part && typeof part === "object" && "text" in part ? String((part as { text: unknown }).text) : "")).join("") : "";

/** Same rule as Gentle Shell's resolveGentlePiAgentHome (lib/agent-home.ts), kept local so the package has no upstream import. */
export const resolveAgentDir = (env: NodeJS.ProcessEnv): string => env.GENTLE_PI_AGENT_HOME || env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");

interface Live { server: BridgeServer; sessionId: string; sockPath: string; approvals?: Approvals }

export function createBridgeExtension(options: BridgeOptions = {}) {
	return (pi: ExtensionAPI): void => {
		const agentDir = options.agentDir ?? resolveAgentDir(options.env ?? process.env);
		const env = options.env ?? process.env;
		// Prompts can overlap (a permission dialog while a select is open): a count, not a flag.
		let openPrompts = 0;
		const status = { working: false };
		// The host exposes the working directory (sessionManager.getCwd) and the user's session name
		// (getSessionName); both are read at hello time so a rename shows up, and either may be missing.
		const meta = { ctx: undefined as ExtensionContext | undefined };
		const sessionState = (): SessionState => {
			const state: SessionState = { working: status.working, questionOpen: openPrompts > 0 };
			const manager = meta.ctx?.sessionManager as Partial<Pick<ExtensionContext["sessionManager"], "getCwd" | "getSessionName">> | undefined;
			try { const cwd = manager?.getCwd?.(); if (typeof cwd === "string") state.cwd = cwd; } catch { /* stale ctx */ }
			try { const title = manager?.getSessionName?.(); if (typeof title === "string") state.title = title; } catch { /* stale ctx */ }
			// The requests still open, so a phone that connects after one was raised is shown it (an empty list is omitted).
			try { const offers = live?.approvals?.pendingOffers(); if (offers && offers.length > 0) state.approvals = offers; } catch { /* a hello never fails for them */ }
			return state;
		};
		let live: Live | undefined;
		let generation = 0;
		// One store per process, so its lineage pin outlives a replaced session.
		let trust: { key: string; store: TrustStore } | undefined;
		const trustStore = (): TrustStore | undefined => {
			const registryFile = env.GENTLE_REMOTE_REGISTRY_FILE;
			const identityFile = env.GENTLE_REMOTE_IDENTITY_FILE;
			if (!registryFile || !identityFile) return undefined;
			const key = `${registryFile}\0${identityFile}`;
			if (trust?.key !== key) trust = { key, store: new TrustStore({ registryFile, identityFile }) };
			return trust.store;
		};
		const report = (message: string): void => { if (options.onError) options.onError(message); else console.error(message); };

		const surface = (ctx: ExtensionContext | undefined, error: unknown): void => {
			const detail = error instanceof BridgeStartError ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : "unknown error";
			const message = `gentle-remote-bridge could not start; the remote stream is unavailable for this session (${detail})`;
			if (options.onError) options.onError(message); else console.error(message);
			try { if (ctx?.hasUI) ctx.ui.notify(message, "error"); } catch { /* stale ctx: already reported above */ }
		};

		const close = (final?: Json): void => {
			const session = live;
			live = undefined;
			if (!session) return;
			session.approvals?.detach();
			session.server.close(final ? { kind: "session", data: final } : undefined);
			options.onLifecycle?.({ kind: "close", epoch: session.server.epoch, sessionId: session.sessionId, sockPath: session.sockPath });
		};

		const open = async (ctx: ExtensionContext, reason: unknown): Promise<void> => {
			const mine = ++generation;
			const sessionId = ctx.sessionManager.getSessionId();
			if (!sessionId) return;
			status.working = (() => { try { return ctx.isIdle() === false; } catch { return false; } })();
			openPrompts = 0;
			meta.ctx = ctx;
			try {
				// Inside the try: a path that cannot be made safely (no per-user temp dir) is a surfaced start failure.
				const socketDirPath = ensureSocketDir(agentDir, env);
				const sockPath = join(socketDirPath, sessionSocketName(sessionId));
				const store = trustStore();
				let approvals: Approvals | undefined;
				const serverOptions: BridgeServerOptions = {
					sockPath, sessionId,
					...(store ? { permissions: (command) => approvals?.respond(command) ?? errorFrame({ id: typeof command.id === "string" ? command.id : undefined, code: "read_only", message: "approvals are not ready" }) } : {}),
					ringMaxBytes: options.ringMaxBytes, maxBufferedBytes: options.maxBufferedBytes, clock: options.clock,
					state: sessionState,
					onError: (error) => surface(ctx, error),
				};
				const server = await BridgeServer.open(serverOptions);
				if (mine !== generation) { server.close(); return; } // shut down while binding
				if (store) {
					approvals = new Approvals({ sessionId, epoch: server.epoch, emit: (kind, data) => server.emit(kind, data), trust: store, clock: options.clock, onError: report });
					approvals.attach();
				}
				live = { server, sessionId, sockPath, approvals };
				// Leftovers of killed sessions, only after our own socket is bound (so the sweep never holds our own
				// path's lock while we start) and never our own path. Launched before the steps below so that one
				// throwing does not skip it. Best effort in the background; only a count is logged.
				void sweepStaleSockets(socketDirPath, { skip: sockPath }).then((count) => { if (count > 0) console.error(`gentle-remote-bridge: removed ${count} stale socket(s)`); }, () => undefined);
				// The bridge's own start marker is not session activity: a session with no events yet reports none.
				server.emit("session", { phase: "start", reason: typeof reason === "string" ? reason : "startup" }, false);
				options.onLifecycle?.({ kind: "open", epoch: server.epoch, sessionId, sockPath });
			} catch (error) {
				if (mine === generation) surface(ctx, error);
			}
		};

		const owns = (ctx: ExtensionContext | undefined): Live | undefined => {
			if (!live || !ctx) return undefined;
			try { return ctx.sessionManager.getSessionId() === live.sessionId ? live : undefined; } catch { return undefined; }
		};
		const emit = (ctx: ExtensionContext | undefined, kind: Parameters<BridgeServer["emit"]>[0], data: Json): void => { owns(ctx)?.server.emit(kind, data); };

		pi.on("session_start", async (event, ctx) => {
			openPrompts = 0;
			close(); // a replaced session never keeps its predecessor's stream or epoch
			if (!ctx.hasUI && ctx.mode === "print") return;
			await open(ctx, (event as { reason?: unknown }).reason);
		});
		pi.on("session_shutdown", (event) => {
			generation += 1;
			close({ phase: "shutdown", reason: clip((event as { reason?: unknown }).reason, 40) });
		});

		pi.on("agent_start", (_e, ctx) => { status.working = true; emit(ctx, "agent", { state: "start" }); });
		// An idle agent has no open prompt: settling heals a lost ui_prompt_end.
		pi.on("agent_settled", (_e, ctx) => { status.working = false; openPrompts = 0; emit(ctx, "agent", { state: "settled" }); });
		pi.on("message_start", (event, ctx) => emit(ctx, "message", { phase: "start", role: (event as { message?: { role?: string } }).message?.role }));
		pi.on("message_end", (event, ctx) => {
			const message = (event as { message?: { role?: string; content?: unknown } }).message;
			emit(ctx, "message", { phase: "end", role: message?.role, text: safeText(textOf(message?.content)) });
		});
		pi.on("tool_execution_start", (event, ctx) => {
			const e = event as { toolName: string; toolCallId: string; args?: unknown };
			emit(ctx, "tool_execution", { phase: "start", toolName: e.toolName, toolCallId: e.toolCallId, args: safeText(e.args, 500) });
		});
		pi.on("tool_execution_end", (event, ctx) => {
			const e = event as { toolName: string; toolCallId: string; isError?: boolean };
			emit(ctx, "tool_execution", { phase: "end", toolName: e.toolName, toolCallId: e.toolCallId, isError: e.isError === true });
		});
		pi.on("ui_prompt_start", (event, ctx) => {
			openPrompts += 1;
			const e = event as { kind?: string; title?: string };
			emit(ctx, "ui_prompt", { phase: "start", kind: e.kind, title: safeText(e.title ?? "prompt", 200) });
		});
		pi.on("ui_prompt_end", (_e, ctx) => { openPrompts = Math.max(0, openPrompts - 1); emit(ctx, "ui_prompt", { phase: "end" }); });
		pi.on("session_compact", (_e, ctx) => emit(ctx, "session", { phase: "compact" }));
		pi.on("session_compact_failed", (_e, ctx) => emit(ctx, "session", { phase: "compact_failed" }));
		pi.on("session_tree", (_e, ctx) => emit(ctx, "session", { phase: "tree" }));
	};
}

export default createBridgeExtension();

import { chmodSync, existsSync, lstatSync, mkdirSync, unlinkSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { resolveGentlePiAgentHome } from "../.upstream/gentle-shell/lib/agent-home.ts";
import { onPermissionPending, type PermissionResolution } from "../.upstream/gentle-shell/lib/permission-external-resolution.ts";

// THROWAWAY SPIKE (gentle-remote EPIC-0B spike 4). Not production code.
//
// gentle-remote-bridge: runs inside a Gentle Shell session, listens on
// <agentDir>/remote/bridge.sock (dir 0700, socket 0600), streams ordered session
// events (revision counter + epoch) as newline-delimited JSON and accepts
// prompt / steer / abort / permission.resolve commands. Guards ported from
// extensions/gentle-desktop-feed.ts and lib/desktop-feed-actions.ts sendPrompt:
// no "!" or "/" commands, hold during compaction, refuse while a question is open.
//
// Signature verification is NOT done here (EPIC-5): `verifyCommand` is the seam
// where the signed-command check of docs S8 goes. The spike default accepts a
// command only from an authenticated local peer (see peerCheck notes in RESULT.md).

export const MAX_PROMPT_CHARS = 4000;

export interface BridgeOptions {
	env?: NodeJS.ProcessEnv;
	agentDir?: string;
	heldPollMs?: number;
	/** Seam for the signed-command check (EPIC-5). Return an error code to refuse. */
	verifyCommand?: (command: Record<string, unknown>) => string | undefined;
	/** Observes lifecycle for tests. */
	onLifecycle?: (event: { kind: "open" | "close"; epoch: string; sessionId: string }) => void;
}

type Json = Record<string, unknown>;

const clip = (value: unknown, max = 2000): string => {
	const text = typeof value === "string" ? value : (() => { try { return JSON.stringify(value) ?? ""; } catch { return ""; } })();
	return text.length > max ? `${text.slice(0, max)}…` : text;
};
const textOf = (content: unknown): string => typeof content === "string"
	? content
	: Array.isArray(content) ? content.map((part) => (part && typeof part === "object" && "text" in part ? String((part as { text: unknown }).text) : "")).join("") : "";

export function bridgeSocketPath(agentDir: string): string { return join(agentDir, "remote", "bridge.sock"); }

interface Live {
	ctx: ExtensionContext;
	sessionId: string;
	epoch: string;
	revision: number;
	server: Server;
	sockPath: string;
	clients: Set<Socket>;
	ring: Json[];
	closed: boolean;
	working: boolean;
	compacting: boolean;
	uiPrompt: string | undefined;
	askTool: string | undefined;
	permission: { resolution: PermissionResolution; nonce: string } | undefined;
	held: string | undefined;
	heldTimer: ReturnType<typeof setTimeout> | undefined;
}

export function createBridgeExtension(options: BridgeOptions = {}) {
	return (pi: ExtensionAPI): void => {
		const env = options.env ?? process.env;
		const agentDir = options.agentDir ?? resolveGentlePiAgentHome(env);
		const heldPollMs = options.heldPollMs ?? 250;
		let live: Live | undefined;

		const current = (session: Live) => live === session && !session.closed;
		const emit = (session: Live, kind: string, data: Json) => {
			if (!current(session)) return;
			session.revision += 1;
			const frame: Json = { type: "event", epoch: session.epoch, rev: session.revision, kind, data };
			session.ring.push(frame);
			if (session.ring.length > 256) session.ring.shift();
			const line = `${JSON.stringify(frame)}\n`;
			for (const client of session.clients) { try { client.write(line); } catch { /* peer gone */ } }
		};
		const snapshot = (session: Live): Json => ({
			type: "hello", epoch: session.epoch, rev: session.revision, sessionId: session.sessionId,
			working: session.working, compacting: session.compacting, held: session.held !== undefined,
			question: session.uiPrompt ?? session.askTool ?? (session.permission ? "permission" : undefined) ?? null,
			permission: session.permission ? { requestId: session.permission.resolution.requestId, digest: session.permission.resolution.digest } : null,
		});

		const questionOpen = (session: Live) => session.uiPrompt !== undefined || session.askTool !== undefined || session.permission !== undefined;
		const refusesPrompts = (session: Live): boolean => {
			if (session.compacting) return true;
			try { return session.ctx.isIdle() === false && !session.working; } catch { return false; }
		};
		const deliver = (session: Live, text: string) => {
			// Same call the feed makes from its fs.watch callback.
			pi.sendUserMessage(text, { deliverAs: "steer", expandPromptTemplates: false });
		};
		const armHeld = (session: Live) => {
			if (session.heldTimer) clearTimeout(session.heldTimer);
			if (session.held === undefined || !current(session)) return;
			session.heldTimer = setTimeout(() => {
				session.heldTimer = undefined;
				if (session.held === undefined || !current(session)) return;
				let idle = false;
				try { idle = session.ctx.isIdle() === true; } catch { /* stale */ }
				if (idle) session.compacting = false;
				if (refusesPrompts(session) || questionOpen(session)) { armHeld(session); return; }
				const text = session.held;
				session.held = undefined;
				try { deliver(session, text); emit(session, "agent", { state: "held_prompt_released" }); } catch { /* pi reports it */ }
			}, heldPollMs);
			session.heldTimer.unref();
		};
		const compactionEnded = (session: Live) => { session.compacting = false; armHeld(session); };

		const fail = (id: unknown, error: string, message: string): Json => ({ type: "result", id, ok: false, error, message });
		const ok = (id: unknown, data: Json = {}): Json => ({ type: "result", id, ok: true, ...data });

		const handle = (session: Live, command: Json): Json => {
			const id = command.id;
			const refused = options.verifyCommand?.(command);
			if (refused) return fail(id, refused, "command refused by verifier");
			if (command.epoch !== undefined && command.epoch !== session.epoch) return fail(id, "stale_epoch", "the session changed; resync");
			switch (command.cmd) {
				case "hello": return { ...snapshot(session), type: "snapshot", id };
				case "replay": {
					const after = typeof command.after === "number" ? command.after : 0;
					const frames = session.ring.filter((frame) => (frame.rev as number) > after);
					const gap = session.ring.length > 0 && after < (session.ring[0]!.rev as number) - 1;
					return ok(id, { frames, gap });
				}
				case "prompt": case "steer": {
					const raw = command.text;
					if (typeof raw !== "string") return fail(id, "invalid", "text must be a string");
					const text = raw.replace(/\r\n/g, "\n").trim();
					if (text.length === 0) return fail(id, "invalid", "empty prompt");
					if (text.length > MAX_PROMPT_CHARS) return fail(id, "too_long", `prompt exceeds ${MAX_PROMPT_CHARS} characters`);
					if (questionOpen(session)) return fail(id, "question_open", "Answer the open question first.");
					if (text.startsWith("!")) return fail(id, "terminal_command", "Open the session's terminal to run ! shell commands.");
					if (text.startsWith("/")) return fail(id, "terminal_command", "Slash commands stay in the terminal.");
					if (refusesPrompts(session)) {
						if (session.held !== undefined) return fail(id, "session_compacting", "Pi is compacting and already holds one prompt.");
						session.held = text;
						armHeld(session);
						return ok(id, { queued: true, after: "compaction" });
					}
					let queued = false;
					try { queued = session.ctx.isIdle() === false; } catch { /* stale */ }
					try { deliver(session, text); } catch (error) { return fail(id, "stale_session", error instanceof Error ? error.message : "send failed"); }
					return ok(id, { queued });
				}
				case "abort": {
					try { session.ctx.abort(); } catch (error) { return fail(id, "stale_session", error instanceof Error ? error.message : "abort failed"); }
					return ok(id);
				}
				case "permission.resolve": {
					const pending = session.permission;
					if (!pending) return fail(id, "no_pending", "no permission prompt is pending");
					if (command.requestId !== pending.resolution.requestId || command.nonce !== pending.nonce || command.digest !== pending.resolution.digest) {
						return fail(id, "mismatch", "requestId, nonce or digest do not match the pending prompt");
					}
					if (command.decision !== "allow" && command.decision !== "deny") return fail(id, "invalid", "decision must be allow or deny");
					const won = pending.resolution.resolve(command.decision);
					return won ? ok(id, { resolved: true }) : fail(id, "already_resolved", "the terminal answered first");
				}
				default: return fail(id, "unknown_command", String(command.cmd));
			}
		};

		const onConnection = (session: Live, socket: Socket) => {
			// Node exposes no SO_PEERCRED / LOCAL_PEERCRED: the same-uid gate here is the
			// filesystem (0700 dir, 0600 socket, owner checked at bind). The Rust host must
			// call getpeereid / peer_cred per connection (RESULT.md follow-up).
			session.clients.add(socket);
			socket.setEncoding("utf8");
			let buffer = "";
			socket.on("data", (chunk: string) => {
				buffer += chunk;
				if (buffer.length > 64 * 1024) { socket.destroy(); return; }
				let index: number;
				while ((index = buffer.indexOf("\n")) >= 0) {
					const line = buffer.slice(0, index);
					buffer = buffer.slice(index + 1);
					let reply: Json;
					try {
						const parsed = JSON.parse(line) as unknown;
						reply = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? handle(session, parsed as Json) : fail(undefined, "invalid", "not an object");
					} catch { reply = fail(undefined, "invalid", "not json"); }
					socket.write(`${JSON.stringify(reply)}\n`);
				}
			});
			socket.on("close", () => session.clients.delete(socket));
			socket.on("error", () => session.clients.delete(socket));
			socket.write(`${JSON.stringify(snapshot(session))}\n`);
		};

		const close = () => {
			const session = live;
			live = undefined;
			if (!session) return;
			session.closed = true;
			if (session.heldTimer) clearTimeout(session.heldTimer);
			session.held = undefined;
			for (const client of session.clients) { try { client.destroy(); } catch { /* gone */ } }
			session.clients.clear();
			try { session.server.close(); } catch { /* not listening */ }
			try { unlinkSync(session.sockPath); } catch { /* already gone */ }
			options.onLifecycle?.({ kind: "close", epoch: session.epoch, sessionId: session.sessionId });
		};

		const open = (ctx: ExtensionContext) => {
			const sessionId = ctx.sessionManager.getSessionId();
			if (!sessionId) return;
			const dir = join(agentDir, "remote");
			mkdirSync(dir, { recursive: true, mode: 0o700 });
			chmodSync(dir, 0o700);
			const dirStat = lstatSync(dir);
			if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || dirStat.uid !== process.getuid?.()) throw new Error("bridge dir is not a private directory owned by this user");
			const sockPath = bridgeSocketPath(agentDir);
			if (existsSync(sockPath)) { try { unlinkSync(sockPath); } catch { /* bind reports */ } }
			const session: Live = {
				ctx, sessionId, epoch: randomBytes(8).toString("hex"), revision: 0,
				server: createServer(), sockPath, clients: new Set(), ring: [], closed: false,
				working: ctx.isIdle?.() === false, compacting: false, uiPrompt: undefined, askTool: undefined,
				permission: undefined, held: undefined, heldTimer: undefined,
			};
			session.server.on("connection", (socket) => onConnection(session, socket));
			session.server.on("error", () => { /* a failed bind leaves the session running without the bridge */ });
			live = session;
			// bind() happens synchronously inside listen(): create the node 0600 from the start.
			const previousUmask = process.umask(0o177);
			try {
				session.server.listen(sockPath, () => {
					try { chmodSync(sockPath, 0o600); } catch { /* checked by the test */ }
					options.onLifecycle?.({ kind: "open", epoch: session.epoch, sessionId });
				});
			} finally { process.umask(previousUmask); }
		};

		const owns = (ctx: ExtensionContext | undefined): boolean => {
			if (!live || live.closed || !ctx) return false;
			try { return ctx.sessionManager.getSessionId() === live.sessionId; } catch { return false; }
		};

		let unhook: (() => void) | undefined;
		const hook = () => {
			unhook?.();
			// The extension, not the host daemon, issues the nonce (docs S8).
			unhook = onPermissionPending((resolution) => {
				const session = live;
				if (!session || session.closed) return;
				const nonce = randomBytes(16).toString("hex");
				session.permission = { resolution, nonce };
				emit(session, "ui_prompt", { phase: "permission_request", requestId: resolution.requestId, nonce, digest: resolution.digest, toolName: resolution.toolName, title: resolution.title, message: clip(resolution.message, 1000) });
			});
		};
		// gentle-ai reports every outcome (terminal or ours) on this event.
		pi.events.on("pi-permission-system:permission-request", (data: unknown) => {
			const event = data as { requestId?: string; state?: string };
			const session = live;
			if (!session || session.closed || !session.permission || event.state === "waiting") return;
			if (event.requestId !== session.permission.resolution.requestId) return;
			session.permission = undefined;
			emit(session, "ui_prompt", { phase: "permission_closed", requestId: event.requestId, state: event.state });
		});

		pi.on("session_start", (_event, ctx) => {
			close();
			hook();
			if (!ctx.hasUI && ctx.mode === "print") return;
			try { open(ctx); } catch { close(); }
		});
		pi.on("session_shutdown", () => { unhook?.(); unhook = undefined; close(); });
		pi.on("agent_start", (_e, ctx) => { if (!owns(ctx)) return; live!.working = true; emit(live!, "agent", { state: "start" }); if (live!.compacting || live!.held) compactionEnded(live!); });
		pi.on("agent_settled", (_e, ctx) => {
			if (!owns(ctx)) return;
			live!.working = false;
			emit(live!, "agent", { state: "settled" });
			armHeld(live!);
		});
		pi.on("message_start", (event, ctx) => { if (owns(ctx)) emit(live!, "message", { phase: "start", role: (event as { message?: { role?: string } }).message?.role }); });
		pi.on("message_end", (event, ctx) => {
			if (!owns(ctx)) return;
			const message = (event as { message?: { role?: string; content?: unknown } }).message;
			emit(live!, "message", { phase: "end", role: message?.role, text: clip(textOf(message?.content)) });
		});
		pi.on("tool_execution_start", (event, ctx) => {
			if (!owns(ctx)) return;
			const e = event as { toolName: string; toolCallId: string; args?: unknown; parentToolCallId?: string };
			if (!e.parentToolCallId && (e.toolName === "ask_user_question" || e.toolName === "ask_user_choice")) live!.askTool = e.toolCallId;
			emit(live!, "tool_execution", { phase: "start", toolName: e.toolName, toolCallId: e.toolCallId, args: clip(e.args, 500) });
		});
		pi.on("tool_execution_end", (event, ctx) => {
			if (!owns(ctx)) return;
			const e = event as { toolName: string; toolCallId: string; isError?: boolean };
			if (live!.askTool === e.toolCallId) live!.askTool = undefined;
			emit(live!, "tool_execution", { phase: "end", toolName: e.toolName, toolCallId: e.toolCallId, isError: e.isError === true });
		});
		pi.on("ui_prompt_start", (event, ctx) => { if (!owns(ctx)) return; live!.uiPrompt = clip((event as { title?: string }).title ?? "prompt", 200); emit(live!, "ui_prompt", { phase: "start", kind: (event as { kind?: string }).kind, title: live!.uiPrompt }); });
		pi.on("ui_prompt_end", (_e, ctx) => { if (!owns(ctx)) return; live!.uiPrompt = undefined; emit(live!, "ui_prompt", { phase: "end" }); });
		pi.on("session_before_compact", (event, ctx) => { if (owns(ctx) && (event as { reason?: string }).reason === "manual") live!.compacting = true; });
		pi.on("session_compact", (_e, ctx) => { if (owns(ctx)) compactionEnded(live!); });
		pi.on("session_compact_failed", (_e, ctx) => { if (owns(ctx)) compactionEnded(live!); });
		pi.on("session_before_tree", (_e, ctx) => { if (owns(ctx)) live!.compacting = true; });
		pi.on("session_tree", (_e, ctx) => { if (owns(ctx)) compactionEnded(live!); });
	};
}

export default createBridgeExtension();

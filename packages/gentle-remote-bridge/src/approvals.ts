import { randomBytes } from "node:crypto";
import { approvalDigest, decisionFits, parseDecision, respondMessage, verifyRequestSignature, type ApprovalContent } from "./phone-request.ts";
import { parsePermissionRespond, permissionResultFrame, type Command, type ErrorFrame, type PendingOffer, type PermissionRespondRequest, type PermissionResultFrame, type PermissionStatus } from "./protocol.ts";
import type { TrustLookup } from "./trust.ts";

// Remote approvals of one session (T41d, docs/PROTOCOL.md "Signed phone requests"). The coordinator
// listens to Gentle Shell's remote decision hook (T40), offers each pending decision to the phone as an
// `approval` event, and answers the hook only for a signed `permission_respond` that passes the checks
// below, in the order PROTOCOL.md fixes. It knows nothing about Pi: events go out through `emit`, devices
// are looked up through `trust`, and the hook's own atomic `resolve` makes the first resolver win.

/**
 * Where the hook module keeps its listeners (lib/remote-decision-hook.ts). Both sides create the Set with
 * `??=`, so whichever loads first makes it and the bridge needs no import of Gentle Shell.
 */
export const HOOK_REGISTRY_KEY = Symbol.for("gentle-shell.remote-decision-hook.listeners/v1");

type CloseReason = "answered_here" | "cancelled" | "resolved_remotely";
interface PendingBase { id: string; onClosed(callback: (reason: CloseReason) => void): () => void }
interface ToolPending extends PendingBase { kind: "tool"; toolName: string; title: string; message: string; resolve(decision: "allow_once" | "deny"): boolean }
interface AskPending extends PendingBase { kind: "ask_user"; question: string; options: ReadonlyArray<{ label: string; description?: string }>; resolve(pick: { option: number }): boolean }
export type PendingDecision = ToolPending | AskPending;
type Listener = (decision: PendingDecision) => void;

export type ClosedReason = CloseReason | "expired";

const DEFAULT_TTL_MS = 120_000;
const SKEW_SECONDS = 30;
const WINDOW_SECONDS = 120;
const MAX_PENDING = 16;
const MAX_CLOSED = 64;
/** Remembered `idem` keys: per device (one device cannot take another's room) and, as a backstop, in all. */
const MAX_IDEM_KEYS_PER_DEVICE = 64;
const MAX_IDEM_KEYS = 1024;
const MAX_MESSAGE_BYTES = 8 * 1024;
const MAX_OPTION_BYTES = 256;
const MAX_OPTIONS = 16;
const MAX_TITLE_BYTES = 512;
const MAX_TOOL_BYTES = 128;
const MAX_ID_LENGTH = 128;
/**
 * Control characters other than newline and tab, C1, Unicode format characters (bidi overrides, zero width,
 * BOM) and the line and paragraph separators: anything that could make the phone show other than what is asked.
 */
const UNSAFE_TEXT = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/u;

/** Text the phone can show exactly: well-formed, bounded and free of characters that could disguise it. */
const shownExactly = (value: unknown, maxBytes: number): value is string =>
	typeof value === "string" && value.isWellFormed() && Buffer.byteLength(value) <= maxBytes && !UNSAFE_TEXT.test(value);

export interface ApprovalsOptions {
	sessionId: string;
	epoch: string;
	/** Appends a session event and returns its revision, or undefined once the stream is closed. */
	emit: (kind: "approval" | "approval_close", data: Record<string, unknown>) => number | undefined;
	trust: { lookup(deviceFingerprint: string): TrustLookup };
	/** Wall clock in epoch ms (default `Date.now`). */
	clock?: () => number;
	/** How long a request stays open for the phone (default 120 s). */
	ttlMs?: number;
	/** Reports a problem in one static line; never carries request content. */
	onError?: (message: string) => void;
	/** Idem keys remembered per device (default 64) and in all (default 1024); tests lower them. */
	maxIdemKeysPerDevice?: number;
	maxIdemKeys?: number;
}

interface Pending {
	decision: PendingDecision;
	content: ApprovalContent;
	digest: Buffer;
	nonce: Buffer;
	revision: number;
	/** The event's data as emitted: what a late phone is shown. */
	data: Record<string, unknown>;
	deadlineMs: number;
	timer: NodeJS.Timeout;
	unsubscribe?: () => void;
	resolver?: { fingerprint: string; idem: string };
}
interface Closed { digest: Buffer; nonce: Buffer; revision: number; reason: ClosedReason; resolver?: { fingerprint: string; idem: string } }
/** A key is kept only for an answer that resolved its request, so an entry means "this device resolved this request with this idem". */
interface IdemEntry { requestId: string; expiresMs: number }

export class Approvals {
	private readonly options: ApprovalsOptions;
	private readonly clock: () => number;
	private readonly ttlMs: number;
	private readonly pending = new Map<string, Pending>();
	private readonly closed = new Map<string, Closed>();
	private readonly idem = new Map<string, IdemEntry>();
	private subscription: { set: Set<Listener>; listener: Listener } | undefined;
	private warned = false;
	private readonly reported = new Set<string>();

	constructor(options: ApprovalsOptions) {
		this.options = options;
		this.clock = options.clock ?? Date.now;
		this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
	}

	stats(): { pending: number; closed: number; idemKeys: number } {
		return { pending: this.pending.size, closed: this.closed.size, idemKeys: this.idem.size };
	}

	/**
	 * The requests still open for the phone, oldest first, each with its event data and the revision it was emitted at
	 * (what a `permission_respond` signs). A request past its signed expiry is left out even before its timer runs.
	 * At most MAX_PENDING by construction; the data is a copy, so a reader cannot change what is verified.
	 */
	pendingOffers(): PendingOffer[] {
		const now = this.clock();
		const offers: PendingOffer[] = [];
		for (const pending of this.pending.values()) {
			if (now < pending.deadlineMs) offers.push({ revision: pending.revision, data: structuredClone(pending.data) });
		}
		return offers;
	}

	/** Subscribes to the hook. A registry value that is not a Set is reported once and approvals stay off. */
	attach(): void {
		if (this.subscription !== undefined) return;
		const holder = globalThis as unknown as { [HOOK_REGISTRY_KEY]?: unknown };
		const existing = holder[HOOK_REGISTRY_KEY];
		if (existing !== undefined && !(existing instanceof Set)) {
			if (!this.warned) {
				this.warned = true;
				this.options.onError?.("gentle-remote-bridge: the Gentle Shell decision hook registry is not a Set; remote approvals are off for this session");
			}
			return;
		}
		const set = (existing ?? (holder[HOOK_REGISTRY_KEY] = new Set())) as Set<Listener>;
		const listener: Listener = (decision) => { try { this.offer(decision); } catch { /* an observer never blocks the terminal prompt */ } };
		set.add(listener);
		this.subscription = { set, listener };
	}

	/** Unsubscribes and drops every pending request without emitting: the stream is ending. */
	detach(): void {
		this.subscription?.set.delete(this.subscription.listener);
		this.subscription = undefined;
		this.warned = false;
		this.reported.clear();
		for (const pending of this.pending.values()) { clearTimeout(pending.timer); pending.unsubscribe?.(); }
		this.pending.clear();
	}

	// ---- offering a decision to the phone ----------------------------------------------------------

	/** The content the phone would see, or undefined when it cannot be shown exactly (the Mac answers it). */
	private contentOf(decision: PendingDecision): ApprovalContent | undefined {
		const id = decision.id;
		if (typeof id !== "string" || id.length === 0 || id.length > MAX_ID_LENGTH || !shownExactly(id, MAX_ID_LENGTH)) return undefined;
		if (decision.kind === "tool") {
			if (!shownExactly(decision.toolName, MAX_TOOL_BYTES) || decision.toolName === "") return undefined;
			if (!shownExactly(decision.title, MAX_TITLE_BYTES) || !shownExactly(decision.message, MAX_MESSAGE_BYTES)) return undefined;
			return { requestId: id, kind: "tool", tool: decision.toolName, title: decision.title, message: decision.message, options: [] };
		}
		if (decision.kind !== "ask_user" || !shownExactly(decision.question, MAX_MESSAGE_BYTES) || !Array.isArray(decision.options)) return undefined;
		if (decision.options.length === 0 || decision.options.length > MAX_OPTIONS) return undefined;
		const options: string[] = [];
		for (const option of decision.options) {
			const description = typeof option?.description === "string" && option.description !== "" ? ` — ${option.description}` : "";
			const text = `${option?.label}${description}`;
			if (typeof option?.label !== "string" || option.label === "" || !shownExactly(text, MAX_OPTION_BYTES)) return undefined;
			options.push(text);
		}
		return { requestId: id, kind: "ask_user", tool: null, title: "Question", message: decision.question, options };
	}

	/** One static line per kind of trouble, never carrying request content. */
	private warnOnce(kind: string, message: string): void {
		if (this.reported.has(kind)) return;
		this.reported.add(kind);
		try { this.options.onError?.(`gentle-remote-bridge: ${message}`); } catch { /* reporting never breaks the prompt */ }
	}

	private offer(decision: PendingDecision): void {
		if (this.pending.size >= MAX_PENDING || this.pending.has(decision.id)) return;
		const content = this.contentOf(decision);
		if (content === undefined) return;
		const digest = approvalDigest(content);
		const id = content.requestId;
		// Watch the decision first: one that cannot be watched, or is already closed, is never offered.
		let live = false;
		let closedEarly = false;
		let unsubscribe: unknown;
		try {
			unsubscribe = decision.onClosed((reason) => { if (live) this.close(id, reason); else closedEarly = true; });
		} catch {
			this.warnOnce("watch", "a pending decision could not be watched; it is not offered to the phone");
			return;
		}
		const stopWatching = (): void => { try { if (typeof unsubscribe === "function") unsubscribe(); } catch { /* nothing left to release */ } };
		if (closedEarly) { stopWatching(); return; }
		const nonce = randomBytes(32);
		const expiresSeconds = Math.floor((this.clock() + this.ttlMs) / 1000);
		const data: Record<string, unknown> = { request_id: id, type: content.kind };
		if (content.kind === "tool") data.tool = content.tool;
		data.title = content.title;
		data.message = content.message;
		if (content.kind === "ask_user") data.options = [...content.options];
		data.digest = digest.toString("hex");
		data.host_nonce = nonce.toString("hex");
		data.expires = expiresSeconds;
		let revision: number | undefined;
		try { revision = this.options.emit("approval", data); } catch {
			this.warnOnce("emit", "the session stream refused an event; a pending decision is not offered to the phone");
		}
		if (revision === undefined) { stopWatching(); return; }
		const timer = setTimeout(() => this.close(id, "expired"), this.ttlMs);
		timer.unref();
		this.pending.set(id, { decision, content, digest, nonce, revision, data, deadlineMs: expiresSeconds * 1000, timer, unsubscribe: stopWatching });
		live = true;
	}

	/**
	 * Ends a pending request: the nonce is spent, the phone is told why, and the request stays known for late answers.
	 * Runs on the timer and inside the hook's own callbacks, so nothing here may throw into the host: the state is
	 * settled first and a failing unsubscribe or stream is only reported.
	 */
	private close(id: string, reason: ClosedReason): void {
		const pending = this.pending.get(id);
		if (pending === undefined) return;
		this.pending.delete(id);
		clearTimeout(pending.timer);
		this.closed.set(id, { digest: pending.digest, nonce: pending.nonce, revision: pending.revision, reason, ...(pending.resolver ? { resolver: pending.resolver } : {}) });
		while (this.closed.size > MAX_CLOSED) this.closed.delete(this.closed.keys().next().value as string);
		try { pending.unsubscribe?.(); } catch { /* the watch is gone either way */ }
		try { this.options.emit("approval_close", { request_id: id, reason }); } catch {
			this.warnOnce("emit", "the session stream refused an event; a closed approval was not announced to the phone");
		}
	}

	// ---- answering ---------------------------------------------------------------------------------

	/** Verifies a `permission_respond` in the order PROTOCOL.md fixes and, if it passes, answers the hook once. Never throws. */
	respond(command: Command): PermissionResultFrame | ErrorFrame {
		const parsed = parsePermissionRespond(command);
		if (!parsed.ok) return parsed.reply as PermissionResultFrame | ErrorFrame;
		const { id, deviceFingerprint, request } = parsed.value;
		try {
			return permissionResultFrame({ id, status: this.status(deviceFingerprint, request) });
		} catch {
			return permissionResultFrame({ id, status: "invalid" });
		}
	}

	private status(deviceFingerprint: string, r: PermissionRespondRequest): PermissionStatus {
		let decision;
		try { decision = parseDecision(r.decision); } catch { return "invalid"; }
		const now = this.clock();
		// 2. paired, activated and not revoked: a device of the signed registry, read afresh.
		const found = this.options.trust.lookup(deviceFingerprint);
		if (!found.ok) return "unauthorized";
		// 3. the signed expiry window, on this clock.
		const seconds = now / 1000;
		if (r.expires < seconds - SKEW_SECONDS || r.expires > seconds + WINDOW_SECONDS + SKEW_SECONDS) return "expired";
		// 4. the signature, over the message built with this host's own identity.
		const message = respondMessage({
			hostFingerprint: found.hostFingerprint, sessionId: r.session_id, epoch: r.epoch, revision: r.revision, requestId: r.request_id,
			hostNonce: Buffer.from(r.host_nonce, "hex"), digest: Buffer.from(r.digest, "hex"), decision, expires: r.expires, idem: r.idem,
		});
		if (!verifyRequestSignature(message, found.device.approvalSpki, Buffer.from(r.sig, "base64")).ok) return "unauthorized";
		// 5. idempotency: a key already used. A key is stored only for an answer that resolves (step 7), so a
		// refused answer leaves nothing behind and its retry gets the same verdict.
		for (const [key, entry] of this.idem) if (entry.expiresMs < now) this.idem.delete(key);
		const prefix = `${found.device.fingerprint}|`;
		const key = `${prefix}${r.idem}`;
		const known = this.idem.get(key);
		if (known !== undefined) return known.requestId === r.request_id ? "already_resolved" : "conflict";
		// 6. this session, this epoch, a known request and what the user saw.
		if (r.session_id !== this.options.sessionId) return "invalid";
		if (r.epoch !== this.options.epoch) return "conflict";
		const nonce = Buffer.from(r.host_nonce, "hex");
		const digest = Buffer.from(r.digest, "hex");
		const pending = this.pending.get(r.request_id);
		if (pending === undefined) {
			const done = this.closed.get(r.request_id);
			if (done === undefined || done.revision !== r.revision || !done.nonce.equals(nonce) || !done.digest.equals(digest)) return "invalid";
			return done.reason === "expired" ? "expired" : "conflict";
		}
		if (now >= pending.deadlineMs) { this.close(r.request_id, "expired"); return "expired"; }
		if (pending.revision !== r.revision || !pending.nonce.equals(nonce) || !pending.digest.equals(digest)) return "invalid";
		try { decisionFits(decision, pending.content); } catch { return "invalid"; }
		// 7. the one resolution. A full table refuses it first (the device's own quota, then the backstop), so no
		// device can use up another's room; then the hook's own atomic answer decides who wins.
		let ofDevice = 0;
		for (const used of this.idem.keys()) if (used.startsWith(prefix)) ofDevice += 1;
		if (ofDevice >= (this.options.maxIdemKeysPerDevice ?? MAX_IDEM_KEYS_PER_DEVICE) || this.idem.size >= (this.options.maxIdemKeys ?? MAX_IDEM_KEYS)) return "conflict";
		pending.resolver = { fingerprint: found.device.fingerprint, idem: r.idem };
		let accepted = false;
		try {
			const hook = pending.decision;
			accepted = hook.kind === "tool" ? hook.resolve(decision.kind === "deny" ? "deny" : "allow_once") : hook.resolve({ option: decision.kind === "answer" ? decision.index : -1 });
		} catch { accepted = false; }
		if (!accepted) { pending.resolver = undefined; return "conflict"; }
		this.idem.set(key, { requestId: r.request_id, expiresMs: (r.expires + SKEW_SECONDS) * 1000 });
		this.close(r.request_id, "resolved_remotely"); // the hook's close callback already did; this covers a hook that did not call it
		return "resolved";
	}
}

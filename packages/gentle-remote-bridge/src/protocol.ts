// Wire format of the gentle-remote-bridge local channel (EPIC-1 M1 stream, T41 signed approvals).
// Newline-delimited JSON, one frame per line. The Rust mirror lives in crates/protocol;
// both are pinned to crates/protocol/fixtures/frames.json.

/** The Rust client caps a line at this size; the bridge never writes a longer one. */
export const MAX_LINE_BYTES = 8 * 1024 * 1024;
/** Commands are tiny; a longer line is an abusive peer and closes the connection. */
export const MAX_COMMAND_BYTES = 64 * 1024;

export type EventKind = "message" | "tool_execution" | "agent" | "ui_prompt" | "session" | "approval" | "approval_close";

export interface EventBody {
	epoch: string;
	rev: number;
	kind: EventKind;
	data: Record<string, unknown>;
}

export type ErrorCode = "invalid" | "stale_epoch" | "read_only" | "unknown_command";

export interface HelloFrame {
	type: "hello";
	id?: string;
	epoch: string;
	rev: number;
	oldest_rev: number;
	sessionId: string;
	working: boolean;
	question_open: boolean;
	/** Session metadata, all optional: older clients ignore them, older bridges omit them. Never transcript content. */
	cwd?: string;
	title?: string;
	/** Epoch ms of the most recent event the bridge observed for this session. */
	lastActivityMs?: number;
	/** Approval requests still open, so a client that connects late can show them. Omitted when there are none. */
	approvals?: PendingOffer[];
}
/** The `data` of an `approval` event exactly as emitted, and the revision it was emitted at. */
export interface PendingOffer { revision: number; data: Record<string, unknown> }
export interface EventFrame extends EventBody { type: "event" }
export interface ReplayFrame { type: "replay"; id: string; epoch: string; gap: boolean; frames: EventBody[] }
export interface GapFrame { type: "gap"; epoch: string; rev: number }
export interface ErrorFrame { type: "error"; id?: string; code: ErrorCode; message: string }
/** The bridge's verdict on a `permission_respond` command (docs/PROTOCOL.md, Signed phone requests). */
export type PermissionStatus = "resolved" | "already_resolved" | "conflict" | "expired" | "invalid" | "unauthorized";
export interface PermissionResultFrame { type: "permission_result"; id: string; status: PermissionStatus }
export type ServerFrame = HelloFrame | EventFrame | ReplayFrame | GapFrame | ErrorFrame | PermissionResultFrame;

export interface Command { cmd: string; id?: string; epoch?: string; after?: unknown; [key: string]: unknown }

/** Longest cwd or title in a hello, in UTF-8 bytes. */
export const META_TEXT_MAX_BYTES = 512;

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const FORMAT = /\p{Cf}/u;

/** A short single-line string for the hello: Unicode format characters (category Cf: bidi overrides and isolates,
 * zero width, BOM) are removed, control characters (C0, DEL, C1) become spaces, the result is trimmed and cut to
 * META_TEXT_MAX_BYTES of UTF-8 without splitting a character. Undefined when not a string or empty. */
export function metaText(value: unknown): string | undefined {
	if (typeof value !== "string") return undefined;
	const text = value.replace(/\p{Cf}/gu, "").replace(new RegExp(CONTROL.source, "g"), " ").trim();
	let out = "";
	let bytes = 0;
	for (const char of text) { // iterates by code point
		const size = Buffer.byteLength(char);
		if (bytes + size > META_TEXT_MAX_BYTES) break;
		out += char;
		bytes += size;
	}
	return out.length === 0 ? undefined : out;
}

/** A working directory is a path, so it is kept exactly or not at all: it must be absolute, within
 * META_TEXT_MAX_BYTES, and need no sanitizing (no control or format characters, no leading or trailing whitespace). */
export function metaPath(value: unknown): string | undefined {
	if (typeof value !== "string" || !value.startsWith("/") || Buffer.byteLength(value) > META_TEXT_MAX_BYTES) return undefined;
	if (CONTROL.test(value) || FORMAT.test(value) || value !== value.trim()) return undefined;
	return value;
}

export function helloFrame(input: { id?: string; epoch: string; rev: number; oldestRev: number; sessionId: string; working: boolean; questionOpen: boolean; cwd?: unknown; title?: unknown; lastActivityMs?: unknown; approvals?: unknown }): HelloFrame {
	const frame: HelloFrame = { type: "hello", epoch: input.epoch, rev: input.rev, oldest_rev: input.oldestRev, sessionId: input.sessionId, working: input.working, question_open: input.questionOpen };
	if (input.id !== undefined) frame.id = input.id;
	const cwd = metaPath(input.cwd);
	if (cwd !== undefined) frame.cwd = cwd;
	const title = metaText(input.title);
	if (title !== undefined) frame.title = title;
	if (typeof input.lastActivityMs === "number" && Number.isSafeInteger(input.lastActivityMs) && input.lastActivityMs >= 0) frame.lastActivityMs = input.lastActivityMs;
	if (Array.isArray(input.approvals)) {
		const offers = input.approvals.filter((o): o is PendingOffer => o !== null && typeof o === "object" && count((o as PendingOffer).revision)
			&& (o as PendingOffer).data !== null && typeof (o as PendingOffer).data === "object" && !Array.isArray((o as PendingOffer).data));
		if (offers.length > 0) frame.approvals = offers.map((o) => ({ revision: o.revision, data: o.data }));
	}
	return frame;
}
export const eventFrame = (body: EventBody): EventFrame => ({ type: "event", epoch: body.epoch, rev: body.rev, kind: body.kind, data: body.data });
export const replayFrame = (input: { id: string; epoch: string; gap: boolean; frames: EventBody[] }): ReplayFrame => ({ type: "replay", id: input.id, epoch: input.epoch, gap: input.gap, frames: input.frames });
export const gapFrame = (input: { epoch: string; rev: number }): GapFrame => ({ type: "gap", epoch: input.epoch, rev: input.rev });
export function errorFrame(input: { id?: string; code: ErrorCode; message: string }): ErrorFrame {
	const frame: ErrorFrame = { type: "error", code: input.code, message: input.message };
	if (input.id !== undefined) frame.id = input.id;
	return frame;
}

export const permissionResultFrame = (input: { id: string; status: PermissionStatus }): PermissionResultFrame => ({ type: "permission_result", id: input.id, status: input.status });

export const encode = (frame: ServerFrame): string => `${JSON.stringify(frame)}\n`;

export type ParsedCommand = { ok: true; command: Command } | { ok: false; error: ErrorFrame };

/** The signed `permission.respond` fields as the phone sent them: hex and Base64 stay text here; the verifier decodes them. */
export interface PermissionRespondRequest {
	session_id: string;
	epoch: string;
	revision: number;
	request_id: string;
	host_nonce: string;
	digest: string;
	decision: string;
	expires: number;
	idem: string;
	sig: string;
}
export interface PermissionRespond { id: string; deviceFingerprint: string; request: PermissionRespondRequest }
export type ParsedPermissionRespond = { ok: true; value: PermissionRespond } | { ok: false; reply: PermissionResultFrame | ErrorFrame };

/** Longest id, session id, epoch or request id the bridge accepts, in UTF-16 units. */
const MAX_ID_LENGTH = 128;
const MAX_DECISION_LENGTH = 32;
/** A DER ECDSA P-256 signature is at most 72 bytes: 96 Base64 characters. */
const MAX_SIG_LENGTH = 96;
const HEX64 = /^[0-9a-f]{64}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const IDEM = /^[\x20-\x7e]{16,64}$/;

const boundedText = (value: unknown, max: number): value is string => typeof value === "string" && value.length > 0 && value.length <= max;
const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const canonicalBase64 = (value: string): boolean => value.length > 0 && value.length <= MAX_SIG_LENGTH && BASE64.test(value) && Buffer.from(value, "base64").toString("base64") === value;

const REQUEST_KEYS = ["session_id", "epoch", "revision", "request_id", "host_nonce", "digest", "decision", "expires", "idem", "sig"];
const COMMAND_KEYS = ["cmd", "id", "device_fingerprint", "request"];
const sameKeys = (value: Record<string, unknown>, keys: string[]): boolean => Object.keys(value).length === keys.length && keys.every((key) => key in value);

/**
 * Strict schema check of a `permission_respond` command (the first step of the verification order).
 * Every field has a fixed type and bound and an unknown field is refused. A refusal is the reply to
 * send: `permission_result` `invalid` on the command's id, or an `invalid` error frame when it has no
 * usable id. Never throws.
 */
export function parsePermissionRespond(command: Command): ParsedPermissionRespond {
	const id = boundedText(command.id, MAX_ID_LENGTH) ? command.id : undefined;
	const refuse = (): ParsedPermissionRespond => ({ ok: false, reply: id === undefined ? errorFrame({ code: "invalid", message: "permission_respond needs an id" }) : permissionResultFrame({ id, status: "invalid" }) });
	const request = command.request;
	if (id === undefined || !sameKeys(command, COMMAND_KEYS) || typeof command.device_fingerprint !== "string" || !HEX64.test(command.device_fingerprint)) return refuse();
	if (request === null || typeof request !== "object" || Array.isArray(request) || !sameKeys(request as Record<string, unknown>, REQUEST_KEYS)) return refuse();
	const r = request as Record<string, unknown>;
	const ok = boundedText(r.session_id, MAX_ID_LENGTH) && boundedText(r.epoch, MAX_ID_LENGTH) && count(r.revision) && boundedText(r.request_id, MAX_ID_LENGTH)
		&& typeof r.host_nonce === "string" && HEX64.test(r.host_nonce) && typeof r.digest === "string" && HEX64.test(r.digest)
		&& boundedText(r.decision, MAX_DECISION_LENGTH) && count(r.expires) && typeof r.idem === "string" && IDEM.test(r.idem)
		&& typeof r.sig === "string" && canonicalBase64(r.sig);
	if (!ok) return refuse();
	return { ok: true, value: { id, deviceFingerprint: command.device_fingerprint, request: r as unknown as PermissionRespondRequest } };
}

/** Never throws: a malformed line is answered with an `invalid` error frame. */
export function parseCommand(line: string): ParsedCommand {
	let value: unknown;
	try { value = JSON.parse(line); } catch { return { ok: false, error: errorFrame({ code: "invalid", message: "not json" }) }; }
	if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, error: errorFrame({ code: "invalid", message: "not an object" }) };
	const record = value as Record<string, unknown>;
	const id = typeof record.id === "string" ? record.id : undefined;
	if (typeof record.cmd !== "string") return { ok: false, error: errorFrame({ id, code: "invalid", message: "cmd must be a string" }) };
	return { ok: true, command: record as Command };
}

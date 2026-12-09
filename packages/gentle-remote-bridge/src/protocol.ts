// Wire format of the gentle-remote-bridge local channel (EPIC-1 M1, read-only).
// Newline-delimited JSON, one frame per line. The Rust mirror lives in crates/protocol;
// both are pinned to crates/protocol/fixtures/frames.json.

/** The Rust client caps a line at this size; the bridge never writes a longer one. */
export const MAX_LINE_BYTES = 8 * 1024 * 1024;
/** Commands are tiny; a longer line is an abusive peer and closes the connection. */
export const MAX_COMMAND_BYTES = 64 * 1024;

export type EventKind = "message" | "tool_execution" | "agent" | "ui_prompt" | "session";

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
}
export interface EventFrame extends EventBody { type: "event" }
export interface ReplayFrame { type: "replay"; id: string; epoch: string; gap: boolean; frames: EventBody[] }
export interface GapFrame { type: "gap"; epoch: string; rev: number }
export interface ErrorFrame { type: "error"; id?: string; code: ErrorCode; message: string }
export type ServerFrame = HelloFrame | EventFrame | ReplayFrame | GapFrame | ErrorFrame;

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

export function helloFrame(input: { id?: string; epoch: string; rev: number; oldestRev: number; sessionId: string; working: boolean; questionOpen: boolean; cwd?: unknown; title?: unknown; lastActivityMs?: unknown }): HelloFrame {
	const frame: HelloFrame = { type: "hello", epoch: input.epoch, rev: input.rev, oldest_rev: input.oldestRev, sessionId: input.sessionId, working: input.working, question_open: input.questionOpen };
	if (input.id !== undefined) frame.id = input.id;
	const cwd = metaPath(input.cwd);
	if (cwd !== undefined) frame.cwd = cwd;
	const title = metaText(input.title);
	if (title !== undefined) frame.title = title;
	if (typeof input.lastActivityMs === "number" && Number.isSafeInteger(input.lastActivityMs) && input.lastActivityMs >= 0) frame.lastActivityMs = input.lastActivityMs;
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

export const encode = (frame: ServerFrame): string => `${JSON.stringify(frame)}\n`;

export type ParsedCommand = { ok: true; command: Command } | { ok: false; error: ErrorFrame };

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

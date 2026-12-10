import assert from "node:assert/strict";
import test from "node:test";
import {
	errorFrame, eventFrame, gapFrame, helloFrame, META_TEXT_MAX_BYTES, metaText, parseCommand, parsePermissionRespond, permissionResultFrame, replayFrame,
	type PermissionStatus,
} from "../src/protocol.ts";
import { approvalDigest } from "../src/phone-request.ts";
import { FIXTURE } from "./support.ts";

const E = "00112233445566aa";

test("frames built by the bridge match the golden fixture shared with the Rust protocol crate", () => {
	assert.deepEqual(helloFrame({ id: "c1", epoch: E, rev: 7, oldestRev: 3, sessionId: "session-1", working: true, questionOpen: false }), FIXTURE.hello);
	assert.deepEqual(helloFrame({ epoch: E, rev: 0, oldestRev: 1, sessionId: "session-1", working: false, questionOpen: false }), FIXTURE.hello_unsolicited);
	assert.ok(!("id" in helloFrame({ epoch: E, rev: 0, oldestRev: 1, sessionId: "s", working: false, questionOpen: false })), "no id key when unsolicited");
	assert.deepEqual(eventFrame({ epoch: E, rev: 8, kind: "message", data: { phase: "end", role: "assistant", text: "hi" } }), FIXTURE.event);
	assert.deepEqual(replayFrame({ id: "c2", epoch: E, gap: false, frames: FIXTURE.replay.frames }), FIXTURE.replay);
	assert.deepEqual(replayFrame({ id: "c3", epoch: E, gap: true, frames: [] }), FIXTURE.replay_gap);
	assert.deepEqual(gapFrame({ epoch: E, rev: 42 }), FIXTURE.gap);
	assert.deepEqual(errorFrame({ id: "c4", code: "read_only", message: "the bridge stream is read-only in this version" }), FIXTURE.error);
	assert.deepEqual(errorFrame({ code: "invalid", message: "not json" }), FIXTURE.error_without_id);
});

test("parseCommand accepts the golden command frames", () => {
	assert.deepEqual(parseCommand(JSON.stringify(FIXTURE.command_hello)), { ok: true, command: FIXTURE.command_hello });
	assert.deepEqual(parseCommand(JSON.stringify(FIXTURE.command_replay)), { ok: true, command: FIXTURE.command_replay });
});

test("parseCommand rejects input that is not a command object, without throwing", () => {
	for (const line of ["", "nope", "[]", "42", "null", JSON.stringify({ id: "x" }), JSON.stringify({ cmd: 7 })]) {
		const result = parseCommand(line);
		assert.equal(result.ok, false, line);
		if (!result.ok) assert.deepEqual([result.error.type, result.error.code], ["error", "invalid"], line);
	}
});

test("parseCommand echoes a string id on rejection and ignores non-string ids", () => {
	const withId = parseCommand(JSON.stringify({ id: "c9", cmd: 7 }));
	assert.ok(!withId.ok && withId.error.id === "c9");
	const badId = parseCommand(JSON.stringify({ id: { x: 1 }, cmd: 7 }));
	assert.ok(!badId.ok && !("id" in badId.error));
});

test("approval events and the permission result match the golden frames shared with the Rust protocol crate", () => {
	assert.deepEqual(eventFrame({ epoch: E, rev: 12, kind: "approval", data: FIXTURE.event_approval.data }), FIXTURE.event_approval);
	assert.deepEqual(eventFrame({ epoch: E, rev: 13, kind: "approval_close", data: { request_id: "req-tool-1", reason: "resolved_remotely" } }), FIXTURE.event_approval_close);
	assert.deepEqual(permissionResultFrame({ id: "c5", status: "resolved" }), FIXTURE.permission_result);
	// The golden approval's digest is the approval digest of exactly the fields it displays.
	const shown = FIXTURE.event_approval.data;
	const digest = approvalDigest({ requestId: shown.request_id, kind: shown.type, tool: shown.tool, title: shown.title, message: shown.message, options: shown.options ?? [] });
	assert.equal(digest.toString("hex"), shown.digest);
});

test("every permission status is built as its wire name", () => {
	for (const status of ["resolved", "already_resolved", "conflict", "expired", "invalid", "unauthorized"] as PermissionStatus[]) {
		assert.deepEqual(permissionResultFrame({ id: "c5", status }), { type: "permission_result", id: "c5", status });
	}
});

test("parsePermissionRespond accepts the golden command and returns its typed fields", () => {
	const parsed = parseCommand(JSON.stringify(FIXTURE.command_permission_respond));
	assert.ok(parsed.ok);
	const result = parsePermissionRespond(parsed.command);
	assert.ok(result.ok);
	assert.deepEqual(result.value, { id: "c5", deviceFingerprint: FIXTURE.command_permission_respond.device_fingerprint, request: FIXTURE.command_permission_respond.request });
});

const respondWith = (patch: (command: Record<string, any>) => void): Record<string, any> => {
	const command = structuredClone(FIXTURE.command_permission_respond);
	patch(command);
	return command;
};

test("parsePermissionRespond refuses a missing field, answering invalid on the command's id", () => {
	for (const key of ["device_fingerprint", "request"]) {
		const result = parsePermissionRespond(respondWith((c) => { delete c[key]; }));
		assert.ok(!result.ok, key);
		assert.deepEqual(result.reply, { type: "permission_result", id: "c5", status: "invalid" }, key);
	}
	for (const key of Object.keys(FIXTURE.command_permission_respond.request)) {
		const result = parsePermissionRespond(respondWith((c) => { delete c.request[key]; }));
		assert.ok(!result.ok, key);
		assert.deepEqual(result.reply, { type: "permission_result", id: "c5", status: "invalid" }, key);
	}
});

test("parsePermissionRespond without a usable id answers with an invalid error frame, not a result", () => {
	for (const id of [undefined, "", 7, "x".repeat(129)]) {
		const result = parsePermissionRespond(respondWith((c) => { if (id === undefined) delete c.id; else c.id = id; }));
		assert.ok(!result.ok);
		assert.deepEqual([result.reply.type, (result.reply as { code?: string }).code], ["error", "invalid"], String(id));
		assert.ok(!("id" in result.reply), String(id));
	}
});

test("parsePermissionRespond refuses unknown fields, wrong types and malformed values", () => {
	const hex64 = "ab".repeat(32);
	const cases: Array<[string, (c: Record<string, any>) => void]> = [
		["extra top-level field", (c) => { c.extra = 1; }],
		["extra request field", (c) => { c.request.extra = 1; }],
		["request is an array", (c) => { c.request = []; }],
		["request is null", (c) => { c.request = null; }],
		["fingerprint upper case", (c) => { c.device_fingerprint = hex64.toUpperCase(); }],
		["fingerprint short", (c) => { c.device_fingerprint = hex64.slice(2); }],
		["nonce upper case", (c) => { c.request.host_nonce = hex64.toUpperCase(); }],
		["nonce not hex", (c) => { c.request.host_nonce = "zz".repeat(32); }],
		["nonce long", (c) => { c.request.host_nonce = `${hex64}00`; }],
		["digest short", (c) => { c.request.digest = hex64.slice(2); }],
		["idem 15 characters", (c) => { c.request.idem = "a".repeat(15); }],
		["idem 65 characters", (c) => { c.request.idem = "a".repeat(65); }],
		["idem with a control character", (c) => { c.request.idem = `${"a".repeat(15)}\n`; }],
		["idem not ASCII", (c) => { c.request.idem = `${"a".repeat(15)}é`; }],
		["sig without padding", (c) => { c.request.sig = "MAYCAQECAQE"; }],
		["sig not canonical base64", (c) => { c.request.sig = "MAYCAQECAQF="; }],
		["sig url-safe alphabet", (c) => { c.request.sig = "-_-_"; }],
		["sig empty", (c) => { c.request.sig = ""; }],
		["sig too long", (c) => { c.request.sig = "A".repeat(100); }],
		["revision negative", (c) => { c.request.revision = -1; }],
		["revision fractional", (c) => { c.request.revision = 1.5; }],
		["revision above 2^53", (c) => { c.request.revision = 2 ** 53; }],
		["revision a string", (c) => { c.request.revision = "12"; }],
		["expires negative", (c) => { c.request.expires = -1; }],
		["expires a string", (c) => { c.request.expires = "1800000120"; }],
		["session_id empty", (c) => { c.request.session_id = ""; }],
		["session_id too long", (c) => { c.request.session_id = "s".repeat(129); }],
		["epoch empty", (c) => { c.request.epoch = ""; }],
		["request_id too long", (c) => { c.request.request_id = "r".repeat(129); }],
		["decision empty", (c) => { c.request.decision = ""; }],
		["decision too long", (c) => { c.request.decision = "d".repeat(33); }],
		["decision not a string", (c) => { c.request.decision = 1; }],
	];
	for (const [name, patch] of cases) {
		const result = parsePermissionRespond(respondWith(patch));
		assert.ok(!result.ok, name);
		assert.deepEqual(result.reply, { type: "permission_result", id: "c5", status: "invalid" }, name);
	}
});

test("parsePermissionRespond accepts the idem bounds and the largest safe integers", () => {
	for (const idem of ["a".repeat(16), "~".repeat(64), `${"a".repeat(15)} `]) {
		assert.ok(parsePermissionRespond(respondWith((c) => { c.request.idem = idem; })).ok, idem);
	}
	assert.ok(parsePermissionRespond(respondWith((c) => { c.request.revision = Number.MAX_SAFE_INTEGER; c.request.expires = 0; })).ok);
});

const base = { epoch: E, rev: 0, oldestRev: 1, sessionId: "s", working: false, questionOpen: false };

test("the hello carries cwd, title and lastActivityMs only when given, and stays golden without them", () => {
	const frame = helloFrame({ ...base, cwd: "/work/app", title: "Fix login", lastActivityMs: 1_700_000_000_123 });
	assert.deepEqual([frame.cwd, frame.title, frame.lastActivityMs], ["/work/app", "Fix login", 1_700_000_000_123]);
	const bare = helloFrame(base);
	for (const key of ["cwd", "title", "lastActivityMs"]) assert.ok(!(key in bare), key);
	const partial = helloFrame({ ...base, cwd: "/work/app", title: "  ", lastActivityMs: Number.NaN });
	for (const key of ["title", "lastActivityMs"]) assert.ok(!(key in partial), `${key} omitted when empty or not a finite non-negative integer`);
});

test("metaText replaces control characters and bounds the UTF-8 length without splitting a character", () => {
	assert.equal(metaText("a\u0000b\nc\u001b[31md\u007fe\u0085f"), "a b c [31md e f");
	assert.equal(metaText("  trimmed  "), "trimmed");
	assert.equal(metaText(""), undefined);
	assert.equal(metaText(42), undefined);
	const long = metaText("x".repeat(5000))!;
	assert.equal(Buffer.byteLength(long), META_TEXT_MAX_BYTES);
	const wide = metaText("😀".repeat(1000))!;
	assert.ok(Buffer.byteLength(wide) <= META_TEXT_MAX_BYTES);
	assert.equal(wide, "😀".repeat(META_TEXT_MAX_BYTES / 4));
	assert.ok(!wide.includes("\ufffd"));
});

test("metaText removes Unicode format characters (bidi overrides and isolates, zero-width, BOM)", () => {
	assert.equal(metaText("a\u202eb\u202ac\u2066d\u2069e\u200bf\u200fg\ufeffh"), "abcdefgh");
	assert.equal(metaText("\u202e\u200b"), undefined);
});

test("the hello cwd must be absolute, and cwd and title are sanitized and bounded", () => {
	assert.ok(!("cwd" in helloFrame({ ...base, cwd: "relative/dir" })));
	const frame = helloFrame({ ...base, cwd: "/work/app", title: "t\u0007\u202e".repeat(1000) });
	assert.ok(Buffer.byteLength(frame.title!) <= META_TEXT_MAX_BYTES);
	assert.ok(!/[\u0000-\u001f\u007f\u202e]/.test(frame.title!));
});

test("a cwd is never altered: one that is too long or needs sanitizing is dropped, not cut or trimmed", () => {
	const cwdOf = (cwd: string) => helloFrame({ ...base, cwd }).cwd;
	assert.equal(cwdOf("/work/app"), "/work/app");
	assert.equal(cwdOf(`/${"d".repeat(META_TEXT_MAX_BYTES - 1)}`)?.length, META_TEXT_MAX_BYTES);
	for (const bad of [`/${"d".repeat(META_TEXT_MAX_BYTES)}`, "/work/app\n", "/work/\u0007app", "/work/\u202eapp", "/work/\u200bapp", " /work/app", "/work/app ", "/wörk/\u0085x"]) {
		assert.equal(cwdOf(bad), undefined, JSON.stringify(bad));
	}
});

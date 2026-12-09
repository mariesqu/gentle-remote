import assert from "node:assert/strict";
import test from "node:test";
import { errorFrame, eventFrame, gapFrame, helloFrame, META_TEXT_MAX_BYTES, metaText, parseCommand, replayFrame } from "../src/protocol.ts";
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

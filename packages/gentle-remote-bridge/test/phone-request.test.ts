import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
	approvalDigest, decisionFits, decisionWire, hostKeyFingerprint, parseDecision, promptMessage, respondMessage, verifyRequestSignature,
	RequestError, type ApprovalContent,
} from "../src/phone-request.ts";

// The shared vectors (docs/vectors/phone-requests.json), produced by crates/phone-request. Every
// case is recomputed here with the TypeScript port; the Rust suite runs the same file.

type Json = Record<string, any>;
const vectors = JSON.parse(readFileSync(fileURLToPath(new URL("../../../docs/vectors/phone-requests.json", import.meta.url)), "utf8")) as Json;
const unhex = (text: string): Buffer => Buffer.from(text, "hex");
const hostFingerprint = unhex(vectors.host_fingerprint);
const hostNonce = unhex(vectors.host_nonce);
const spki = unhex(vectors.key.spki);

const contentOf = (json: Json): ApprovalContent => ({ requestId: json.request_id, kind: json.type, tool: json.tool, title: json.title, message: json.message, options: json.options });

test("the fixture has the expected shape", () => {
	assert.equal(vectors.valid.length, 5);
	assert.equal(vectors.negative_signatures.length, 17);
	assert.equal(vectors.negative_digests.length, 3);
	assert.equal(vectors.negative_decisions.length, 7);
	assert.equal(hostFingerprint.length, 32);
	assert.equal(hostNonce.length, 32);
});

test("every valid vector rebuilds to the exact signed message and its signature verifies", () => {
	for (const vector of vectors.valid as Json[]) {
		const input = vector.input as Json;
		let message: Buffer;
		if (vector.method === "session.prompt") {
			message = promptMessage({ hostFingerprint, sessionId: input.session_id, epoch: input.epoch, revision: input.revision, text: input.text, expires: input.expires, idem: input.idem });
		} else {
			assert.equal(vector.method, "permission.respond", vector.name);
			const content = contentOf(vector.content);
			const digest = unhex(vector.digest);
			assert.deepEqual(approvalDigest(content), digest, `${vector.name}: digest`);
			const decision = parseDecision(input.decision);
			assert.equal(decisionWire(decision), input.decision, `${vector.name}: wire form`);
			decisionFits(decision, content);
			message = respondMessage({ hostFingerprint, sessionId: input.session_id, epoch: input.epoch, revision: input.revision, requestId: input.request_id, hostNonce, digest, decision, expires: input.expires, idem: input.idem });
		}
		assert.equal(message.toString("hex"), vector.message, `${vector.name}: message`);
		assert.deepEqual(verifyRequestSignature(message, spki, unhex(vector.signature)), { ok: true }, `${vector.name}: signature`);
	}
});

test("every negative signature vector is refused with its own error class", () => {
	for (const vector of vectors.negative_signatures as Json[]) {
		assert.deepEqual(verifyRequestSignature(unhex(vector.message), unhex(vector.spki), unhex(vector.signature)), { ok: false, error: vector.error }, vector.name);
	}
});

test("every negative digest vector no longer hashes to its digest", () => {
	for (const vector of vectors.negative_digests as Json[]) {
		assert.notDeepEqual(approvalDigest(contentOf(vector.content)), unhex(vector.digest), vector.name);
	}
});

test("every negative decision vector is refused as a bad decision", () => {
	for (const vector of vectors.negative_decisions as Json[]) {
		assert.throws(() => decisionFits(parseDecision(vector.decision), contentOf(vector.content)), (error) => error instanceof RequestError && error.code === "BadDecision", vector.name);
	}
});

test("a message field is its UTF-8 byte length, not its character count", () => {
	const input = (vectors.valid as Json[]).find((v) => v.name.includes("accents and an emoji"))!.input as Json;
	const message = promptMessage({ hostFingerprint, sessionId: input.session_id, epoch: input.epoch, revision: input.revision, text: input.text, expires: input.expires, idem: input.idem });
	assert.ok(Buffer.byteLength(input.text) > [...input.text].length);
	assert.equal(message.toString("hex"), (vectors.valid as Json[]).find((v) => v.name.includes("accents and an emoji"))!.message);
});

test("the options digest keeps option boundaries", () => {
	const ask = (options: string[]) => approvalDigest({ requestId: "r", kind: "ask_user", title: "t", message: "m", options });
	assert.notDeepEqual(ask(["a", "bc"]), ask(["ab", "c"]));
	assert.notDeepEqual(ask(["a", "b"]), ask(["b", "a"]));
	assert.deepEqual(ask(["a", "b"]), ask(["a", "b"]));
});

test("a malformed approval request has no digest", () => {
	const code = (content: ApprovalContent) => { try { approvalDigest(content); return "none"; } catch (error) { return error instanceof RequestError ? error.code : "other"; } };
	const tool: ApprovalContent = { requestId: "r", kind: "tool", tool: "bash", title: "t", message: "m", options: [] };
	assert.equal(code(tool), "none");
	assert.equal(code({ ...tool, tool: "" }), "BadToolRequest");
	assert.equal(code({ ...tool, tool: null }), "BadToolRequest");
	assert.equal(code({ ...tool, options: ["x"] }), "BadToolRequest");
	const ask: ApprovalContent = { requestId: "r", kind: "ask_user", tool: null, title: "t", message: "m", options: ["x"] };
	assert.equal(code(ask), "none");
	assert.equal(code({ ...ask, tool: "bash" }), "BadAskUser");
	assert.equal(code({ ...ask, options: [] }), "BadAskUser");
});

test("a decision has one canonical wire form", () => {
	assert.deepEqual(parseDecision("allow_once"), { kind: "allow_once" });
	assert.deepEqual(parseDecision("deny"), { kind: "deny" });
	assert.deepEqual(parseDecision("answer:0"), { kind: "answer", index: 0 });
	assert.deepEqual(parseDecision("answer:4294967295"), { kind: "answer", index: 4_294_967_295 });
	for (const bad of ["", "ALLOW_ONCE", "allow_once ", "allow", "answer:", "answer", "answer:00", "answer:1.0", "answer: 1", "answer:1e1", "answer:0x1", "answer:４", "answer:4294967296", "answer:-0"]) {
		assert.throws(() => parseDecision(bad), (error) => error instanceof RequestError && error.code === "BadDecision", JSON.stringify(bad));
	}
	for (const wire of ["allow_once", "deny", "answer:0", "answer:12"]) assert.equal(decisionWire(parseDecision(wire)), wire);
});

test("a decision must fit the request kind and, for an answer, a displayed option", () => {
	const tool: ApprovalContent = { requestId: "r", kind: "tool", tool: "bash", title: "t", message: "m", options: [] };
	const ask: ApprovalContent = { requestId: "r", kind: "ask_user", tool: null, title: "t", message: "m", options: ["a", "b"] };
	assert.doesNotThrow(() => decisionFits({ kind: "allow_once" }, tool));
	assert.doesNotThrow(() => decisionFits({ kind: "deny" }, tool));
	assert.doesNotThrow(() => decisionFits({ kind: "answer", index: 1 }, ask));
	for (const [decision, content] of [[{ kind: "answer", index: 0 }, tool], [{ kind: "allow_once" }, ask], [{ kind: "deny" }, ask], [{ kind: "answer", index: 2 }, ask], [{ kind: "answer", index: -1 }, ask], [{ kind: "answer", index: 0.5 }, ask], [{ kind: "answer", index: Number.NaN }, ask]] as const) {
		assert.throws(() => decisionFits(decision, content), (error) => error instanceof RequestError && error.code === "BadDecision");
	}
});

test("a message number must be a non-negative safe integer", () => {
	const fields = { hostFingerprint, sessionId: "s", epoch: "e", revision: 1, text: "t", expires: 1, idem: "i".repeat(16) };
	assert.doesNotThrow(() => promptMessage(fields));
	for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
		assert.throws(() => promptMessage({ ...fields, revision: bad }), RangeError, String(bad));
		assert.throws(() => promptMessage({ ...fields, expires: bad }), RangeError, String(bad));
	}
});

test("a message field must be the right length", () => {
	const fields = { hostFingerprint, sessionId: "s", epoch: "e", revision: 1, text: "t", expires: 1, idem: "i".repeat(16) };
	assert.throws(() => promptMessage({ ...fields, hostFingerprint: hostFingerprint.subarray(1) }), RangeError);
	const respond = { hostFingerprint, sessionId: "s", epoch: "e", revision: 1, requestId: "r", hostNonce, digest: hostNonce, decision: { kind: "deny" } as const, expires: 1, idem: "i".repeat(16) };
	assert.doesNotThrow(() => respondMessage(respond));
	assert.throws(() => respondMessage({ ...respond, hostNonce: hostNonce.subarray(1) }), RangeError);
	assert.throws(() => respondMessage({ ...respond, digest: hostNonce.subarray(1) }), RangeError);
});

test("the host key fingerprint is the SHA-256 of the 32-byte identity public key", () => {
	const publicKey = Buffer.alloc(32, 7);
	assert.deepEqual(hostKeyFingerprint(publicKey), createHash("sha256").update(publicKey).digest());
	assert.throws(() => hostKeyFingerprint(Buffer.alloc(31)), RangeError);
	assert.throws(() => hostKeyFingerprint(Buffer.alloc(33)), RangeError);
});

test("a signature over another message, and a key that is not a canonical SPKI, never verify", () => {
	const valid = (vectors.valid as Json[])[0];
	const message = unhex(valid.message);
	const signature = unhex(valid.signature);
	assert.deepEqual(verifyRequestSignature(message, spki, signature), { ok: true });
	assert.deepEqual(verifyRequestSignature(Buffer.concat([message, Buffer.from([0])]), spki, signature), { ok: false, error: "BadSignature" });
	assert.deepEqual(verifyRequestSignature(message, Buffer.concat([spki, Buffer.from([0])]), signature), { ok: false, error: "BadKey" });
	assert.deepEqual(verifyRequestSignature(message, spki.subarray(0, 90), signature), { ok: false, error: "BadKey" });
	const offCurve = Buffer.from(spki);
	offCurve[offCurve.length - 1] ^= 1;
	assert.deepEqual(verifyRequestSignature(message, offCurve, signature), { ok: false, error: "BadKey" });
	assert.deepEqual(verifyRequestSignature(message, spki, Buffer.alloc(0)), { ok: false, error: "BadEncoding" });
});

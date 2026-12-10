import { createHash, createPublicKey, verify } from "node:crypto";

// The signed phone requests of docs/PROTOCOL.md ("Signed phone requests"): the bytes a phone
// signs for `session.prompt` and `permission.respond`, the approval content digest, the decision
// forms and the signature check. A TypeScript port of crates/phone-request; both are tested against
// docs/vectors/phone-requests.json. Pure: no I/O, no clock, no randomness.

export const DOMAIN_PROMPT = "gentle-remote/v1/session.prompt";
export const DOMAIN_RESPOND = "gentle-remote/v1/permission.respond";
export const DOMAIN_APPROVAL = "gentle-remote/v1/approval-content";

const KEY_BYTES = 32;
const MAX_U32 = 0xffff_ffff;

/** Why a request is malformed (not a signature failure). */
export type RequestErrorCode = "BadToolRequest" | "BadAskUser" | "BadDecision";
export class RequestError extends Error {
	readonly code: RequestErrorCode;
	constructor(code: RequestErrorCode) {
		super(code);
		this.name = "RequestError";
		this.code = code;
	}
}

/** Each field as a 4-byte big-endian length (of its bytes) then the bytes. */
function fields(parts: Array<Uint8Array | string>): Buffer {
	const out: Buffer[] = [];
	for (const part of parts) {
		const bytes = typeof part === "string" ? Buffer.from(part, "utf8") : Buffer.from(part);
		const length = Buffer.alloc(4);
		length.writeUInt32BE(bytes.length);
		out.push(length, bytes);
	}
	return Buffer.concat(out);
}

/** A number field: 8 bytes big-endian, a non-negative safe integer. */
function number(value: number): Buffer {
	if (!Number.isSafeInteger(value) || value < 0) throw new RangeError("a message number must be a non-negative safe integer");
	const out = Buffer.alloc(8);
	out.writeBigUInt64BE(BigInt(value));
	return out;
}

function exactly32(value: Uint8Array, what: string): Uint8Array {
	if (value.length !== KEY_BYTES) throw new RangeError(`${what} must be 32 bytes`);
	return value;
}

/**
 * The host key fingerprint a signed message binds: SHA-256 of the 32-byte host identity public key.
 * The single place this is defined, so it can follow the pairing code's answer (PROTOCOL.md, open questions).
 */
export function hostKeyFingerprint(identityPublicKey: Uint8Array): Buffer {
	return createHash("sha256").update(exactly32(identityPublicKey, "the host identity public key")).digest();
}

export interface PromptFields {
	hostFingerprint: Uint8Array;
	sessionId: string;
	epoch: string;
	revision: number;
	text: string;
	expires: number;
	idem: string;
}

/** The bytes the phone signs for `session.prompt`; the prompt text enters as SHA-256(text). */
export function promptMessage(f: PromptFields): Buffer {
	return fields([
		DOMAIN_PROMPT,
		exactly32(f.hostFingerprint, "the host fingerprint"),
		f.sessionId,
		f.epoch,
		number(f.revision),
		createHash("sha256").update(f.text, "utf8").digest(),
		number(f.expires),
		f.idem,
	]);
}

export type ApprovalKind = "tool" | "ask_user";

/** The displayed content of a pending request, exactly as the phone shows it. */
export interface ApprovalContent {
	requestId: string;
	kind: ApprovalKind;
	/** Present and non-empty only for `tool`. */
	tool?: string | null;
	title: string;
	message: string;
	/** Non-empty only for `ask_user`. */
	options: readonly string[];
}

/** The approval content digest the bridge emits and the phone recomputes from what it displays. */
export function approvalDigest(c: ApprovalContent): Buffer {
	// Catch-all first: a kind other than `tool` or `ask_user` (possible only from untyped input) is BadToolRequest.
	if (c.kind !== "tool" && c.kind !== "ask_user") throw new RequestError("BadToolRequest");
	const hasTool = c.tool !== undefined && c.tool !== null;
	if (c.kind === "tool" && (!hasTool || c.tool === "" || c.options.length > 0)) throw new RequestError("BadToolRequest");
	if (c.kind === "ask_user" && (hasTool || c.options.length === 0)) throw new RequestError("BadAskUser");
	return createHash("sha256").update(fields([DOMAIN_APPROVAL, c.requestId, c.kind, c.tool ?? "", c.title, c.message, fields([...c.options])])).digest();
}

/** The phone's decision on a pending request. */
export type Decision = { kind: "allow_once" } | { kind: "deny" } | { kind: "answer"; index: number };

const CANONICAL_INDEX = /^(?:0|[1-9][0-9]*)$/;

/** Parses the one canonical wire form of each decision: `allow_once`, `deny` or `answer:<index>`. */
export function parseDecision(wire: string): Decision {
	if (wire === "allow_once") return { kind: "allow_once" };
	if (wire === "deny") return { kind: "deny" };
	if (wire.startsWith("answer:")) {
		const digits = wire.slice("answer:".length);
		if (CANONICAL_INDEX.test(digits) && digits.length <= 10) {
			const index = Number(digits);
			if (index <= MAX_U32) return { kind: "answer", index };
		}
	}
	throw new RequestError("BadDecision");
}

export function decisionWire(decision: Decision): string {
	return decision.kind === "answer" ? `answer:${decision.index}` : decision.kind;
}

/** Throws `BadDecision` unless the decision is an answer the request allows. */
export function decisionFits(decision: Decision, c: ApprovalContent): void {
	const ok = decision.kind === "answer"
		? c.kind === "ask_user" && Number.isSafeInteger(decision.index) && decision.index >= 0 && decision.index < c.options.length
		: c.kind === "tool";
	if (!ok) throw new RequestError("BadDecision");
}

export interface RespondFields {
	hostFingerprint: Uint8Array;
	sessionId: string;
	epoch: string;
	revision: number;
	requestId: string;
	hostNonce: Uint8Array;
	digest: Uint8Array;
	decision: Decision;
	expires: number;
	idem: string;
}

/** The bytes the phone signs for `permission.respond`. */
export function respondMessage(f: RespondFields): Buffer {
	return fields([
		DOMAIN_RESPOND,
		exactly32(f.hostFingerprint, "the host fingerprint"),
		f.sessionId,
		f.epoch,
		number(f.revision),
		f.requestId,
		exactly32(f.hostNonce, "the host nonce"),
		exactly32(f.digest, "the digest"),
		decisionWire(f.decision),
		number(f.expires),
		f.idem,
	]);
}

export type VerifyErrorCode = "BadKey" | "BadEncoding" | "HighS" | "BadSignature";
export type VerifyResult = { ok: true } | { ok: false; error: VerifyErrorCode };

/** The 26 bytes before the point of the one canonical SPKI (uncompressed prime256v1), then 0x04 and X || Y. */
const SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
const SPKI_LENGTH = 91;
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const HALF_ORDER = ORDER >> 1n;

const fail = (error: VerifyErrorCode): VerifyResult => ({ ok: false, error });

/** One strict DER INTEGER at `at`: minimal, positive, at most 32 significant bytes. Returns its value and the next offset. */
function derInteger(der: Uint8Array, at: number): { value: bigint; next: number } | undefined {
	if (der[at] !== 0x02) return undefined;
	const length = der[at + 1];
	if (length === undefined || length === 0 || length >= 0x80 || at + 2 + length > der.length) return undefined;
	const bytes = der.subarray(at + 2, at + 2 + length);
	if ((bytes[0]! & 0x80) !== 0) return undefined; // negative
	if (length > 1 && bytes[0] === 0 && (bytes[1]! & 0x80) === 0) return undefined; // a needless leading zero
	if (length > 33 || (length === 33 && bytes[0] !== 0)) return undefined;
	return { value: BigInt(`0x${Buffer.from(bytes).toString("hex")}`), next: at + 2 + length };
}

/** The scalar pair of the one minimal strict DER form (short-form lengths, nothing after the sequence). */
function parseDerSignature(der: Uint8Array): { r: bigint; s: bigint } | undefined {
	if (der.length < 8 || der[0] !== 0x30 || der[1]! >= 0x80 || der[1] !== der.length - 2) return undefined;
	const r = derInteger(der, 2);
	if (r === undefined) return undefined;
	const s = derInteger(der, r.next);
	if (s === undefined || s.next !== der.length) return undefined;
	if (r.value === 0n || s.value === 0n || r.value >= ORDER || s.value >= ORDER) return undefined;
	return { r: r.value, s: s.value };
}

/**
 * Verifies `sigDer` over `message` with the SPKI DER `spki`: ECDSA P-256 over SHA-256, the one minimal
 * strict DER signature, low-S only. Checked in this order, as in the Rust reference: key, encoding,
 * high-S, then the signature itself. Never throws.
 */
export function verifyRequestSignature(message: Uint8Array, spki: Uint8Array, sigDer: Uint8Array): VerifyResult {
	const keyBytes = Buffer.from(spki);
	if (keyBytes.length !== SPKI_LENGTH || !keyBytes.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX) || keyBytes[SPKI_PREFIX.length] !== 0x04) return fail("BadKey");
	let key;
	try { key = createPublicKey({ key: keyBytes, format: "der", type: "spki" }); } catch { return fail("BadKey"); } // a point that is not on the curve
	const scalars = parseDerSignature(sigDer);
	if (scalars === undefined) return fail("BadEncoding");
	if (scalars.s > HALF_ORDER) return fail("HighS");
	try { return verify("sha256", message, key, Buffer.from(sigDer)) ? { ok: true } : fail("BadSignature"); } catch { return fail("BadSignature"); }
}

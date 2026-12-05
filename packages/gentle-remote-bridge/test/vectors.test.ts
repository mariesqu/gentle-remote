import assert from "node:assert/strict";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { AUTH_DOMAIN, MAC_BYTES, computeMac } from "../src/handshake.ts";

// The shared ADR-0018 fixture, recomputed here with the package's computeMac and a second time
// by hand-building the HMAC input from the ADR text — the same two-way proof the Rust suite
// (crates/shell-client/tests/vectors.rs) runs against the same file.

const fixture = JSON.parse(readFileSync(fileURLToPath(new URL("../../../docs/vectors/local-channel-handshake.json", import.meta.url)), "utf8")) as Record<string, any>;
const b64 = (bytes: Buffer): string => bytes.toString("base64url");
const unb64 = (text: string): Buffer | undefined => (typeof text === "string" && /^[A-Za-z0-9_-]{43}$/.test(text)) ? Buffer.from(text, "base64url") : undefined;
const bytes32 = (vector: Record<string, any>, field: string): Buffer => {
	const decoded = Buffer.from(vector[field], "base64url");
	assert.equal(decoded.length, MAC_BYTES, `${field} is 32 bytes`);
	return decoded;
};

/** Hand-built from the ADR text, independent of src/handshake.ts: T || role || H || B || C. */
const handBuiltMac = (secret: Buffer, role: "host" | "bridge", host: Buffer, bridge: Buffer, channel: string): Buffer => {
	const input = Buffer.concat([Buffer.from(AUTH_DOMAIN, "ascii"), Buffer.from(role, "ascii"), host, bridge, Buffer.from(channel, "utf8")]);
	return createHmac("sha256", secret).update(input).digest();
};

/** The verifier the ADR describes: exactly 32 base64url bytes, compared in constant time. */
const verifies = (secret: Buffer, role: "host" | "bridge", host: Buffer, bridge: Buffer, channel: string, presented: string): boolean => {
	const mac = unb64(presented);
	if (mac === undefined) return false;
	return timingSafeEqual(mac, computeMac(secret, role, host, bridge, channel));
};

test("the fixture's domain tag is the ADR's exact domain tag", () => {
	assert.equal(fixture.domain, AUTH_DOMAIN);
	assert.equal(Buffer.byteLength(AUTH_DOMAIN, "ascii"), 30);
});

test("every vector recomputes with computeMac and the hand-built input; every negative vector is refused", () => {
	assert.ok(Array.isArray(fixture.vectors) && fixture.vectors.length > 0);
	for (const vector of fixture.vectors) {
		const name: string = vector.name;
		const secret = bytes32(vector, "secret");
		const host = bytes32(vector, "hostNonce");
		const bridge = bytes32(vector, "bridgeNonce");
		const channel: string = vector.channel;
		const role: "host" | "bridge" = vector.position ?? "bridge";
		assert.ok(typeof vector.covers === "string" && vector.covers.length > 0, `${name}: every vector names the ADR section it exercises`);
		if (vector.expect === "accept") {
			for (const [field, macRole] of [["bridgeMac", "bridge"], ["hostMac", "host"]] as const) {
				assert.equal(b64(computeMac(secret, macRole, host, bridge, channel)), vector[field], `${name}/${field}: computeMac reproduces the fixture`);
				assert.equal(b64(handBuiltMac(secret, macRole, host, bridge, channel)), vector[field], `${name}/${field}: the hand-built HMAC input reproduces the fixture`);
			}
		} else if (vector.expect === "reject") {
			const presented: string = vector.presentedMac;
			assert.equal(verifies(secret, role, host, bridge, channel, presented), false, `${name}: the flawed proof is refused`);
			const honest = b64(computeMac(secret, role, host, bridge, channel));
			switch (vector.flaw) {
				case "wrong-secret": {
					const other = bytes32(vector, "presentedSecret");
					assert.equal(b64(computeMac(other, role, host, bridge, channel)), presented, `${name}: the flaw is recomputed exactly`);
					break;
				}
				case "swapped-nonces":
					assert.equal(b64(computeMac(secret, role, bridge, host, channel)), presented, `${name}: the flaw is recomputed exactly`);
					break;
				case "wrong-channel":
					assert.equal(b64(computeMac(secret, role, host, bridge, vector.presentedChannel)), presented, `${name}: the flaw is recomputed exactly`);
					break;
				case "wrong-role":
					assert.equal(vector.presentedRole, "host", `${name}: the host's proof reflected in the bridge position`);
					assert.equal(b64(computeMac(secret, vector.presentedRole, host, bridge, channel)), presented, `${name}: the flaw is recomputed exactly`);
					break;
				case "truncated-mac":
					assert.equal(presented, honest.slice(0, -1), `${name}: the honest MAC minus its last character`);
					assert.equal(unb64(presented), undefined, `${name}: it is not a 32-byte base64url value`);
					break;
				case "invalid-mac":
					assert.ok(/[^A-Za-z0-9_-]/.test(presented), `${name}: a character outside base64url`);
					assert.equal(unb64(presented), undefined, `${name}: decoding it must fail`);
					break;
				default:
					assert.fail(`${name}: unknown flaw ${vector.flaw}`);
			}
		} else {
			assert.fail(`${name}: unknown expect ${vector.expect}`);
		}
	}
});

test("the windows pipe vector's <u> is the first 12 hex characters of sha256 over the documented profile path", () => {
	const pipe = fixture.vectors.map((v: Record<string, any>) => v.channel).find((c: string) => c.startsWith("\\\\.\\pipe\\gentle-remote-"));
	assert.ok(pipe, "a windows pipe vector exists");
	const u = createHash("sha256").update("C:\\Users\\alicia", "utf8").digest("hex").slice(0, 12);
	assert.equal(pipe, `\\\\.\\pipe\\gentle-remote-${u}-s-0123456789ab`);
});

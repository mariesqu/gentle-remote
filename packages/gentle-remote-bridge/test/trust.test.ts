import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, readSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test, { after } from "node:test";
import { hostKeyFingerprint } from "../src/phone-request.ts";
import {
	decodeRecord, decodeRegistry, deviceFingerprint, parseDeviceList, readHostIdentityPublicKey, TrustError, TrustStore,
	verifyChain, verifyExtension,
} from "../src/trust.ts";
import {
	buildRecord, buildRegistry, encodeDeviceList, frame, highSTwin, identityFile, installFile, LIST_TAG, newDevice, newKeyPair, sha256,
	type BuiltDevice,
} from "./registry-builder.ts";
import { scratchDir as makeScratchDir } from "./support.ts";

// Every scratch directory this file makes is removed when the file's tests end.
const scratchDirs: string[] = [];
const scratchDir = (): string => { const dir = makeScratchDir(); scratchDirs.push(dir); return dir; };
after(() => { for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true }); });

type Json = Record<string, any>;
const pinVectors = JSON.parse(readFileSync(fileURLToPath(new URL("../../../docs/vectors/registry-pin.json", import.meta.url)), "utf8")) as Json;
const vectorCase = (name: string): Json => (pinVectors.extension as Json[]).find((c) => c.name === name)!;
const hex = (text: string): Buffer => Buffer.from(text, "hex");

/** The error code a call throws, or "none". */
const codeOf = (run: () => unknown): string => {
	try { run(); return "none"; } catch (error) { return error instanceof TrustError ? error.code : `other:${String(error)}`; }
};

// ---- the signed chain, against the shared registry-pin vectors -------------------------------

test("the registry-pin vectors: the genesis record plus its page is a chain whose head is the vector's head", () => {
	const c = vectorCase("extends_first_page");
	const records = [c.pinned_record, ...c.reply.records].map((r: string) => decodeRecord(hex(r)));
	const head = verifyChain(records);
	assert.equal(head.counter, c.reply.head.counter);
	assert.equal(head.digest.toString("hex"), c.reply.head.digest);
	assert.equal(head.digest.toString("hex"), c.expect.pin.slice(18, 82));
});

test("the registry-pin vectors: records after a pinned record are an extension signed by the old key, also across a rotation", () => {
	for (const name of ["extends_first_page", "paged_first_page", "rotation_by_old_key"]) {
		const c = vectorCase(name);
		const pinned = decodeRecord(hex(c.pinned_record));
		const page = c.reply.records.map((r: string) => decodeRecord(hex(r)));
		const head = verifyExtension({ counter: pinned.counter, digest: pinned.digest, key: pinned.key }, page);
		assert.equal(head.counter, pinned.counter + page.length, name);
		assert.deepEqual(head.digest, page[page.length - 1].digest, name);
	}
});

test("the registry-pin vectors: a tampered chain is refused with the matching error", () => {
	const fromGenesis = (name: string) => { const c = vectorCase(name); return () => verifyChain([c.pinned_record, ...c.reply.records].map((r: string) => decodeRecord(hex(r)))); };
	assert.equal(codeOf(fromGenesis("bad_signature")), "bad_signature");
	assert.equal(codeOf(fromGenesis("bad_signature_second_record")), "bad_signature");
	assert.equal(codeOf(fromGenesis("high_s")), "high_s");
	assert.equal(codeOf(fromGenesis("prev_mismatch")), "prev_mismatch");
	assert.equal(codeOf(fromGenesis("counter_gap")), "counter_gap");
	const wrong = vectorCase("wrong_signer");
	const pinned = decodeRecord(hex(wrong.pinned_record));
	assert.equal(codeOf(() => verifyExtension({ counter: pinned.counter, digest: pinned.digest, key: pinned.key }, wrong.reply.records.map((r: string) => decodeRecord(hex(r))))), "wrong_signer");
});

// ---- the signed chain, freshly built ----------------------------------------------------------

const phone = newDevice("Pixel");
const tablet = newDevice("Tablet");

test("a built chain verifies and its head carries the devices digest", () => {
	const registry = buildRegistry([[phone], [phone, tablet], [phone]]);
	const head = verifyChain(registry.records.map(decodeRecord));
	assert.equal(head.counter, 3);
	assert.deepEqual(head.digest, sha256(registry.records[2]!));
	assert.deepEqual(head.devices, sha256(registry.list));
	assert.deepEqual(head.key, registry.key.sec1);
});

test("an empty chain is refused", () => { assert.equal(codeOf(() => verifyChain([])), "corrupt"); });

test("a record that is not 233 bytes, has the wrong tag or an off-curve key is refused", () => {
	const record = buildRegistry([[phone]]).records[0]!;
	assert.equal(codeOf(() => decodeRecord(record.subarray(1))), "corrupt");
	assert.equal(codeOf(() => decodeRecord(Buffer.concat([record, Buffer.from([0])]))), "corrupt");
	const tag = Buffer.from(record);
	tag[0] ^= 1;
	assert.equal(codeOf(() => decodeRecord(tag)), "bad_tag");
	const compressed = Buffer.from(record);
	compressed[104] = 0x02; // SEC1 key must be uncompressed
	assert.equal(codeOf(() => decodeRecord(compressed)), "bad_point");
	const offCurve = Buffer.from(record);
	offCurve[168] ^= 1;
	assert.equal(codeOf(() => decodeRecord(offCurve)), "bad_point");
});

test("a bad signature, a high-S signature, a wrong signer, a counter gap and a prev mismatch are each refused", () => {
	const key = newKeyPair();
	const list = encodeDeviceList([phone]);
	const genesis = buildRecord({ counter: 1, prev: Buffer.alloc(32), devices: sha256(list), key, signer: key });
	const second = (over: Partial<Parameters<typeof buildRecord>[0]>) => buildRecord({ counter: 2, prev: sha256(genesis), devices: sha256(list), key, signer: key, ...over });
	const chain = (...records: Buffer[]) => () => verifyChain(records.map(decodeRecord));
	assert.equal(codeOf(chain(genesis, second({}))), "none");

	const flipped = Buffer.from(second({}));
	flipped[200] ^= 1;
	assert.equal(codeOf(chain(genesis, flipped)), "bad_signature");

	const twin = Buffer.from(second({}));
	highSTwin(twin.subarray(169)).copy(twin, 169);
	assert.equal(codeOf(chain(genesis, twin)), "high_s");
	assert.equal(codeOf(chain(Buffer.concat([genesis.subarray(0, 169), highSTwin(genesis.subarray(169))]))), "high_s");

	const other = newKeyPair();
	assert.equal(codeOf(chain(genesis, second({ key: other, signer: other }))), "wrong_signer"); // a key change signed by the new key, not the old one
	assert.equal(codeOf(chain(genesis, second({ signer: other }))), "bad_signature"); // the record's own key did not sign it either
	assert.equal(codeOf(chain(genesis, second({ counter: 3 }))), "counter_gap");
	assert.equal(codeOf(chain(genesis, second({ prev: Buffer.alloc(32, 9) }))), "prev_mismatch");
	assert.equal(codeOf(chain(buildRecord({ counter: 2, prev: Buffer.alloc(32), devices: sha256(list), key, signer: key }))), "counter_gap");
	assert.equal(codeOf(chain(buildRecord({ counter: 1, prev: Buffer.alloc(32, 1), devices: sha256(list), key, signer: key }))), "prev_mismatch");
	const zeroSignature = Buffer.concat([genesis.subarray(0, 169), Buffer.alloc(64)]);
	assert.equal(codeOf(chain(zeroSignature)), "bad_signature");
});

test("a key change is allowed only when the previous key signs it", () => {
	const first = newKeyPair();
	const next = newKeyPair();
	const list = encodeDeviceList([phone]);
	const genesis = buildRecord({ counter: 1, prev: Buffer.alloc(32), devices: sha256(list), key: first, signer: first });
	const rotated = buildRecord({ counter: 2, prev: sha256(genesis), devices: sha256(list), key: next, signer: first });
	assert.equal(verifyChain([genesis, rotated].map(decodeRecord)).counter, 2);
	const selfSigned = buildRecord({ counter: 2, prev: sha256(genesis), devices: sha256(list), key: next, signer: next });
	assert.equal(codeOf(() => verifyChain([genesis, selfSigned].map(decodeRecord))), "wrong_signer");
});

// ---- the file framing and the device list -----------------------------------------------------

test("a registry decodes to the head's devices, found by the lowercase hex SHA-256 of the SEC1 key", () => {
	const registry = buildRegistry([[phone, tablet]]);
	const loaded = decodeRegistry(registry.bytes);
	assert.equal(loaded.head.counter, 1);
	assert.deepEqual(loaded.genesisDigest, sha256(registry.records[0]!));
	assert.equal(loaded.devices.size, 2);
	assert.equal(deviceFingerprint(phone.approval.sec1), phone.fingerprint);
	assert.match(phone.fingerprint, /^[0-9a-f]{64}$/);
	const found = loaded.devices.get(phone.fingerprint)!;
	assert.equal(found.label, "Pixel");
	assert.deepEqual(found.approvalKey, phone.approval.sec1);
	assert.deepEqual(found.approvalSpki, phone.approval.spki);
	assert.equal(loaded.devices.get("0".repeat(64)), undefined);
});

test("the file framing is strict", () => {
	const registry = buildRegistry([[phone], [phone, tablet]]);
	const bytes = registry.bytes;
	const mutate = (edit: (copy: Buffer) => Buffer): string => codeOf(() => decodeRegistry(edit(Buffer.from(bytes))));
	assert.equal(mutate((b) => b), "none");
	assert.equal(mutate((b) => { b[0] ^= 1; return b; }), "corrupt");
	assert.equal(mutate((b) => { b[4] = 1; return b; }), "corrupt");
	assert.equal(mutate((b) => { b[4] = 3; return b; }), "corrupt");
	assert.equal(mutate((b) => b.subarray(0, 8)), "corrupt");
	assert.equal(mutate((b) => { b.writeUInt32BE(0, 5); return b; }), "corrupt");
	assert.equal(mutate((b) => { b.writeUInt32BE(1000, 5); return b; }), "corrupt");
	assert.equal(mutate((b) => { b.writeUInt32BE(3, 5); return b; }), "bad_tag"); // the third "record" is the start of the device list
	assert.equal(mutate((b) => b.subarray(0, 9 + 233)), "corrupt"); // no device list
});

test("a device list that no longer hashes to the head's devices digest is refused", () => {
	const registry = buildRegistry([[phone]]);
	assert.equal(codeOf(() => decodeRegistry(frame(registry.records, encodeDeviceList([phone, tablet])))), "devices_digest_mismatch");
	assert.equal(codeOf(() => decodeRegistry(Buffer.concat([registry.bytes, Buffer.from([0])]))), "devices_digest_mismatch");
});

/** A registry whose head signs exactly `list`, so only the list's own structure can fail. */
const withList = (list: Buffer): Buffer => {
	const key = newKeyPair();
	const record = buildRecord({ counter: 1, prev: Buffer.alloc(32), devices: sha256(list), key, signer: key });
	return frame([record], list);
};
const listOf = (...devices: BuiltDevice[]): Buffer => encodeDeviceList(devices);

test("a corrupt device list is refused even when its digest is signed", () => {
	assert.equal(codeOf(() => decodeRegistry(withList(listOf(phone)))), "none");
	assert.equal(codeOf(() => decodeRegistry(withList(listOf())) ), "none");
	const good = listOf(phone);
	const cases: Array<[string, Buffer]> = [
		["wrong list tag", Buffer.concat([Buffer.from("gentle-remote/v1/devices-list"), good.subarray(LIST_TAG.length)])],
		["truncated entry", good.subarray(0, good.length - 1)],
		["trailing byte", Buffer.concat([good, Buffer.from([0])])],
		["count above what the bytes hold", (() => { const b = Buffer.from(good); b.writeUInt32BE(2, LIST_TAG.length); return b; })()],
		["count above 1024", (() => { const b = Buffer.from(good); b.writeUInt32BE(1025, LIST_TAG.length); return b; })()],
		["unknown security level", listOf({ ...phone, level: 3 })],
		["unverified attestation", listOf({ ...phone, attested: 0 })],
		["attestation flag 2", listOf({ ...phone, attested: 2 })],
		["label that is not UTF-8", (() => { const b = Buffer.from(good); b[LIST_TAG.length + 4 + 65 + 2 + 2] = 0xff; return b; })()],
		["approval key that is not uncompressed", (() => { const b = Buffer.from(good); b[LIST_TAG.length + 4] = 0x02; return b; })()],
		["connection key that is not a canonical SPKI", (() => { const b = Buffer.from(good); b[good.length - 91] ^= 1; return b; })()],
		["allowlist name with an upper-case letter", listOf({ ...phone, allowlist: ["Session.List"] })],
		["allowlist not ascending", listOf({ ...phone, allowlist: ["session.list", "host.info"] })],
		["allowlist name repeated", listOf({ ...phone, allowlist: ["host.info", "host.info"] })],
	];
	for (const [name, list] of cases) assert.equal(codeOf(() => decodeRegistry(withList(list))), "bad_device_list", name);
	assert.equal(codeOf(() => decodeRegistry(withList(listOf({ ...phone, allowlist: ["host.info", "session.list"] })))), "none");
});

test("a device list must be sorted by fingerprint, without a repeated approval key or connection key", () => {
	const [a, b] = [phone, tablet].sort((x, y) => Buffer.compare(hex(x.fingerprint), hex(y.fingerprint)));
	const entry = (d: BuiltDevice) => listOf(d).subarray(LIST_TAG.length + 4);
	const body = (...entries: Buffer[]) => { const count = Buffer.alloc(4); count.writeUInt32BE(entries.length); return Buffer.concat([LIST_TAG, count, ...entries]); };
	assert.equal(codeOf(() => decodeRegistry(withList(body(entry(a!), entry(b!))))), "none");
	assert.equal(codeOf(() => decodeRegistry(withList(body(entry(b!), entry(a!))))), "bad_device_list");
	assert.equal(codeOf(() => decodeRegistry(withList(body(entry(a!), entry(a!))))), "bad_device_list");
	const sharedConnection: BuiltDevice = { ...tablet, connection: phone.connection };
	assert.equal(codeOf(() => decodeRegistry(withList(listOf(phone, sharedConnection)))), "bad_device_list");
});

test("parseDeviceList returns the entries in list order with their fields", () => {
	const devices = parseDeviceList(listOf(phone, tablet));
	assert.deepEqual(devices.map((d) => d.fingerprint), [phone.fingerprint, tablet.fingerprint].sort());
	const found = devices.find((d) => d.fingerprint === tablet.fingerprint)!;
	assert.deepEqual([found.label, found.level, found.allowlist], ["Tablet", 1, []]);
	assert.deepEqual(found.connectionSpki, tablet.connection.spki);
});

// ---- the host identity file -------------------------------------------------------------------

const publicKey = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1));

test("the identity reader returns the public key and reads only the first 37 bytes", () => {
	const dir = scratchDir();
	const path = join(dir, "identity");
	installFile(path, identityFile(publicKey, Buffer.from("S".repeat(32))));
	const reads: Array<[number, number]> = [];
	const key = readHostIdentityPublicKey(path, { read: (fd, buffer, offset, length, position) => { reads.push([Number(position), length]); return readSync(fd, buffer, offset, length, position); } });
	assert.deepEqual(key, publicKey);
	assert.ok(reads.length > 0);
	for (const [position, length] of reads) assert.ok(position >= 0 && position + length <= 37, `read of ${length} at ${position}`);
	assert.deepEqual(hostKeyFingerprint(key), sha256(publicKey));
});

test("the identity reader does not care what follows byte 37", () => {
	const dir = scratchDir();
	const path = join(dir, "identity");
	installFile(path, Buffer.concat([identityFile(publicKey).subarray(0, 37), Buffer.alloc(40, 0xff)]));
	assert.deepEqual(readHostIdentityPublicKey(path), publicKey);
});

test("the identity reader refuses what is not the host's own private identity file", () => {
	const dir = scratchDir();
	const at = (name: string) => join(dir, name);
	const good = identityFile(publicKey);
	installFile(at("magic"), Buffer.concat([Buffer.from("GRIX"), good.subarray(4)]));
	installFile(at("version"), Buffer.concat([good.subarray(0, 4), Buffer.from([2]), good.subarray(5)]));
	installFile(at("short"), good.subarray(0, 40));
	installFile(at("loose"), good, 0o644);
	installFile(at("group"), good, 0o640);
	installFile(at("readonly"), good, 0o400);
	installFile(at("ok"), good);
	symlinkSync(at("ok"), at("link"));
	mkdirSync(at("dir"));
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("missing"))), "missing");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("magic"))), "corrupt");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("version"))), "corrupt");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("short"))), "corrupt");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("loose"))), "unsafe_file");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("group"))), "unsafe_file");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("readonly"))), "unsafe_file");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("link"))), "not_regular");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("dir"))), "not_regular");
	assert.equal(codeOf(() => readHostIdentityPublicKey(at("ok"), { uid: (process.getuid?.() ?? 0) + 1 })), "unsafe_file");
	assert.deepEqual(readHostIdentityPublicKey(at("ok")), publicKey);
});

// ---- the store: files, reload, lineage --------------------------------------------------------

interface Fixture { registryFile: string; identityFile: string; store: TrustStore }
function fixture(registry: Buffer): Fixture {
	const dir = scratchDir();
	const registryFile = join(dir, "registry");
	const identity = join(dir, "identity");
	installFile(registryFile, registry);
	installFile(identity, identityFile(publicKey));
	return { registryFile, identityFile: identity, store: new TrustStore({ registryFile, identityFile: identity }) };
}
const refusal = (result: ReturnType<TrustStore["lookup"]>): string => (result.ok ? "none" : result.error);

test("a lookup finds an activated device and the host fingerprint to sign against", () => {
	const f = fixture(buildRegistry([[phone, tablet]]).bytes);
	const result = f.store.lookup(phone.fingerprint);
	assert.ok(result.ok);
	assert.deepEqual(result.device.approvalSpki, phone.approval.spki);
	assert.equal(result.device.label, "Pixel");
	assert.deepEqual(result.hostFingerprint, hostKeyFingerprint(publicKey));
	assert.equal(result.head.counter, 1);
});

test("a device that is not in the signed list is unknown, whatever the lookup text is", () => {
	const f = fixture(buildRegistry([[phone]]).bytes);
	assert.equal(refusal(f.store.lookup(tablet.fingerprint)), "unknown_device");
	assert.equal(refusal(f.store.lookup(phone.fingerprint.toUpperCase())), "unknown_device");
	assert.equal(refusal(f.store.lookup("")), "unknown_device");
	assert.equal(refusal(f.store.lookup(phone.fingerprint.slice(0, 8))), "unknown_device");
});

test("a revoked device is unknown at the very next lookup", () => {
	const chain = buildRegistry([[phone, tablet], [phone]]);
	const f = fixture(chain.at(0));
	assert.equal(refusal(f.store.lookup(tablet.fingerprint)), "none");
	installFile(f.registryFile, chain.bytes);
	assert.equal(refusal(f.store.lookup(tablet.fingerprint)), "unknown_device");
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
});

test("the registry is verified once, then again only when the file's stat or content changes", () => {
	const chain = buildRegistry([[phone], [phone, tablet]]);
	const f = fixture(chain.at(0));
	f.store.lookup(phone.fingerprint);
	f.store.lookup(phone.fingerprint);
	assert.equal(f.store.verifications, 1);
	installFile(f.registryFile, chain.at(0)); // a new inode with the same bytes: the content hash saves the verification
	f.store.lookup(phone.fingerprint);
	assert.equal(f.store.verifications, 1);
	installFile(f.registryFile, chain.bytes);
	assert.equal(refusal(f.store.lookup(tablet.fingerprint)), "none");
	assert.equal(f.store.verifications, 2);
});

test("a registry rolled back to a lower counter is refused until a head at or above the highest seen returns", () => {
	const chain = buildRegistry([[phone], [phone, tablet], [phone, tablet]]);
	const f = fixture(chain.bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	installFile(f.registryFile, chain.at(0));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "rollback");
	assert.equal(refusal(f.store.lookup(tablet.fingerprint)), "rollback");
	installFile(f.registryFile, chain.bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
});

test("a registry with another genesis is refused, even a valid one at a higher counter", () => {
	const f = fixture(buildRegistry([[phone]]).bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	installFile(f.registryFile, buildRegistry([[phone], [phone], [phone]]).bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "lineage_changed");
});

test("a fork at the highest counter, with another head digest, is refused", () => {
	const base = buildRegistry([[phone], [phone, tablet]]);
	const f = fixture(base.bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	const list = encodeDeviceList([phone]);
	const fork = buildRecord({ counter: 2, prev: sha256(base.records[0]!), devices: sha256(list), key: base.key, signer: base.key });
	installFile(f.registryFile, frame([base.records[0]!, fork], list));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "lineage_changed");
});

/** A fork of `base` that keeps record 1 and signs `extra` further records under `key`, so it reaches a higher counter. */
function forkOf(base: { records: Buffer[]; key: ReturnType<typeof newKeyPair> }, keep: number, key: ReturnType<typeof newKeyPair>, signer: ReturnType<typeof newKeyPair>, total: number): Buffer {
	const list = encodeDeviceList([phone, newDevice("Fork")]);
	const records = base.records.slice(0, keep);
	while (records.length < total) {
		const record = buildRecord({ counter: records.length + 1, prev: sha256(records[records.length - 1]!), devices: sha256(list), key, signer });
		records.push(record);
	}
	return frame(records, list);
}

test("a fork that branches below the pinned head and reaches a higher counter is refused, and the pin does not move", () => {
	const base = buildRegistry([[phone], [phone, tablet], [phone, tablet]]);
	const f = fixture(base.bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	installFile(f.registryFile, forkOf(base, 1, base.key, base.key, 5)); // the genesis, then a different counter 2, 3, 4 and 5
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "lineage_changed");
	installFile(f.registryFile, forkOf(base, 2, base.key, base.key, 4)); // branches just below the head
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "lineage_changed");
	installFile(f.registryFile, base.bytes); // the pin is where it was: the real chain is still accepted
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
});

test("a fork signed by a superseded key, branching before its rotation, is refused", () => {
	const oldKey = newKeyPair();
	const newerKey = newKeyPair();
	const list = encodeDeviceList([phone]);
	const genesis = buildRecord({ counter: 1, prev: Buffer.alloc(32), devices: sha256(list), key: oldKey, signer: oldKey });
	const rotation = buildRecord({ counter: 2, prev: sha256(genesis), devices: sha256(list), key: newerKey, signer: oldKey });
	const afterRotation = buildRecord({ counter: 3, prev: sha256(rotation), devices: sha256(list), key: newerKey, signer: newerKey });
	const f = fixture(frame([genesis, rotation, afterRotation], list));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	// The old key keeps signing a branch of its own from record 1: valid as a chain, but not this lineage's.
	installFile(f.registryFile, forkOf({ records: [genesis], key: oldKey }, 1, oldKey, oldKey, 4));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "lineage_changed");
	installFile(f.registryFile, frame([genesis, rotation, afterRotation], list));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
});

test("a refused file is verified once: an unchanged refused file returns the same error from its stat alone", () => {
	const base = buildRegistry([[phone], [phone, tablet]]);
	const f = fixture(base.bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	assert.equal(f.store.verifications, 1);
	const forged = Buffer.from(base.bytes);
	forged[9 + 233 + 200] ^= 1;
	installFile(f.registryFile, forged);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "bad_signature");
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "bad_signature");
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "bad_signature");
	assert.equal(f.store.verifications, 2);
	installFile(f.registryFile, forged); // the same refused bytes in a new file: still no new verification
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "bad_signature");
	assert.equal(f.store.verifications, 2);
	installFile(f.registryFile, base.bytes); // a changed file is looked at again, and accepted
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	assert.equal(f.store.verifications, 2); // its hash is the accepted one's
	const rollback = base.at(0);
	installFile(f.registryFile, rollback);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "rollback");
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "rollback");
	assert.equal(f.store.verifications, 3);
});

test("a refusal that is about the file, not its content, is not remembered", () => {
	const base = buildRegistry([[phone]]);
	const f = fixture(base.bytes);
	chmodSync(f.registryFile, 0o644);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "unsafe_file");
	chmodSync(f.registryFile, 0o600);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
});

test("a chain that is valid at the file level but forged is refused with the chain's own error", () => {
	const key = newKeyPair();
	const good = buildRegistry([[phone], [phone]], key);
	const forged = Buffer.from(good.bytes);
	forged[9 + 233 + 200] ^= 1;
	const f = fixture(forged);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "bad_signature");
});

test("the registry file must be a regular file of this user, mode 0600, within the size cap", () => {
	const bytes = buildRegistry([[phone]]).bytes;
	const f = fixture(bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	chmodSync(f.registryFile, 0o644);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "unsafe_file");
	chmodSync(f.registryFile, 0o600);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");

	const dir = scratchDir();
	const identity = join(dir, "identity");
	installFile(identity, identityFile(publicKey));
	const at = (name: string) => join(dir, name);
	const storeFor = (registryFile: string, extra: { uid?: number } = {}) => new TrustStore({ registryFile, identityFile: identity, ...extra });
	assert.equal(refusal(storeFor(at("missing")).lookup(phone.fingerprint)), "missing");
	installFile(at("real"), bytes);
	symlinkSync(at("real"), at("link"));
	assert.equal(refusal(storeFor(at("link")).lookup(phone.fingerprint)), "not_regular");
	mkdirSync(at("dir"));
	assert.equal(refusal(storeFor(at("dir")).lookup(phone.fingerprint)), "not_regular");
	execFileSync("mkfifo", [at("fifo")]);
	assert.equal(refusal(storeFor(at("fifo")).lookup(phone.fingerprint)), "not_regular");
	assert.equal(refusal(storeFor(at("real"), { uid: (process.getuid?.() ?? 0) + 1 }).lookup(phone.fingerprint)), "unsafe_file");
	writeFileSync(at("big"), "");
	chmodSync(at("big"), 0o600);
	truncateSync(at("big"), 8 * 1024 * 1024 + 1);
	assert.equal(refusal(storeFor(at("big")).lookup(phone.fingerprint)), "too_large");
	installFile(at("garbage"), Buffer.from("not a registry at all"));
	assert.equal(refusal(storeFor(at("garbage")).lookup(phone.fingerprint)), "corrupt");
});

test("an unusable host identity fails the lookup closed, and it is read afresh each time", () => {
	const f = fixture(buildRegistry([[phone]]).bytes);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "none");
	installFile(f.identityFile, identityFile(publicKey), 0o644);
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "unsafe_file");
	const rotated = Buffer.alloc(32, 9);
	installFile(f.identityFile, identityFile(rotated));
	const result = f.store.lookup(phone.fingerprint);
	assert.ok(result.ok);
	assert.deepEqual(result.hostFingerprint, hostKeyFingerprint(rotated));
	installFile(f.identityFile, Buffer.from("junk"));
	assert.equal(refusal(f.store.lookup(phone.fingerprint)), "corrupt");
});

test("a lookup never throws, whatever the files hold", () => {
	const dir = scratchDir();
	const store = new TrustStore({ registryFile: join(dir, "nope"), identityFile: join(dir, "nada") });
	assert.equal(refusal(store.lookup(phone.fingerprint)), "missing");
	installFile(join(dir, "nope"), Buffer.from("x"));
	assert.equal(refusal(store.lookup(phone.fingerprint)), "corrupt");
});

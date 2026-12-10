import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { chmodSync, renameSync, writeFileSync } from "node:fs";

// Test-only builder of signed registries, device lists and identity files in the byte layouts of
// crates/registry (Record), crates/registry-writer (store.rs file framing, devices.rs list) and
// crates/host-identity (file format v1). It signs with node crypto and normalises to low-S; the
// production code under test never signs.

const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
export const RECORD_TAG = Buffer.from("gentle-remote/v1/registry-record");
export const LIST_TAG = Buffer.from("gentle-remote/v2/devices-list");

export const sha256 = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();
const u16 = (n: number): Buffer => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n: number): Buffer => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

export interface KeyPair { privateKey: KeyObject; sec1: Buffer; spki: Buffer }

export function newKeyPair(): KeyPair {
	const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
	return { privateKey, spki, sec1: spki.subarray(SPKI_PREFIX.length) };
}

/** A raw r||s signature over SHA-256 with s normalised to the low half (ADR-0016). */
export function signRaw(privateKey: KeyObject, message: Uint8Array): Buffer {
	const raw = sign("sha256", message, { key: privateKey, dsaEncoding: "ieee-p1363" });
	return normaliseLowS(raw);
}

export function normaliseLowS(raw: Buffer): Buffer {
	const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
	if (s <= ORDER >> 1n) return raw;
	return Buffer.concat([raw.subarray(0, 32), Buffer.from((ORDER - s).toString(16).padStart(64, "0"), "hex")]);
}

const derInt = (bytes: Buffer): Buffer => {
	let start = 0;
	while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
	const trimmed = bytes.subarray(start);
	const body = (trimmed[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed;
	return Buffer.concat([Buffer.from([0x02, body.length]), body]);
};

/** The minimal strict DER form of a raw r||s signature, as the Android Keystore produces it. */
export function derFromRaw(raw: Buffer): Buffer {
	const body = Buffer.concat([derInt(raw.subarray(0, 32)), derInt(raw.subarray(32))]);
	return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** A low-S DER signature over SHA-256 of `message`: what a phone sends in `sig` (before Base64). */
export const signDer = (privateKey: KeyObject, message: Uint8Array): Buffer => derFromRaw(signRaw(privateKey, message));

/** The high-S twin of a valid raw signature: still verifies, but is refused by the registry rules. */
export function highSTwin(raw: Buffer): Buffer {
	const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
	return Buffer.concat([raw.subarray(0, 32), Buffer.from((ORDER - s).toString(16).padStart(64, "0"), "hex")]);
}

export interface BuiltDevice {
	approval: KeyPair;
	connection: KeyPair;
	label: string;
	fingerprint: string;
	level: number;
	attested: number;
	allowlist: string[];
}

export function newDevice(label = "Pixel", overrides: Partial<Pick<BuiltDevice, "level" | "attested" | "allowlist">> = {}): BuiltDevice {
	const approval = newKeyPair();
	return { approval, connection: newKeyPair(), label, fingerprint: sha256(approval.sec1).toString("hex"), level: overrides.level ?? 1, attested: overrides.attested ?? 1, allowlist: overrides.allowlist ?? [] };
}

/** One entry of the device list: crates/registry-writer devices.rs `encode_into`. */
export function encodeEntry(device: BuiltDevice): Buffer {
	const label = Buffer.from(device.label, "utf8");
	const names = device.allowlist.map((name) => Buffer.concat([Buffer.from([name.length]), Buffer.from(name, "ascii")]));
	return Buffer.concat([device.approval.sec1, Buffer.from([device.level, device.attested]), u16(label.length), label, u16(names.length), ...names, device.connection.spki]);
}

/** The canonical list: LIST_TAG || u32 count || entries sorted ascending by SHA-256(approval key). */
export function encodeDeviceList(devices: BuiltDevice[]): Buffer {
	const sorted = [...devices].sort((a, b) => Buffer.compare(Buffer.from(a.fingerprint, "hex"), Buffer.from(b.fingerprint, "hex")));
	return Buffer.concat([LIST_TAG, u32(sorted.length), ...sorted.map(encodeEntry)]);
}

export interface RecordFields { counter: number; prev: Buffer; devices: Buffer; key: KeyPair; signer: KeyPair }

/** crates/registry `Record::encode`: tag(32) || counter u64 || prev(32) || devices(32) || key(65) || signature(64) = 233 bytes. */
export function buildRecord(fields: RecordFields): Buffer {
	const signed = Buffer.concat([RECORD_TAG, u64(fields.counter), fields.prev, fields.devices, fields.key.sec1]);
	return Buffer.concat([signed, signRaw(fields.signer.privateKey, signed)]);
}

export interface BuiltRegistry {
	records: Buffer[];
	/** The device list each record signs, in order. */
	lists: Buffer[];
	/** The list of the head record. */
	list: Buffer;
	/** The file at the head. */
	bytes: Buffer;
	/** The file as it was at record `index` (0-based): the same lineage, an earlier head. ECDSA signatures are random, so a lineage is built once. */
	at(index: number): Buffer;
	key: KeyPair;
}

/** `GRRG || version u8 = 2 || count u32 BE || records || device list` (registry-writer store.rs). */
export function frame(records: Buffer[], list: Buffer, version = 2): Buffer {
	return Buffer.concat([Buffer.from("GRRG"), Buffer.from([version]), u32(records.length), ...records, list]);
}

/** A chain whose record `i` signs the device set `steps[i]`, all under `key` (the genesis record signs itself). */
export function buildRegistry(steps: BuiltDevice[][], key: KeyPair = newKeyPair()): BuiltRegistry {
	const records: Buffer[] = [];
	const lists: Buffer[] = [];
	let prev: Buffer = Buffer.alloc(32);
	steps.forEach((devices, index) => {
		const list = encodeDeviceList(devices);
		const record = buildRecord({ counter: index + 1, prev, devices: sha256(list), key, signer: key });
		records.push(record);
		lists.push(list);
		prev = sha256(record);
	});
	const at = (index: number): Buffer => frame(records.slice(0, index + 1), lists[index]!);
	return { records, lists, list: lists[lists.length - 1]!, bytes: at(records.length - 1), at, key };
}

/** The identity file of crates/host-identity (file format v1): `GRID || version 1 || public(32) || secret(32) || count u32 BE`. */
export function identityFile(publicKey: Buffer, tail: Buffer = Buffer.alloc(32, 0xee)): Buffer {
	return Buffer.concat([Buffer.from("GRID"), Buffer.from([1]), publicKey, tail.subarray(0, 32), u32(0)]);
}

/** Writes through a temporary file and a rename, as the host does, so the inode changes. */
export function installFile(path: string, bytes: Buffer, mode = 0o600): void {
	const temporary = `${path}.tmp`;
	writeFileSync(temporary, bytes);
	chmodSync(temporary, mode);
	renameSync(temporary, path);
}

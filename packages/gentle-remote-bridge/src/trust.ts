import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, type Stats } from "node:fs";
import { hostKeyFingerprint } from "./phone-request.ts";

// The bridge's own view of who may approve: the signed approved-device registry and the host
// identity, read from files the bridge locates itself (never from a command). Every check here
// fails closed with a typed error; the caller maps all of them to `unauthorized`. Binary layouts are
// ported from the Rust writers and pinned by the tests:
//
//   registry record   crates/registry/src/lib.rs `Record` (233 bytes), ADR-0016:
//                     tag(32) "gentle-remote/v1/registry-record" | counter u64 BE (32..40) | prev(32) (40..72)
//                     | devices digest(32) (72..104) | key SEC1 uncompressed(65) (104..169) | signature r||s(64) (169..233)
//                     The signature covers bytes 0..169 (`SIGNED_LEN`); the digest of a record is SHA-256 of all 233.
//   registry file     crates/registry-writer/src/store.rs: "GRRG" | version u8 = 2 | record count u32 BE (5..9)
//                     | records (233 each) | device list to the end of the file; at most 8 MiB (`HARD_MAX_FILE_LEN`).
//   device list       crates/registry-writer/src/devices.rs, ADR-0017: "gentle-remote/v2/devices-list" | count u32 BE (<= 1024)
//                     | entries ascending by SHA-256(approval key); entry = approval key SEC1(65) | level u8 (1 or 2)
//                     | attestation_verified u8 (production: 1) | label length u16 BE (<= 256) | label UTF-8
//                     | allowlist count u16 BE (<= 256) | allowlist names (u8 length 1..64 of [a-z0-9._-], ascending, unique)
//                     | connection key SPKI(91, `DEVICE_SPKI_LEN`). Its SHA-256 is the head record's devices digest.
//   identity file     crates/host-identity/src/lib.rs file format v1: "GRID" | version u8 = 1 | public key(32) (5..37)
//                     | secret key(32) (37..69) | handover count u32 BE (69..73) | handover entries. Only 0..37 is ever read.
//
// The signer rule (crates/registry `check`): record 1 signs itself; every later record is signed by the key of the
// previous record, so a key change is signed by the old key.

export type TrustErrorCode =
	| "missing" | "not_regular" | "unsafe_file" | "too_large" | "io"
	| "corrupt" | "bad_tag" | "bad_point" | "counter_gap" | "prev_mismatch" | "wrong_signer" | "bad_signature" | "high_s"
	| "devices_digest_mismatch" | "bad_device_list"
	| "lineage_changed" | "rollback" | "unknown_device";

/** A refusal. The code is the whole message: nothing here ever carries key material or file contents. */
export class TrustError extends Error {
	readonly code: TrustErrorCode;
	/** The position of the offending record in a chain refusal. */
	readonly index?: number;
	constructor(code: TrustErrorCode, index?: number) {
		super(code);
		this.name = "TrustError";
		this.code = code;
		if (index !== undefined) this.index = index;
	}
}

export const RECORD_LEN = 233;
const SIGNED_LEN = 169;
const RECORD_TAG = Buffer.from("gentle-remote/v1/registry-record");
const LIST_TAG = Buffer.from("gentle-remote/v2/devices-list");
const REGISTRY_MAGIC = Buffer.from("GRRG");
const REGISTRY_VERSION = 2;
const HEADER_LEN = 9;
const HARD_MAX_FILE_LEN = 8 * 1024 * 1024;
const MAX_DEVICES = 1024;
const MAX_LABEL_BYTES = 256;
const MAX_ALLOWLIST_ENTRIES = 256;
const SPKI_LEN = 91;
const SEC1_LEN = 65;
/** crates/registry-writer `MIN_ENTRY`: key, level, attestation, label length, one label byte, allowlist count, connection key. */
const MIN_ENTRY = SEC1_LEN + 1 + 1 + 2 + 1 + 2 + SPKI_LEN;
const IDENTITY_MAGIC = Buffer.from("GRID");
const IDENTITY_VERSION = 1;
const IDENTITY_FIXED = 73;
const IDENTITY_READ = 37;
/** The 26 bytes before the point of the one canonical SPKI (uncompressed prime256v1). */
const SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const HALF_ORDER = ORDER >> 1n;
const NAME = /^[a-z0-9._-]{1,64}$/;

const sha256 = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();

/** The SPKI DER of an uncompressed SEC1 P-256 point: what `verifyRequestSignature` takes. */
export const spkiOfSec1 = (sec1: Uint8Array): Buffer => Buffer.concat([SPKI_PREFIX, sec1]);

/** An approval key's fingerprint: lowercase hex SHA-256 of its 65-byte SEC1 form (the registry's sort key). */
export const deviceFingerprint = (sec1: Uint8Array): string => sha256(sec1).toString("hex");

function publicKeyOfSec1(sec1: Uint8Array): KeyObject {
	if (sec1.length !== SEC1_LEN || sec1[0] !== 0x04) throw new TrustError("bad_point");
	try { return createPublicKey({ key: spkiOfSec1(sec1), format: "der", type: "spki" }); } catch { throw new TrustError("bad_point"); }
}

// ---- the signed chain -------------------------------------------------------------------------

export interface RegistryRecord {
	counter: number;
	prev: Buffer;
	/** The devices digest this record signs. */
	devices: Buffer;
	/** The registry key current at this record, SEC1 uncompressed. */
	key: Buffer;
	keyObject: KeyObject;
	signature: Buffer;
	/** The 169 signed bytes. */
	signed: Buffer;
	/** SHA-256 of the 233 record bytes: the head digest when this is the head. */
	digest: Buffer;
}

/** crates/registry `Record::decode`: strict length, tag and key point. */
export function decodeRecord(bytes: Uint8Array): RegistryRecord {
	if (bytes.length !== RECORD_LEN) throw new TrustError("corrupt");
	const record = Buffer.from(bytes);
	if (!record.subarray(0, RECORD_TAG.length).equals(RECORD_TAG)) throw new TrustError("bad_tag");
	const key = Buffer.from(record.subarray(104, SIGNED_LEN));
	const counter = record.readBigUInt64BE(32);
	if (counter > BigInt(Number.MAX_SAFE_INTEGER)) throw new TrustError("corrupt");
	return {
		counter: Number(counter),
		prev: Buffer.from(record.subarray(40, 72)),
		devices: Buffer.from(record.subarray(72, 104)),
		key,
		keyObject: publicKeyOfSec1(key),
		signature: Buffer.from(record.subarray(SIGNED_LEN)),
		signed: Buffer.from(record.subarray(0, SIGNED_LEN)),
		digest: sha256(record),
	};
}

/** What a verified chain ends in: the head record's counter, digest and current key (and its devices digest). */
export interface ChainHead { counter: number; digest: Buffer; key: Buffer; devices?: Buffer }

const scalar = (bytes: Buffer): bigint => BigInt(`0x${bytes.toString("hex")}`);

function signatureVerifies(key: KeyObject, record: RegistryRecord): boolean {
	try { return verify("sha256", record.signed, { key, dsaEncoding: "ieee-p1363" }, record.signature); } catch { return false; }
}

/** crates/registry `check`: counter, prev link, then the signature (low-S before the signature itself). */
function checkRecord(index: number, record: RegistryRecord, previous: ChainHead | undefined, signer: KeyObject): void {
	const wantCounter = previous === undefined ? 1 : previous.counter + 1;
	const wantPrev = previous === undefined ? Buffer.alloc(32) : previous.digest;
	if (record.counter !== wantCounter) throw new TrustError("counter_gap", index);
	if (!record.prev.equals(wantPrev)) throw new TrustError("prev_mismatch", index);
	const r = scalar(record.signature.subarray(0, 32));
	const s = scalar(record.signature.subarray(32));
	if (r === 0n || s === 0n || r >= ORDER || s >= ORDER) throw new TrustError("bad_signature", index);
	if (s > HALF_ORDER) throw new TrustError("high_s", index);
	if (signatureVerifies(signer, record)) return;
	// A record signed by its own key where the rule asks for the previous one is a different failure from a bad signature.
	if (previous !== undefined && !previous.key.equals(record.key) && signatureVerifies(record.keyObject, record)) throw new TrustError("wrong_signer", index);
	throw new TrustError("bad_signature", index);
}

/** Verifies `records` as an extension of `start` (the first of them must follow it), or as a full chain when `start` is absent. */
export function verifyExtension(start: ChainHead | undefined, records: readonly RegistryRecord[]): ChainHead {
	if (records.length === 0) throw new TrustError("corrupt");
	let head = start;
	let signer = start === undefined ? undefined : publicKeyOfSec1(start.key);
	records.forEach((record, index) => {
		checkRecord(index, record, head, signer ?? record.keyObject);
		head = { counter: record.counter, digest: record.digest, key: record.key, devices: record.devices };
		signer = record.keyObject;
	});
	return head!;
}

/** Verifies a full chain from its first record. */
export const verifyChain = (records: readonly RegistryRecord[]): ChainHead => verifyExtension(undefined, records);

// ---- the device list --------------------------------------------------------------------------

export interface TrustedDevice {
	/** Lowercase hex SHA-256 of `approvalKey`. */
	fingerprint: string;
	approvalKey: Buffer;
	/** The approval key as an SPKI, ready for `verifyRequestSignature`. */
	approvalSpki: Buffer;
	connectionSpki: Buffer;
	label: string;
	level: number;
	allowlist: string[];
}

class Reader {
	private at = 0;
	private readonly bytes: Buffer;
	constructor(bytes: Buffer) { this.bytes = bytes; }
	take(count: number): Buffer {
		if (this.bytes.length - this.at < count) throw new TrustError("bad_device_list");
		const out = this.bytes.subarray(this.at, this.at + count);
		this.at += count;
		return out;
	}
	byte(): number { return this.take(1)[0]!; }
	u16(): number { return this.take(2).readUInt16BE(); }
	u32(): number { return this.take(4).readUInt32BE(); }
	get rest(): number { return this.bytes.length - this.at; }
}

const isSpki = (key: Buffer): boolean => key.length === SPKI_LEN && key.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX) && key[SPKI_PREFIX.length] === 0x04;
const utf8 = new TextDecoder("utf-8", { fatal: true });

/** crates/registry-writer `DeviceList::decode`: only the one canonical, production-valid form. */
export function parseDeviceList(bytes: Uint8Array): TrustedDevice[] {
	const reader = new Reader(Buffer.from(bytes));
	if (!reader.take(LIST_TAG.length).equals(LIST_TAG)) throw new TrustError("bad_device_list");
	const count = reader.u32();
	if (count > MAX_DEVICES || count > Math.floor(reader.rest / MIN_ENTRY)) throw new TrustError("bad_device_list");
	const devices: TrustedDevice[] = [];
	const connections = new Set<string>();
	for (let i = 0; i < count; i += 1) {
		const approvalKey = Buffer.from(reader.take(SEC1_LEN));
		if (approvalKey[0] !== 0x04) throw new TrustError("bad_device_list");
		const level = reader.byte();
		if (level !== 1 && level !== 2) throw new TrustError("bad_device_list");
		if (reader.byte() !== 1) throw new TrustError("bad_device_list"); // production lists carry only attested devices
		const labelLength = reader.u16();
		if (labelLength === 0 || labelLength > MAX_LABEL_BYTES) throw new TrustError("bad_device_list");
		let label: string;
		try { label = utf8.decode(reader.take(labelLength)); } catch (error) { throw error instanceof TrustError ? error : new TrustError("bad_device_list"); }
		const names = reader.u16();
		if (names > MAX_ALLOWLIST_ENTRIES) throw new TrustError("bad_device_list");
		const allowlist: string[] = [];
		for (let n = 0; n < names; n += 1) {
			const name = reader.take(reader.byte()).toString("latin1");
			if (!NAME.test(name) || (allowlist.length > 0 && allowlist[allowlist.length - 1]! >= name)) throw new TrustError("bad_device_list");
			allowlist.push(name);
		}
		const connectionSpki = Buffer.from(reader.take(SPKI_LEN));
		if (!isSpki(connectionSpki) || connections.has(connectionSpki.toString("hex"))) throw new TrustError("bad_device_list");
		connections.add(connectionSpki.toString("hex"));
		const fingerprint = deviceFingerprint(approvalKey);
		if (devices.length > 0 && devices[devices.length - 1]!.fingerprint >= fingerprint) throw new TrustError("bad_device_list"); // ascending and unique
		devices.push({ fingerprint, approvalKey, approvalSpki: spkiOfSec1(approvalKey), connectionSpki, label, level, allowlist });
	}
	if (reader.rest !== 0) throw new TrustError("bad_device_list");
	return devices;
}

// ---- the registry file ------------------------------------------------------------------------

export interface LoadedRegistry {
	head: ChainHead;
	/** The digest of record 1: the same for every registry of one lineage. */
	genesisDigest: Buffer;
	/** The digest of every record, in order: record `n` (counter `n`) is `digests[n - 1]`. */
	digests: Buffer[];
	devices: Map<string, TrustedDevice>;
}

/** crates/registry-writer `decode_file`: framing, the full chain, then a list that hashes to the head's devices digest. */
export function decodeRegistry(bytes: Uint8Array): LoadedRegistry {
	const file = Buffer.from(bytes);
	if (file.length < HEADER_LEN || !file.subarray(0, 4).equals(REGISTRY_MAGIC) || file[4] !== REGISTRY_VERSION) throw new TrustError("corrupt");
	const count = file.readUInt32BE(5);
	const body = file.subarray(HEADER_LEN);
	if (count === 0 || count > Math.floor(body.length / RECORD_LEN)) throw new TrustError("corrupt");
	const records: RegistryRecord[] = [];
	for (let i = 0; i < count; i += 1) records.push(decodeRecord(body.subarray(i * RECORD_LEN, (i + 1) * RECORD_LEN)));
	const head = verifyChain(records);
	const list = body.subarray(count * RECORD_LEN);
	if (!sha256(list).equals(head.devices!)) throw new TrustError("devices_digest_mismatch");
	const devices = new Map<string, TrustedDevice>();
	for (const device of parseDeviceList(list)) devices.set(device.fingerprint, device);
	return { head, genesisDigest: records[0]!.digest, digests: records.map((record) => record.digest), devices };
}

// ---- files ------------------------------------------------------------------------------------

type ReadFn = (fd: number, buffer: Buffer, offset: number, length: number, position: number) => number;

interface FileOptions { uid?: number }

const currentUid = (options: FileOptions): number | undefined => options.uid ?? process.getuid?.();

/** A private file is a regular file of this user with mode exactly 0600. */
function checkPrivate(stat: Stats, options: FileOptions): void {
	const uid = currentUid(options);
	if (uid === undefined || stat.uid !== uid || (stat.mode & 0o777) !== 0o600) throw new TrustError("unsafe_file");
}

const errnoCode = (error: unknown): string | undefined => (error as NodeJS.ErrnoException | undefined)?.code;

function lstatChecked(path: string, options: FileOptions): Stats {
	let before: Stats;
	try { before = lstatSync(path); } catch (error) { throw new TrustError(errnoCode(error) === "ENOENT" ? "missing" : "io"); }
	if (!before.isFile()) throw new TrustError("not_regular"); // a symlink, directory or FIFO; nothing is opened
	checkPrivate(before, options);
	return before;
}

/** Opens the very file `before` described, without following a symlink or blocking, and runs `use` on its descriptor. */
function withOpenFile<T>(path: string, before: Stats, options: FileOptions, use: (fd: number, size: number) => T): T {
	let fd: number;
	try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch (error) {
		const code = errnoCode(error);
		throw new TrustError(code === "ENOENT" ? "missing" : code === "ELOOP" ? "not_regular" : "io");
	}
	try {
		const stat = fstatSync(fd);
		if (!stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino) throw new TrustError("not_regular");
		checkPrivate(stat, options);
		return use(fd, stat.size);
	} catch (error) {
		throw error instanceof TrustError ? error : new TrustError("io");
	} finally {
		try { closeSync(fd); } catch { /* nothing left to release */ }
	}
}

/** Reads `length` bytes at 0, however many reads that takes; fewer available is a short file. */
function readExactly(fd: number, length: number, read: ReadFn): Buffer {
	const out = Buffer.alloc(length);
	let have = 0;
	while (have < length) {
		const got = read(fd, out, have, length - have, have);
		if (got <= 0) throw new TrustError("corrupt");
		have += got;
	}
	return out;
}

export interface IdentityReadOptions extends FileOptions {
	/** Test seam for the read call (default `fs.readSync`); the reader asks it only for bytes 0..37. */
	read?: ReadFn;
}

/**
 * The host identity public key. The file holds the secret half too, so only the first 37 bytes are
 * ever read: magic, version and the 32-byte public key. The file must be this user's, mode 0600.
 */
export function readHostIdentityPublicKey(path: string, options: IdentityReadOptions = {}): Buffer {
	const before = lstatChecked(path, options);
	const head = withOpenFile(path, before, options, (fd, size) => {
		if (size < IDENTITY_FIXED) throw new TrustError("corrupt");
		return readExactly(fd, IDENTITY_READ, options.read ?? ((f, b, o, l, p) => readSync(f, b, o, l, p)));
	});
	if (!head.subarray(0, 4).equals(IDENTITY_MAGIC) || head[4] !== IDENTITY_VERSION) throw new TrustError("corrupt");
	return Buffer.from(head.subarray(5, IDENTITY_READ));
}

function readRegistryBytes(path: string, before: Stats, options: FileOptions): Buffer {
	return withOpenFile(path, before, options, (fd, size) => {
		if (size > HARD_MAX_FILE_LEN) throw new TrustError("too_large");
		const out = Buffer.alloc(size + 1);
		let have = 0;
		for (;;) {
			const got = readSync(fd, out, have, out.length - have, have);
			if (got === 0) break;
			have += got;
			if (have > size) throw new TrustError("corrupt"); // the file grew while it was read
		}
		return out.subarray(0, have);
	});
}

// ---- the store --------------------------------------------------------------------------------

export interface TrustStoreOptions extends FileOptions {
	/** The approved-device registry (GENTLE_REMOTE_REGISTRY_FILE). */
	registryFile: string;
	/** The host identity file (GENTLE_REMOTE_IDENTITY_FILE). */
	identityFile: string;
}

export type TrustLookup =
	| { ok: true; device: TrustedDevice; hostFingerprint: Buffer; head: { counter: number; digest: string } }
	| { ok: false; error: TrustErrorCode };

interface Accepted { loaded: LoadedRegistry; hash: Buffer; stat: string }
/** The last registry refused for what it contains. The pin only ever moves up along one lineage, so a refused file stays refused. */
interface Refused { error: TrustErrorCode; hash: Buffer; stat: string }
const HEX64 = /^[0-9a-f]{64}$/;

const statKey = (stat: Stats): string => `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`;

/**
 * Looks devices up in the signed registry and reads the host identity, on every call. The registry is
 * re-verified only when the file's stat or its content hash changes, so a revocation shows at the very
 * next lookup. It pins, in memory, the genesis digest and the highest head seen: a registry of another
 * lineage, a lower counter, or another head at the highest counter is refused until the process restarts.
 * `lookup` never throws; every refusal is a typed result.
 */
export class TrustStore {
	/** How many times a registry was fully decoded and verified (a test and diagnostics counter). */
	verifications = 0;
	private accepted: Accepted | undefined;
	private refused: Refused | undefined;
	private pin: { genesis: Buffer; counter: number; digest: Buffer } | undefined;

	private readonly options: TrustStoreOptions;

	constructor(options: TrustStoreOptions) { this.options = options; }

	lookup(deviceFingerprintHex: string): TrustLookup {
		try {
			const registry = this.registry();
			const publicKey = readHostIdentityPublicKey(this.options.identityFile, this.options);
			const device = HEX64.test(deviceFingerprintHex) ? registry.devices.get(deviceFingerprintHex) : undefined;
			if (device === undefined) return { ok: false, error: "unknown_device" };
			return { ok: true, device, hostFingerprint: hostKeyFingerprint(publicKey), head: { counter: registry.head.counter, digest: registry.head.digest.toString("hex") } };
		} catch (error) {
			return { ok: false, error: error instanceof TrustError ? error.code : "io" };
		}
	}

	private registry(): LoadedRegistry {
		const path = this.options.registryFile;
		const before = lstatChecked(path, this.options);
		const stat = statKey(before);
		if (this.accepted?.stat === stat) return this.accepted.loaded;
		if (this.refused?.stat === stat) throw new TrustError(this.refused.error);
		const bytes = readRegistryBytes(path, before, this.options);
		const hash = sha256(bytes);
		if (this.accepted?.hash.equals(hash)) {
			this.accepted.stat = stat; // the same bytes in a new file: already verified
			return this.accepted.loaded;
		}
		if (this.refused?.hash.equals(hash)) {
			this.refused.stat = stat; // the same refused bytes in a new file
			throw new TrustError(this.refused.error);
		}
		this.verifications += 1;
		try {
			const loaded = decodeRegistry(bytes);
			this.checkLineage(loaded);
			this.accepted = { loaded, hash, stat };
			this.refused = undefined;
			return loaded;
		} catch (error) {
			// Only what the bytes themselves earned is remembered; a failure that is not a verdict stays retryable.
			if (error instanceof TrustError) this.refused = { error: error.code, hash, stat };
			throw error;
		}
	}

	private checkLineage(loaded: LoadedRegistry): void {
		const { head, genesisDigest } = loaded;
		if (this.pin === undefined) {
			this.pin = { genesis: genesisDigest, counter: head.counter, digest: head.digest };
			return;
		}
		if (!this.pin.genesis.equals(genesisDigest)) throw new TrustError("lineage_changed");
		if (head.counter < this.pin.counter) throw new TrustError("rollback");
		// The chain must pass through the pinned head: a fork that branches below it is another history, even when it
		// reaches a higher counter or is signed by a key the real chain has since rotated away from.
		if (!loaded.digests[this.pin.counter - 1]?.equals(this.pin.digest)) throw new TrustError("lineage_changed");
		if (head.counter > this.pin.counter) this.pin = { genesis: this.pin.genesis, counter: head.counter, digest: head.digest };
	}
}

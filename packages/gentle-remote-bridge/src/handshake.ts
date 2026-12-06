// The ADR-0018 local-channel handshake, bridge side: both ends prove they share the
// per-session secret before any other frame crosses the channel. The Rust host mirror is
// crates/shell-client/src/auth.rs; both are pinned to docs/vectors/local-channel-handshake.json.
// Only node:crypto and node:fs, no dependency.
//
// The secret, the nonces and the MACs never appear in an error message.

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, closeSync, fstatSync, fsyncSync, linkSync, lstatSync, openSync, readdirSync, unlinkSync, writeSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { BridgeStartError, currentUid } from "./socket-path.ts";

/** The ASCII domain tag `T` of the ADR-0018 MAC input (30 bytes). */
export const AUTH_DOMAIN = "gentle-remote/v1/local-channel";
/** Every binary value of the exchange: 32 bytes, base64url without padding on the wire. */
export const MAC_BYTES = 32;
/** The whole exchange — accept through the verified host proof — is bounded by this (ADR-0018). */
export const AUTH_DEADLINE_MS = 2_000;

export const b64 = (bytes: Buffer): string => bytes.toString("base64url");

/** Exactly 32 bytes of base64url without padding, else undefined (the value is never echoed).
 * The encoding must also be canonical: the decoded bytes re-encode to the very input string,
 * so a last character with non-zero unused bits is refused, exactly like the Rust decoder. */
export const unb64 = (text: string): Buffer | undefined => {
	if (!/^[A-Za-z0-9_-]{43}$/.test(text)) return undefined;
	const bytes = Buffer.from(text, "base64url");
	return b64(bytes) === text ? bytes : undefined;
};

/** `HMAC-SHA256(secret, T || role || H || B || C)`, byte-exact per ADR-0018: the domain tag, the
 * role, both nonces (the host's first in both MACs) and the channel name, no separators. */
export const computeMac = (secret: Buffer, role: "host" | "bridge", hostNonce: Buffer, bridgeNonce: Buffer, channel: string): Buffer =>
	createHmac("sha256", secret)
		.update(AUTH_DOMAIN, "ascii")
		.update(role, "ascii")
		.update(hostNonce)
		.update(bridgeNonce)
		.update(channel, "utf8")
		.digest();

/** Constant-time comparison of two MACs of the expected length. */
export const macsEqual = (a: Buffer, b: Buffer): boolean =>
	a.length === MAC_BYTES && b.length === MAC_BYTES && timingSafeEqual(a, b);

export const authInitLine = (nonce: Buffer): string => `${JSON.stringify({ t: "auth.init", v: 1, nonce: b64(nonce) })}\n`;
export const authProofLine = (mac: Buffer, nonce?: Buffer): string =>
	nonce === undefined
		? `${JSON.stringify({ t: "auth.proof", v: 1, mac: b64(mac) })}\n`
		: `${JSON.stringify({ t: "auth.proof", v: 1, nonce: b64(nonce), mac: b64(mac) })}\n`;

const parseLine = (line: string): Record<string, unknown> | undefined => {
	let value: unknown;
	try { value = JSON.parse(line); } catch { return undefined; }
	if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
	return value as Record<string, unknown>;
};

/** The frame carries exactly these keys — an extra key refuses it. */
const hasExactKeys = (frame: Record<string, unknown>, keys: readonly string[]): boolean =>
	Object.keys(frame).length === keys.length && keys.every((key) => Object.hasOwn(frame, key));

/** `"t":"auth.init","v":1,"nonce":H` and nothing else: an extra key refuses the frame. */
export const parseAuthInit = (line: string): { nonce: Buffer } | undefined => {
	const frame = parseLine(line);
	if (frame === undefined || !hasExactKeys(frame, ["t", "v", "nonce"]) || frame["t"] !== "auth.init" || frame["v"] !== 1 || typeof frame["nonce"] !== "string") return undefined;
	const nonce = unb64(frame["nonce"]);
	return nonce === undefined ? undefined : { nonce };
};

/** `{"t":"auth.proof","v":1,"mac":MH}` from the host, and nothing else: an extra key refuses the frame. */
export const parseAuthProof = (line: string): { mac: Buffer } | undefined => {
	const frame = parseLine(line);
	if (frame === undefined || !hasExactKeys(frame, ["t", "v", "mac"]) || frame["t"] !== "auth.proof" || frame["v"] !== 1 || typeof frame["mac"] !== "string") return undefined;
	const mac = unb64(frame["mac"]);
	return mac === undefined ? undefined : { mac };
};

/** The ADR-0018 secret path of one socket path: the same directory, the socket's stem with `.secret`. */
export const sessionSecretPath = (sockPath: string): string => {
	const name = basename(sockPath);
	if (!name.endsWith(".sock")) throw new BridgeStartError("unsafe_secret", `${sockPath} does not end in .sock`);
	return join(dirname(sockPath), `${name.slice(0, -".sock".length)}.secret`);
};

export interface WriteSessionSecretOptions {
	/** Seam (for tests) for the write itself, returning the byte count like `fs.writeSync`. */
	write?: (fd: number, data: Buffer) => number;
}

/** The identity of the created secret file: a later stop removes only the very file it made, never a
 * successor's. The file's fd is part of it and stays open from the create until the cleanup: while it
 * is, the inode cannot be freed and reused, so no replacement file can ever match this identity. */
export interface SecretFileIdentity { dev: number; ino: number; fd: number }
/** What one start created: the secret value and the identity of the file that holds it. */
export interface WrittenSessionSecret { secret: Buffer; identity: SecretFileIdentity }

const escapeForPattern = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The temp name one start's write can leave behind: `<secret>.<16 hex>.tmp`, swept on the next start. */
const secretTempPattern = (path: string): RegExp => new RegExp(`^${escapeForPattern(basename(path))}\\.[0-9a-f]{16}\\.tmp$`);

/** On start: removes stale temp files of ours — only names our own crashed writes can leave behind
 * (this final name + 16 hex + `.tmp`), regular files owned by this user; anything else is left alone. */
const removeStaleSecretTemps = (path: string): void => {
	let names: string[];
	try { names = readdirSync(dirname(path)); } catch { return; } // best effort: the start fails later if the directory is unusable
	const uid = currentUid();
	const pattern = secretTempPattern(path);
	for (const name of names) {
		if (!pattern.test(name)) continue;
		const target = join(dirname(path), name);
		try {
			const stat = lstatSync(target);
			if (!stat.isFile() || stat.uid !== uid) continue;
			unlinkSync(target);
		} catch { /* best effort */ }
	}
};

/** Best-effort close of a secret fd: a double close must never mask the real error. */
const closeSecretFd = (fd: number): void => { try { closeSync(fd); } catch { /* already closed */ } };

/** The errno/code of a failed filesystem call, when it has one: ` (ENOSPC)`, else empty. */
const errnoSuffix = (error: unknown): string => {
	const code = (error as NodeJS.ErrnoException).code;
	return code === undefined ? "" : ` (${code})`;
};

/**
 * Writes the fresh 32-byte session secret before the listen, atomically: the bytes go to an exclusive
 * temp file in the same directory (mode 0600, fsynced), which is installed at `path` with `link` —
 * the final path only ever appears complete, and a crash mid-write can only leave a temp file.
 * Stale temp files of ours are swept first. An existing file at `path` is replaced only when it is
 * a regular, user-owned, 0600 file of exactly 32 bytes (our own crash leftover: no live bridge can
 * share this socket path's start lock); anything else — a symlink, another user's file, a wrong mode
 * or size — is refused and left untouched. A write that cannot deliver all 32 bytes removes its temp
 * and fails the start; the error keeps the failing operation and its errno/code, never the secret's
 * bytes. Returns the secret and the identity of the file that holds it — with the
 * file's fd, held open until the cleanup — so a later stop removes only that file.
 */
export const writeSessionSecret = (path: string, options: WriteSessionSecretOptions = {}): WrittenSessionSecret => {
	const write = options.write ?? writeSync;
	removeStaleSecretTemps(path);
	const secret = randomBytes(MAC_BYTES);
	let tempCollisions = 0; // another same-user process drew the same temp name: pick a fresh one
	let finalCollisions = 0; // a leftover replaced once; a file recreated again is somebody else's race
	for (;;) {
		const tmp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
		let fd: number;
		try {
			fd = openSync(tmp, "wx", 0o600);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "EEXIST" && tempCollisions < 16) { tempCollisions += 1; continue; }
			throw new BridgeStartError("unsafe_secret", `cannot create ${path}${errnoSuffix(error)}`);
		}
		// The final path is still untouched: any failure from here removes only the temp. Each step
		// keeps its operation and its errno/code in the error — never the secret's bytes.
		const step = <T>(operation: string, run: () => T): T => {
			try { return run(); } catch (error) {
				throw error instanceof BridgeStartError ? error : new BridgeStartError("unsafe_secret", `cannot create ${path}: the ${operation} failed${errnoSuffix(error)}`);
			}
		};
		try {
			step("write", () => {
				let written = 0;
				while (written < secret.length) {
					const count = write(fd, secret.subarray(written));
					if (count <= 0) throw new Error("the write made no progress");
					written += count;
				}
			});
			step("chmod", () => { chmodSync(tmp, 0o600); }); // umask can only have removed bits; 0600 is forced
			const tmpStat = step("stat", () => lstatSync(tmp));
			if (!tmpStat.isFile() || tmpStat.uid !== currentUid() || (tmpStat.mode & 0o777) !== 0o600 || tmpStat.size !== MAC_BYTES) {
				throw new BridgeStartError("unsafe_secret", `${tmp} is not a private file of this user`);
			}
			step("fsync", () => { fsyncSync(fd); }); // on disk before the final path exists
		} catch (error) {
			try { unlinkSync(tmp); } catch { /* already gone */ }
			closeSecretFd(fd); // a failed start never leaves the fd behind
			throw error;
		}
		// Atomic install: the final path appears only complete, or not at all.
		try {
			linkSync(tmp, path);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			try { unlinkSync(tmp); } catch { /* already gone */ }
			if (code !== "EEXIST" || finalCollisions > 0) { closeSecretFd(fd); throw new BridgeStartError("unsafe_secret", `cannot create ${path}: the link failed${errnoSuffix(error)}`); }
			finalCollisions += 1;
			let stat;
			try { stat = lstatSync(path); } catch { closeSecretFd(fd); continue; } // gone already: link again
			// Only ever our own crash leftover: a regular, user-owned file of exactly 32 bytes whose full
			// mode is 0600 — a setuid, setgid or sticky bit refuses it.
			if (!stat.isFile() || stat.uid !== currentUid() || (stat.mode & 0o7777) !== 0o600 || stat.size !== MAC_BYTES) { closeSecretFd(fd); throw new BridgeStartError("unsafe_secret", `${path} exists and is not a secret file of this user; refusing to replace it`); }
			unlinkSync(path);
			closeSecretFd(fd); // this attempt's inode is left unnamed: a fresh one is installed next round
			continue;
		}
		try { unlinkSync(tmp); } catch { /* best effort: the next start sweeps it */ }
		const stat = lstatSync(path);
		if (!stat.isFile() || stat.uid !== currentUid() || (stat.mode & 0o777) !== 0o600 || stat.size !== MAC_BYTES) {
			closeSecretFd(fd);
			throw new BridgeStartError("unsafe_secret", `${path} is not a private file of this user`);
		}
		return { secret, identity: { dev: stat.dev, ino: stat.ino, fd } }; // the fd stays open until the cleanup
	}
};

/**
 * On stop: removes the secret only when the file at `path` is still the very one this start created
 * (the identity `writeSessionSecret` returned) — a successor's file is never unlinked. The fd in
 * the identity, held open since the create, makes that safe: the inode cannot be reused while it is
 * open, and the nlink check says whether it is still linked at all. The fd is closed in a finally.
 * Without an identity, best effort.
 */
export const removeSessionSecret = (path: string, identity?: SecretFileIdentity): void => {
	if (identity === undefined) {
		try { unlinkSync(path); } catch { /* already gone */ }
		return;
	}
	try {
		const fstat = fstatSync(identity.fd);
		const stat = lstatSync(path);
		if (stat.dev === identity.dev && stat.ino === identity.ino && fstat.nlink >= 1) unlinkSync(path);
	} catch { /* the path or the fd is gone: nothing of ours to unlink */ }
	finally { closeSecretFd(identity.fd); }
};

// The ADR-0018 local-channel handshake, bridge side: both ends prove they share the
// per-session secret before any other frame crosses the channel. The Rust host mirror is
// crates/shell-client/src/auth.rs; both are pinned to docs/vectors/local-channel-handshake.json.
// Only node:crypto and node:fs, no dependency.
//
// The secret, the nonces and the MACs never appear in an error message.

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, closeSync, lstatSync, openSync, unlinkSync, writeSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { BridgeStartError, currentUid } from "./socket-path.ts";

/** The ASCII domain tag `T` of the ADR-0018 MAC input (30 bytes). */
export const AUTH_DOMAIN = "gentle-remote/v1/local-channel";
/** Every binary value of the exchange: 32 bytes, base64url without padding on the wire. */
export const MAC_BYTES = 32;
/** The whole exchange — accept through the verified host proof — is bounded by this (ADR-0018). */
export const AUTH_DEADLINE_MS = 2_000;

export const b64 = (bytes: Buffer): string => bytes.toString("base64url");

/** Exactly 32 bytes of base64url without padding, else undefined (the value is never echoed). */
export const unb64 = (text: string): Buffer | undefined =>
	/^[A-Za-z0-9_-]{43}$/.test(text) ? Buffer.from(text, "base64url") : undefined;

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

/** `{"t":"auth.init","v":1,"nonce":H}` and nothing else. */
export const parseAuthInit = (line: string): { nonce: Buffer } | undefined => {
	const frame = parseLine(line);
	if (frame === undefined || frame["t"] !== "auth.init" || frame["v"] !== 1 || typeof frame["nonce"] !== "string") return undefined;
	const nonce = unb64(frame["nonce"]);
	return nonce === undefined ? undefined : { nonce };
};

/** `{"t":"auth.proof","v":1,"mac":MH}` from the host. */
export const parseAuthProof = (line: string): { mac: Buffer } | undefined => {
	const frame = parseLine(line);
	if (frame === undefined || frame["t"] !== "auth.proof" || frame["v"] !== 1 || typeof frame["mac"] !== "string") return undefined;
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

/**
 * Writes the fresh 32-byte session secret before the listen: created exclusively, mode forced
 * to 0600, then verified. An existing file is replaced only when it is a regular, user-owned,
 * 0600 file of exactly 32 bytes (our own crash leftover: no live bridge can share this socket
 * path's start lock); anything else — a symlink, another user's file, a wrong mode or size —
 * is refused. A write that cannot deliver all 32 bytes removes the file it created and fails
 * the start.
 */
export const writeSessionSecret = (path: string, options: WriteSessionSecretOptions = {}): Buffer => {
	const write = options.write ?? writeSync;
	const secret = randomBytes(MAC_BYTES);
	for (let attempt = 0; ; attempt++) {
		let fd: number;
		try {
			fd = openSync(path, "wx", 0o600);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code !== "EEXIST" || attempt > 0) throw new BridgeStartError("unsafe_secret", `cannot create ${path}${code === undefined ? "" : ` (${code})`}`);
			let stat;
			try { stat = lstatSync(path); } catch { continue; } // gone already: create again
			// Only ever our own crash leftover: a regular, user-owned, 0600 file of exactly 32 bytes.
			if (!stat.isFile() || stat.uid !== currentUid() || (stat.mode & 0o777) !== 0o600 || stat.size !== MAC_BYTES) throw new BridgeStartError("unsafe_secret", `${path} exists and is not a secret file of this user; refusing to replace it`);
			unlinkSync(path);
			continue;
		}
		// From here the file at `path` is ours (the exclusive create above made it): any failure
		// removes it, so no incomplete secret is ever left behind a failed start.
		try {
			let written = 0;
			while (written < secret.length) {
				const count = write(fd, secret.subarray(written));
				if (count <= 0) throw new Error("the secret was not fully written");
				written += count;
			}
			chmodSync(path, 0o600); // umask can only have removed bits; 0600 is forced
			const stat = lstatSync(path);
			if (!stat.isFile() || stat.uid !== currentUid() || (stat.mode & 0o777) !== 0o600 || stat.size !== MAC_BYTES) {
				throw new BridgeStartError("unsafe_secret", `${path} is not a private file of this user`);
			}
			return secret;
		} catch (error) {
			try { unlinkSync(path); } catch { /* already gone */ }
			throw error instanceof BridgeStartError ? error : new BridgeStartError("unsafe_secret", `cannot create ${path}: the secret was not fully written`);
		} finally {
			closeSync(fd);
		}
	}
};

/** On stop: best effort — the next start replaces any leftover with a fresh secret anyway. */
export const removeSessionSecret = (path: string): void => {
	try { unlinkSync(path); } catch { /* already gone */ }
};

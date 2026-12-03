import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, unlinkSync } from "node:fs";
import { connect } from "node:net";
import { dirname, join } from "node:path";

// One socket per session, so concurrent sessions never unlink each other (ADR-0015).
// macOS sun_path is 104 bytes including the NUL: stay at or below SAFE_PATH_BYTES.
const SAFE_PATH_BYTES = 100;
const PROBE_TIMEOUT_MS = 1000;

export type StartErrorCode = "unsafe_dir" | "not_a_socket" | "foreign_owner" | "in_use" | "probe_failed" | "bind_failed" | "unsafe_socket";

/** A bind or startup failure. Always surfaced to the user, never swallowed. */
export class BridgeStartError extends Error {
	readonly code: StartErrorCode;
	constructor(code: StartErrorCode, message: string) {
		super(message);
		this.name = "BridgeStartError";
		this.code = code;
	}
}

const sha = (text: string, length: number): string => createHash("sha256").update(text).digest("hex").slice(0, length);
const currentUid = (): number => {
	const uid = process.getuid?.();
	if (uid === undefined) throw new BridgeStartError("unsafe_dir", "the bridge needs a unix platform");
	return uid;
};

export const sessionSocketName = (sessionId: string): string => `s-${sha(sessionId, 12)}.sock`;

/**
 * `<agentDir>/remote` when the socket path fits sun_path, else a deterministic short
 * fallback `/tmp/gentle-remote-<uid>/<hash of agentDir>` the host can recompute.
 */
export function socketDir(agentDir: string): string {
	const primary = join(agentDir, "remote");
	if (Buffer.byteLength(join(primary, sessionSocketName(""))) <= SAFE_PATH_BYTES) return primary;
	return join("/tmp", `gentle-remote-${currentUid()}`, sha(agentDir, 10));
}

export const sessionSocketPath = (agentDir: string, sessionId: string): string => join(socketDir(agentDir), sessionSocketName(sessionId));

/** A directory that is ours, not a symlink, and 0700. A loose mode on our own directory is tightened. */
export function ensurePrivateDir(dir: string): void {
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	const stat = lstatSync(dir);
	if (!stat.isDirectory() || stat.isSymbolicLink()) throw new BridgeStartError("unsafe_dir", `${dir} is not a plain directory`);
	if (stat.uid !== currentUid()) throw new BridgeStartError("unsafe_dir", `${dir} is not owned by this user`);
	if ((stat.mode & 0o777) !== 0o700) chmodSync(dir, 0o700);
}

/** Creates (and checks) the directory that holds this agent dir's session sockets. */
export function ensureSocketDir(agentDir: string): string {
	const dir = socketDir(agentDir);
	if (dir !== join(agentDir, "remote")) ensurePrivateDir(dirname(dir)); // the fallback has a private parent too
	ensurePrivateDir(dir);
	return dir;
}

function probe(path: string): Promise<boolean> {
	return new Promise((resolve, reject) => {
		const socket = connect(path);
		const timer = setTimeout(() => { socket.destroy(); resolve(true); }, PROBE_TIMEOUT_MS); // unresponsive: assume alive, never unlink
		socket.once("connect", () => { clearTimeout(timer); socket.destroy(); resolve(true); });
		socket.once("error", (error: NodeJS.ErrnoException) => {
			clearTimeout(timer);
			if (error.code === "ECONNREFUSED" || error.code === "ENOENT") resolve(false);
			else reject(new BridgeStartError("probe_failed", `cannot tell whether ${path} is in use: ${error.code ?? error.message}`));
		});
	});
}

/**
 * Makes `path` free to bind. Only a socket file of ours that nobody listens on is removed;
 * regular files, symlinks, foreign-owned files and sockets a live process serves are refused.
 */
export async function clearStaleSocket(path: string): Promise<void> {
	let stat;
	try { stat = lstatSync(path); } catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
		throw new BridgeStartError("probe_failed", `cannot inspect ${path}: ${(error as NodeJS.ErrnoException).code}`);
	}
	if (!stat.isSocket()) throw new BridgeStartError("not_a_socket", `${path} exists and is not a unix socket; refusing to replace it`);
	if (stat.uid !== currentUid()) throw new BridgeStartError("foreign_owner", `${path} is owned by another user; refusing to replace it`);
	if (await probe(path)) throw new BridgeStartError("in_use", `${path} is served by a live process; refusing to replace it`);
	unlinkSync(path);
}

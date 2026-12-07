import { createHash, randomBytes } from "node:crypto";
import { type BigIntStats, chmodSync, closeSync, existsSync, linkSync, readdirSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { connect } from "node:net";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

// One socket per session, so concurrent sessions never unlink each other (ADR-0015).
// macOS sun_path is 104 bytes including the NUL: stay at or below SAFE_PATH_BYTES.
const SAFE_PATH_BYTES = 100;
const PROBE_TIMEOUT_MS = 1000;

export type StartErrorCode = "unsafe_dir" | "not_a_socket" | "foreign_owner" | "in_use" | "probe_failed" | "bind_failed" | "unsafe_socket" | "unsafe_secret";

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
export const currentUid = (): number => {
	const uid = process.getuid?.();
	if (uid === undefined) throw new BridgeStartError("unsafe_dir", "the bridge needs a unix platform");
	return uid;
};

export const sessionSocketName = (sessionId: string): string => `s-${sha(sessionId, 12)}.sock`;

/**
 * The per-user directory the long-path fallback lives in: `$TMPDIR` (per user on macOS) or
 * `$XDG_RUNTIME_DIR` (per user on Linux). Never the shared `/tmp`, where another user could
 * pre-create our directory and deny the bridge. Fails closed when neither is usable.
 */
function privateBase(env: NodeJS.ProcessEnv, verify: boolean): string {
	for (const value of [env.TMPDIR, env.XDG_RUNTIME_DIR]) {
		if (!value || !isAbsolute(value)) continue;
		if (verify) { try { ensureOwnedBase(value); } catch { continue; } } // unsafe candidate: try the next one
		return value;
	}
	throw new BridgeStartError("unsafe_dir", "the agent directory is too long for a unix socket path and no per-user temp directory is available (set an absolute TMPDIR or XDG_RUNTIME_DIR that only this user can write)");
}

/**
 * `<agentDir>/remote` when the socket path fits sun_path, else the deterministic short fallback
 * `<per-user TMPDIR>/gentle-remote/<hash of agentDir>` that a host running as the same user with the
 * same TMPDIR can recompute. Throws `BridgeStartError` when no safe fallback exists.
 */
export function socketDir(agentDir: string, env: NodeJS.ProcessEnv = process.env, verify = false): string {
	const primary = join(agentDir, "remote");
	if (Buffer.byteLength(join(primary, sessionSocketName(""))) <= SAFE_PATH_BYTES) return primary;
	const dir = join(privateBase(env, verify), "gentle-remote", sha(agentDir, 10));
	if (Buffer.byteLength(join(dir, sessionSocketName(""))) > SAFE_PATH_BYTES) throw new BridgeStartError("unsafe_dir", `${dir} is too long for a unix socket path; use a shorter TMPDIR`);
	return dir;
}

export const sessionSocketPath = (agentDir: string, sessionId: string, env: NodeJS.ProcessEnv = process.env): string => join(socketDir(agentDir, env), sessionSocketName(sessionId));

/** A directory that is ours, not a symlink, and 0700. A loose mode on our own directory is tightened. */
export function ensurePrivateDir(dir: string): void {
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	const stat = lstatSync(dir);
	if (!stat.isDirectory() || stat.isSymbolicLink()) throw new BridgeStartError("unsafe_dir", `${dir} is not a plain directory`);
	if (stat.uid !== currentUid()) throw new BridgeStartError("unsafe_dir", `${dir} is not owned by this user`);
	if ((stat.mode & 0o777) !== 0o700) chmodSync(dir, 0o700);
}

/** The fallback's base must be a directory of ours that nobody else can write into. */
function ensureOwnedBase(base: string): void {
	let stat;
	try { stat = statSync(base); } catch { throw new BridgeStartError("unsafe_dir", `${base} does not exist`); }
	if (!stat.isDirectory()) throw new BridgeStartError("unsafe_dir", `${base} is not a directory`);
	if (stat.uid !== currentUid()) throw new BridgeStartError("unsafe_dir", `${base} is not owned by this user (a shared temp directory is not safe for the bridge socket)`);
	if ((stat.mode & 0o022) !== 0) throw new BridgeStartError("unsafe_dir", `${base} is writable by other users`);
}

/** Creates (and checks) the directory that holds this agent dir's session sockets. */
export function ensureSocketDir(agentDir: string, env: NodeJS.ProcessEnv = process.env): string {
	const dir = socketDir(agentDir, env, true);
	if (dir !== join(agentDir, "remote")) {
		ensureOwnedBase(dirname(dirname(dir)));
		ensurePrivateDir(dirname(dir)); // the fallback has a private parent too
	}
	ensurePrivateDir(dir);
	return dir;
}

function probe(path: string, timeoutMs = PROBE_TIMEOUT_MS): Promise<boolean> {
	return new Promise((resolve, reject) => {
		const socket = connect(path);
		const timer = setTimeout(() => { socket.destroy(); resolve(true); }, timeoutMs); // unresponsive: assume alive, never unlink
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
export async function clearStaleSocket(path: string, hooks: {
	afterProbe?: () => void;
	probeTimeoutMs?: number;
	lstat?: (path: string) => BigIntStats;
} = {}): Promise<void> {
	const lstat = hooks.lstat ?? ((path: string) => lstatSync(path, { bigint: true }));
	let stat;
	try { stat = lstat(path); } catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
		throw new BridgeStartError("probe_failed", `cannot inspect ${path}: ${(error as NodeJS.ErrnoException).code}`);
	}
	if (!stat.isSocket()) throw new BridgeStartError("not_a_socket", `${path} exists and is not a unix socket; refusing to replace it`);
	if (stat.uid !== BigInt(currentUid())) throw new BridgeStartError("foreign_owner", `${path} is owned by another user; refusing to replace it`);
	if (await probe(path, hooks.probeTimeoutMs)) throw new BridgeStartError("in_use", `${path} is served by a live process; refusing to replace it`);
	hooks.afterProbe?.();
	// Only unlink the node we probed: a replacement can immediately reuse the same inode.
	let again;
	try { again = lstat(path); } catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
		throw new BridgeStartError("probe_failed", `cannot inspect ${path}: ${(error as NodeJS.ErrnoException).code}`);
	}
	if (again.ino !== stat.ino || again.dev !== stat.dev || again.ctimeNs !== stat.ctimeNs ||
		(again.birthtimeNs !== 0n && stat.birthtimeNs !== 0n && again.birthtimeNs !== stat.birthtimeNs)) {
		throw new BridgeStartError("in_use", `${path} changed while it was being checked; refusing to replace it`);
	}
	unlinkSync(path);
}

const SWEEP_PROBE_MS = 200;
const SWEEP_MAX_ENTRIES = 64;

/**
 * Removes sockets that a killed (kill -9) session left in `dir`: only `s-*.sock` entries that are sockets
 * of ours (lstat, so symlinks are skipped) and that refuse a connection. Each removal runs under the same
 * per-path lock and probe-then-unlink check as a bridge start, so a socket bound meanwhile is kept; a live,
 * unresponsive or unreadable entry is kept too. Never throws; at most 64 entries per call. Returns how many were removed.
 */
export async function sweepStaleSockets(dir: string, options: { skip?: string } = {}): Promise<number> {
	let names: string[];
	try { names = readdirSync(dir).filter((name) => /^s-.+\.sock$/.test(name)).sort(); } catch { return 0; }
	let uid: number;
	try { uid = currentUid(); } catch { return 0; }
	const skipName = options.skip ? basename(options.skip) : undefined;
	const skipDir = options.skip ? resolve(dirname(options.skip)) : undefined;
	let removed = 0;
	let probed = 0;
	for (const name of names) {
		if (probed >= SWEEP_MAX_ENTRIES) break; // the cap counts sockets probed, live or stale; names that are not sockets of ours are not counted
		const path = join(dir, name);
		if (skipName !== undefined && name === skipName && resolve(dir) === skipDir) continue;
		try {
			const stat = lstatSync(path);
			if (!stat.isSocket() || stat.uid !== uid) continue;
			probed += 1;
			const gone = await withSocketLock(path, async () => {
				await clearStaleSocket(path, { probeTimeoutMs: SWEEP_PROBE_MS }); // throws when live, busy or changed
				return !existsSync(path);
			});
			if (gone) removed += 1;
		} catch { /* kept: live, locked by a racing bridge, unresponsive or unreadable */ }
	}
	return removed;
}

const LOCK_STALE_MS = 10_000;

function holderAlive(lockPath: string): boolean {
	try {
		const stat = lstatSync(lockPath);
		if (!stat.isFile() || stat.uid !== currentUid()) return true; // not ours to judge: fail closed
		const pid = Number.parseInt(readFileSync(lockPath, "utf8"), 10);
		if (!Number.isInteger(pid) || pid <= 0) return Date.now() - stat.mtimeMs < LOCK_STALE_MS; // empty: its owner may be mid-write
		try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code !== "ESRCH"; }
	} catch (error) {
		return (error as NodeJS.ErrnoException).code !== "ENOENT"; // gone already: not held
	}
}

const readLock = (path: string): string | undefined => { try { return readFileSync(path, "utf8"); } catch { return undefined; } };

/**
 * Removes the lock at `lockPath` only if its content is `expected`. The lock is first renamed to a
 * unique name (atomic), then its content is verified: if somebody replaced it meanwhile, it is put
 * back (never overwriting a newer lock) and `false` is returned.
 */
function removeLockIf(lockPath: string, expected: string): boolean {
	const aside = `${lockPath}.${process.pid}.${randomBytes(6).toString("hex")}`;
	try { renameSync(lockPath, aside); } catch { return false; }
	if (readLock(aside) === expected) { try { unlinkSync(aside); } catch { /* best effort */ } return true; }
	try { linkSync(aside, lockPath); } catch { /* a newer lock exists: ours is a stale copy */ }
	try { unlinkSync(aside); } catch { /* best effort */ }
	return false;
}

/**
 * Serialises the stale-check, unlink and bind of one socket path between bridge instances:
 * `<path>.lock` is created exclusively and holds `<pid>:<nonce>`. A lock of a dead process is taken
 * over atomically (renamed aside, then verified to be the very lock judged stale); a live one makes
 * the caller fail with `in_use`, after waiting up to `waitMs` (default 0) for it to be released.
 * Only a lock still carrying our nonce is released when `work` ends.
 */
export async function withSocketLock<T>(sockPath: string, work: () => Promise<T>, hooks: { afterStaleCheck?: () => void; waitMs?: number } = {}): Promise<T> {
	const deadline = performance.now() + Math.max(0, hooks.waitMs ?? 0); // monotonic: a clock step cannot stretch or cut the wait
	for (;;) {
		try {
			return await lockOnce(sockPath, work, hooks);
		} catch (error) {
			// Only contention before `work` ran is retried: lockOnce never throws in_use from inside work.
			if (!(error instanceof BridgeStartError && error.code === "in_use" && !(error as { workStarted?: boolean }).workStarted) || performance.now() >= deadline) throw error;
			await new Promise((resolve) => setTimeout(resolve, LOCK_RETRY_MS));
		}
	}
}

const LOCK_RETRY_MS = 25;

async function lockOnce<T>(sockPath: string, work: () => Promise<T>, hooks: { afterStaleCheck?: () => void }): Promise<T> {
	const lockPath = `${sockPath}.lock`;
	const token = `${process.pid}:${randomBytes(8).toString("hex")}`;
	for (let attempt = 0; ; attempt++) {
		try {
			const fd = openSync(lockPath, "wx", 0o600);
			try { writeSync(fd, token); } finally { closeSync(fd); }
			break;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw new BridgeStartError("probe_failed", `cannot lock ${sockPath}: ${(error as NodeJS.ErrnoException).code ?? "error"}`);
			const judged = readLock(lockPath);
			if (attempt > 0 || judged === undefined || holderAlive(lockPath)) throw new BridgeStartError("in_use", `another bridge is starting on ${sockPath} (lock ${lockPath})`);
			hooks.afterStaleCheck?.();
			if (!removeLockIf(lockPath, judged)) throw new BridgeStartError("in_use", `another bridge is starting on ${sockPath} (lock ${lockPath})`);
		}
	}
	try {
		return await work();
	} catch (error) {
		// An in_use raised inside work (for example a live socket found by the stale check) is final, never retried.
		if (error instanceof BridgeStartError && error.code === "in_use") Object.assign(error, { workStarted: true });
		throw error;
	} finally { removeLockIf(lockPath, token); }
}

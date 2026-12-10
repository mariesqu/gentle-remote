import { randomBytes } from "node:crypto";
import { chmodSync, lstatSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { basename, dirname } from "node:path";
import {
	AUTH_DEADLINE_MS, MAC_BYTES, authProofLine, computeMac, macsEqual, parseAuthInit, parseAuthProof,
	removeSessionSecret, sessionSecretPath, writeSessionSecret, type SecretFileIdentity, type WrittenSessionSecret,
} from "./handshake.ts";
import {
	encode, errorFrame, eventFrame, gapFrame, helloFrame, MAX_COMMAND_BYTES, parseCommand, replayFrame,
	type Command, type EventBody, type EventKind, type PendingOffer, type PermissionResultFrame, type ServerFrame,
} from "./protocol.ts";
import { BridgeStartError, clearStaleSocket, ensurePrivateDir, withSocketLock } from "./socket-path.ts";

const MiB = 1024 * 1024;
/** A replay answer is one line and the Rust client caps lines at 8 MiB: the ring can never exceed this. */
export const MAX_RING_BYTES = 4 * MiB;
export const DEFAULT_RING_BYTES = 2 * MiB;
export const DEFAULT_MAX_BUFFERED_BYTES = 1 * MiB;
const DEFAULT_MAX_CLIENTS = 16;
/** How long a start waits for this path's lock held by another bridge (for example a stale-socket sweep probing it, 200 ms). */
export const START_LOCK_WAIT_MS = 2_000;

/** The ADR-0018 auth deadline: a finite value is clamped to at least 0; undefined, NaN and Infinity use the default. */
export const resolveAuthDeadlineMs = (value: number | undefined): number =>
	value !== undefined && Number.isFinite(value) ? Math.max(0, value) : AUTH_DEADLINE_MS;

/**
 * The start's lock wait: a finite value is clamped to at least 0 (0 = fail at once); undefined, NaN and
 * Infinity use the default, so a start can never wait without bound.
 */
export const resolveLockWaitMs = (value: number | undefined): number =>
	value !== undefined && Number.isFinite(value) ? Math.max(0, value) : START_LOCK_WAIT_MS;
/** Room for the replay envelope on top of the ring when bounding queued replay answers. */
const REPLAY_SLACK_BYTES = 64 * 1024;
const MAX_EVENT_BYTES = 256 * 1024;
const CLOSE_GRACE_MS = 500;
/**
 * Commands that change the session: refused as read-only, except `permission_respond` when a handler is
 * injected (T41d: it verifies the signed answer itself). `prompt`, `steer` and `abort` come with their own
 * signed requests later.
 */
const MUTATING = new Set(["prompt", "steer", "abort", "permission.resolve", "permission_respond"]);

export interface SessionState { working: boolean; questionOpen: boolean; cwd?: string; title?: string; approvals?: PendingOffer[] }

export interface BridgeServerOptions {
	sockPath: string;
	sessionId: string;
	/** Replay ring bound in bytes (clamped to MAX_RING_BYTES). */
	ringMaxBytes?: number;
	/** Per-connection bound on bytes queued for a client that is not reading. */
	maxBufferedBytes?: number;
	maxClients?: number;
	/** Snapshot of the session, read when a client says hello. */
	state?: () => SessionState;
	/** How long a start waits for this path's lock held by another bridge (default 2000 ms). */
	lockWaitMs?: number;
	/** The ADR-0018 auth deadline counted from the accept (default 2000 ms); tests shorten it. */
	authDeadlineMs?: number;
	/** Wall clock in epoch ms for `lastActivityMs` (default `Date.now`); tests inject one. */
	clock?: () => number;
	/** Test seam for the monotonic clock of the auth deadline (default `performance.now`). */
	now?: () => number;
	/** Test seam for the secret write, returning the byte count like `fs.writeSync` (default: `fs.writeSync`). */
	secretWriter?: (fd: number, data: Buffer) => number;
	/**
	 * Answers a `permission_respond` command with its `permission_result` frame (or an error frame). Without
	 * it the command is `read_only`. The handler verifies everything itself; the server only routes.
	 */
	permissions?: (command: Command) => PermissionResultFrame | ServerFrame;
	/** Runtime errors after startup (startup errors are thrown by `open`). */
	onError?: (error: Error) => void;
}

/** `pending` counts every queued byte; `replayPending` the part of it that answers a replay request. */
interface Client { socket: Socket; pending: number; replayPending: number; dropping: boolean; authed: boolean; hostNonce?: Buffer; bridgeNonce?: Buffer; authTimer?: NodeJS.Timeout; authDeadline: number }
interface RingEntry { body: EventBody; bytes: number }

export interface BridgeStats { clients: number; bufferedBytes: number; droppedFrames: number; ringBytes: number; ringFrames: number }

/**
 * One session's read-only event stream: a private unix socket, an ordered revision counter,
 * a byte-bounded replay ring and per-connection backpressure. Knows nothing about Pi.
 */
export class BridgeServer {
	readonly epoch = randomBytes(8).toString("hex");
	readonly sessionId: string;
	/** The ADR-0018 channel name: the socket basename on Unix. */
	readonly channel: string;
	private readonly secret: Buffer;
	private readonly secretIdentity: SecretFileIdentity;
	private readonly secretPath: string;
	private readonly authDeadlineMs: number;
	private readonly now: () => number;
	private readonly clock: () => number;
	/** Unset until the first event that counts as activity, so a quiet session reports none. */
	private lastActivityMs: number | undefined;
	private revision = 0;
	private closed = false;
	private dropped = 0;
	private ring: RingEntry[] = [];
	private ringBytes = 0;
	private readonly clients = new Set<Client>();
	private readonly server: Server;
	private readonly options: Required<Pick<BridgeServerOptions, "ringMaxBytes" | "maxBufferedBytes" | "maxClients">> & BridgeServerOptions;

	private constructor(server: Server, options: BridgeServerOptions, written: WrittenSessionSecret, secretPath: string) {
		this.server = server;
		this.sessionId = options.sessionId;
		this.channel = basename(options.sockPath);
		this.secret = written.secret;
		this.secretIdentity = written.identity;
		this.secretPath = secretPath;
		this.authDeadlineMs = resolveAuthDeadlineMs(options.authDeadlineMs);
		this.now = options.now ?? performance.now.bind(performance);
		this.clock = options.clock ?? Date.now;
		this.options = {
			...options,
			ringMaxBytes: Math.min(options.ringMaxBytes ?? DEFAULT_RING_BYTES, MAX_RING_BYTES),
			maxBufferedBytes: options.maxBufferedBytes ?? DEFAULT_MAX_BUFFERED_BYTES,
			maxClients: options.maxClients ?? DEFAULT_MAX_CLIENTS,
		};
	}

	/** Binds the socket. Throws `BridgeStartError` (never swallowed) when it cannot be made private and safe. */
	static async open(options: BridgeServerOptions): Promise<BridgeServer> {
		ensurePrivateDir(dirname(options.sockPath));
		// One bridge at a time checks, clears and binds this path, so a stale-socket unlink can never remove a socket another bridge just bound.
		return withSocketLock(options.sockPath, async () => {
			await clearStaleSocket(options.sockPath);
			// ADR-0018: the fresh per-session secret is written before the listen, next to the socket.
			const secretPath = sessionSecretPath(options.sockPath);
			const written = writeSessionSecret(secretPath, options.secretWriter === undefined ? {} : { write: options.secretWriter });
			const server = createServer();
			const bridge = new BridgeServer(server, options, written, secretPath);
			server.on("connection", (socket) => bridge.accept(socket));
			try {
				await new Promise<void>((resolve, reject) => {
					const failed = (error: NodeJS.ErrnoException) => reject(new BridgeStartError("bind_failed", `cannot listen on ${options.sockPath}: ${error.code ?? error.message}`));
					server.once("error", failed);
					// bind() runs synchronously inside listen(): the node is created 0600 from the start.
					const previousUmask = process.umask(0o177);
					try { server.listen(options.sockPath, () => { server.off("error", failed); resolve(); }); } finally { process.umask(previousUmask); }
				});
				server.on("error", (error) => options.onError?.(error));
				chmodSync(options.sockPath, 0o600);
				const stat = lstatSync(options.sockPath);
				if (!stat.isSocket() || stat.uid !== process.getuid?.() || (stat.mode & 0o777) !== 0o600) throw new BridgeStartError("unsafe_socket", `${options.sockPath} is not a private socket owned by this user`);
			} catch (error) {
				server.close();
				removeSessionSecret(secretPath, written.identity); // never leave our own secret behind a failed start
				throw error instanceof BridgeStartError ? error : new BridgeStartError("unsafe_socket", `cannot secure ${options.sockPath}: ${(error as NodeJS.ErrnoException).code ?? "error"}`);
			}
			return bridge;
		}, { waitMs: resolveLockWaitMs(options.lockWaitMs) });
	}

	get rev(): number { return this.revision; }
	get oldestRev(): number { return this.ring[0]?.body.rev ?? this.revision + 1; }

	stats(): BridgeStats {
		let bufferedBytes = 0;
		for (const client of this.clients) bufferedBytes += client.pending;
		return { clients: this.clients.size, bufferedBytes, droppedFrames: this.dropped, ringBytes: this.ringBytes, ringFrames: this.ring.length };
	}

	/** Appends one event to the stream. Returns its revision, or undefined once closed. */
	emit(kind: EventKind, data: Record<string, unknown>, countsAsActivity = true): number | undefined {
		if (this.closed) return undefined;
		if (countsAsActivity) this.lastActivityMs = this.clock();
		const rev = this.revision + 1;
		const truncated: Record<string, unknown> = { truncated: true };
		let body: EventBody = { epoch: this.epoch, rev, kind, data };
		let line: string;
		try { line = encode(eventFrame(body)); } catch { // not serialisable (circular, BigInt): keep the revision, lose the content
			body = { ...body, data: truncated };
			line = encode(eventFrame(body));
		}
		let bytes = Buffer.byteLength(line);
		if (bytes > MAX_EVENT_BYTES) {
			body = { ...body, data: truncated };
			line = encode(eventFrame(body));
			bytes = Buffer.byteLength(line);
		}
		this.revision = rev; // advanced only once the event is encoded, so a failure never leaves a hole in the stream
		this.ring.push({ body, bytes });
		this.ringBytes += bytes;
		while (this.ringBytes > this.options.ringMaxBytes && this.ring.length > 0) this.ringBytes -= this.ring.shift()!.bytes;
		// ADR-0018: a socket still awaiting its proof never receives a broadcast — not even the
		// final one — so session events can neither leak to an unauthenticated peer nor displace
		// the bridge proof an honest host is waiting for. Pending sockets still count toward
		// the connection limit, and hello stays the first stream frame after authentication.
		for (const client of this.clients) if (client.authed) this.sendLive(client, line, bytes);
		return this.revision;
	}

	/** Optionally emits a final event, then ends every connection and removes the socket. */
	close(final?: { kind: EventKind; data: Record<string, unknown> }): void {
		if (this.closed) return;
		if (final) this.emit(final.kind, final.data);
		this.closed = true;
		for (const client of this.clients) {
			if (client.authTimer !== undefined) clearTimeout(client.authTimer);
			client.socket.end();
			setTimeout(() => client.socket.destroy(), CLOSE_GRACE_MS).unref();
		}
		this.clients.clear();
		// ADR-0018: the secret lives only while we listen. It is removed before the listener releases
		// the socket path, and only when it is still the very file this start created — never a successor's.
		removeSessionSecret(this.secretPath, this.secretIdentity);
		this.server.close(); // libuv unlinks the bound path
	}

	private accept(socket: Socket): void {
		if (this.closed || this.clients.size >= this.options.maxClients) { socket.destroy(); return; }
		const client: Client = { socket, pending: 0, replayPending: 0, dropping: false, authed: false, authDeadline: this.now() + this.authDeadlineMs };
		this.clients.add(client);
		socket.setEncoding("utf8");
		// ADR-0018: the whole exchange — accept through the verified host proof — is bounded from
		// the accept by the monotonic deadline in `client.authDeadline` (checked before each step
		// in authStep); this timer only catches a peer that never sends anything at all.
		client.authTimer = setTimeout(() => socket.destroy(), this.authDeadlineMs);
		client.authTimer.unref();
		let buffer = "";
		socket.on("data", (chunk: string) => {
			buffer += chunk;
			let index: number;
			while ((index = buffer.indexOf("\n")) >= 0) {
				const line = buffer.slice(0, index);
				buffer = buffer.slice(index + 1);
				if (line.length > MAX_COMMAND_BYTES) { socket.destroy(); return; }
				if (client.authed) this.handle(client, line);
				else {
					this.authStep(client, line);
					if (socket.destroyed) return;
				}
			}
			if (buffer.length > MAX_COMMAND_BYTES) socket.destroy();
		});
		const gone = () => {
			if (client.authTimer !== undefined) clearTimeout(client.authTimer);
			this.clients.delete(client);
		};
		socket.on("close", gone);
		socket.on("error", gone);
	}

	/** One line of the ADR-0018 exchange: `auth.init`, then the host's `auth.proof`. Anything
	 * else — a wrong MAC included — closes the connection with no frame and no detail. */
	private authStep(client: Client, line: string): void {
		// Every step is gated by the monotonic deadline recorded at the accept, so a frame that
		// arrives late is refused even before the timer fires.
		if (this.now() >= client.authDeadline) { client.socket.destroy(); return; }
		if (client.hostNonce === undefined) {
			const init = parseAuthInit(line);
			if (init === undefined) { client.socket.destroy(); return; }
			client.hostNonce = init.nonce;
			client.bridgeNonce = randomBytes(MAC_BYTES);
			const mac = computeMac(this.secret, "bridge", client.hostNonce, client.bridgeNonce, this.channel);
			client.socket.write(authProofLine(mac, client.bridgeNonce));
		} else {
			const proof = parseAuthProof(line);
			const expected = computeMac(this.secret, "host", client.hostNonce, client.bridgeNonce!, this.channel);
			if (proof === undefined || !macsEqual(proof.mac, expected)) { client.socket.destroy(); return; }
			client.authed = true;
			if (client.authTimer !== undefined) clearTimeout(client.authTimer);
			this.reply(client, this.hello()); // the greeting moved after the handshake (ADR-0018)
		}
	}

	private hello(id?: string) {
		let state: SessionState = { working: false, questionOpen: false };
		try { state = this.options.state?.() ?? state; } catch { /* a stale ctx must not break hello */ }
		return helloFrame({ id, epoch: this.epoch, rev: this.revision, oldestRev: this.oldestRev, sessionId: this.sessionId, working: state.working, questionOpen: state.questionOpen, cwd: state.cwd, title: state.title, lastActivityMs: this.lastActivityMs, approvals: state.approvals });
	}

	private handle(client: Client, line: string): void {
		const parsed = parseCommand(line);
		if (!parsed.ok) { this.reply(client, parsed.error); return; }
		const command = parsed.command;
		const id = typeof command.id === "string" ? command.id : undefined;
		if (command.epoch !== undefined && command.epoch !== this.epoch) {
			this.reply(client, errorFrame({ id, code: "stale_epoch", message: "the session changed; resync from hello" }));
			return;
		}
		if (command.cmd === "hello") this.reply(client, this.hello(id));
		else if (command.cmd === "replay") this.replay(client, command, id);
		else if (command.cmd === "permission_respond" && this.options.permissions !== undefined) this.reply(client, this.permissionReply(this.options.permissions, command, id));
		else if (MUTATING.has(command.cmd)) this.reply(client, errorFrame({ id, code: "read_only", message: "the bridge stream is read-only in this version" }));
		else this.reply(client, errorFrame({ id, code: "unknown_command", message: "unknown command" }));
	}

	/** The handler's frame; a handler that throws is an `invalid` error with no detail (nothing of the request or the failure is echoed). */
	private permissionReply(handler: (command: Command) => ServerFrame, command: Command, id: string | undefined): ServerFrame {
		try { return handler(command); } catch { return errorFrame({ id, code: "invalid", message: "permission_respond could not be handled" }); }
	}

	private replay(client: Client, command: Command, id: string | undefined): void {
		const after = command.after;
		if (id === undefined) { this.reply(client, errorFrame({ code: "invalid", message: "replay needs an id" })); return; }
		if (typeof after !== "number" || !Number.isSafeInteger(after) || after < 0 || after > this.revision) {
			this.reply(client, errorFrame({ id, code: "invalid", message: "after must be an integer revision this stream has reached" }));
			return;
		}
		const gap = after + 1 < this.oldestRev;
		const frames = gap ? [] : this.ring.filter((entry) => entry.body.rev > after).map((entry) => entry.body);
		this.reply(client, replayFrame({ id, epoch: this.epoch, gap, frames }), true);
	}

	/** Bytes queued for a client that are not the answer to one of its replay requests. */
	private queued(client: Client): number { return client.pending - client.replayPending; }

	/**
	 * Live stream: a client that is not reading loses frames (never memory) and is told about the gap once it drains.
	 * A frame always goes out when nothing else is queued (it is at most MAX_EVENT_BYTES), so dropping only ever
	 * starts while a write is outstanding and the drain callback is guaranteed to send the marker.
	 */
	private sendLive(client: Client, line: string, bytes: number): void {
		const queued = this.queued(client);
		if (client.dropping || (queued > 0 && queued + bytes > this.options.maxBufferedBytes)) {
			client.dropping = true;
			this.dropped += 1;
			return;
		}
		this.write(client, line, bytes);
	}

	/**
	 * Answers to a client's own request. A peer that keeps asking without reading is disconnected. A replay
	 * answer is as large as the ring by design, so it has its own bound (twice the ring) instead of the live one.
	 */
	private reply(client: Client, frame: ServerFrame, replay = false): void {
		const line = encode(frame);
		const bytes = Buffer.byteLength(line);
		const over = replay
			? client.replayPending + bytes > 2 * this.options.ringMaxBytes + REPLAY_SLACK_BYTES
			: this.queued(client) > this.options.maxBufferedBytes;
		if (over) { client.socket.destroy(); return; }
		this.write(client, line, bytes, replay);
	}

	private write(client: Client, line: string, bytes: number, replay = false): void {
		client.pending += bytes;
		if (replay) client.replayPending += bytes;
		client.socket.write(line, () => {
			client.pending -= bytes;
			if (replay) client.replayPending -= bytes;
			if (client.dropping && client.pending === 0 && !client.socket.destroyed && !this.closed) {
				client.dropping = false;
				const marker = encode(gapFrame({ epoch: this.epoch, rev: this.revision }));
				this.write(client, marker, Buffer.byteLength(marker));
			}
		});
	}
}

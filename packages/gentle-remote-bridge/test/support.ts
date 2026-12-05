import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MAC_BYTES, authInitLine, authProofLine, computeMac, macsEqual, sessionSecretPath, unb64 } from "../src/handshake.ts";

export type Frame = Record<string, any>;

export const FIXTURE: Record<string, any> = JSON.parse(
	readFileSync(fileURLToPath(new URL("../../../crates/protocol/fixtures/frames.json", import.meta.url)), "utf8"),
);

/** A short private scratch directory outside the worktree. Under /tmp, not tmpdir(): a sandboxed TMPDIR can already exceed the sun_path limit. */
export function scratchDir(prefix = "grb-"): string {
	return realpathSync(mkdtempSync(join("/tmp", prefix)));
}

export const until = async (label: string, condition: () => boolean, ms = 5000): Promise<void> => {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
		await new Promise((resolve) => setTimeout(resolve, 10));
	}
};

/** Minimal NDJSON client for the bridge socket. */
export class TestClient {
	readonly frames: Frame[] = [];
	closed = false;
	readonly socket: Socket;
	private buffer = "";
	private nextId = 1;
	private constructor(socket: Socket) { this.socket = socket; }

	static async connect(path: string, options: { secret?: Buffer } = {}): Promise<TestClient> {
		// The secret is read before the socket opens: a missing or unreadable secret fails fast,
		// with no connection left hanging and no error event that could fire into an abandoned handler.
		const secret = options.secret ?? readFileSync(sessionSecretPath(path));
		const socket = connect(path);
		const client = new TestClient(socket);
		// The ADR-0018 host role, before any frame is consumed: the secret is read from the same
		// derived file the Rust client reads, the bridge's proof is verified, then ours is sent.
		const channel = basename(path);
		const hostNonce = randomBytes(MAC_BYTES);
		let leftover = "";
		// One awaited path for the connect and the handshake alike: every failure — a refused
		// connect, a socket error, a bridge that hangs up, a proof that does not verify — settles
		// this single promise, and the catch destroys the socket, so no rejection is ever left
		// floating. The listeners are attached inside the executor, before any await, so that no
		// event can be missed while the auth runs.
		try {
			await new Promise<void>((resolve, reject) => {
				let buffer = "";
				const step = (chunk: string) => {
					buffer += chunk;
					const index = buffer.indexOf("\n");
					if (index < 0) return;
					const line = buffer.slice(0, index);
					leftover = buffer.slice(index + 1);
					socket.off("data", step);
					try {
						const proof = JSON.parse(line) as Record<string, unknown>;
						const nonce = typeof proof["nonce"] === "string" ? unb64(proof["nonce"]) : undefined;
						const presented = typeof proof["mac"] === "string" ? unb64(proof["mac"]) : undefined;
						if (proof["t"] !== "auth.proof" || proof["v"] !== 1 || !nonce || !presented) throw new Error("the bridge did not send a valid auth.proof");
						if (!macsEqual(presented, computeMac(secret, "bridge", hostNonce, nonce, channel))) throw new Error("the bridge's MAC does not verify");
						socket.write(authProofLine(computeMac(secret, "host", hostNonce, nonce, channel)));
					} catch (error) {
						reject(error instanceof Error ? error : new Error(String(error)));
						return;
					}
					resolve();
				};
				socket.setEncoding("utf8");
				socket.on("data", step);
				socket.on("error", reject);
				socket.on("close", () => reject(new Error("the bridge closed the connection during the handshake")));
				socket.write(authInitLine(hostNonce));
			});
		} catch (error) {
			socket.destroy();
			throw error;
		}
		client.buffer = leftover;
		socket.on("data", (chunk: string) => {
			client.buffer += chunk;
			let index: number;
			while ((index = client.buffer.indexOf("\n")) >= 0) {
				client.frames.push(JSON.parse(client.buffer.slice(0, index)) as Frame);
				client.buffer = client.buffer.slice(index + 1);
			}
		});
		socket.on("close", () => { client.closed = true; });
		socket.on("error", () => { client.closed = true; });
		return client;
	}

	async waitFor(test: (frame: Frame) => boolean, ms = 5000): Promise<Frame> {
		let found: Frame | undefined;
		await until("a matching frame", () => (found = this.frames.find(test)) !== undefined, ms);
		return found!;
	}

	send(command: Frame): string {
		const id = `c${this.nextId++}`;
		this.socket.write(`${JSON.stringify({ ...command, id })}\n`);
		return id;
	}

	async request(command: Frame): Promise<Frame> {
		const id = this.send(command);
		return this.waitFor((frame) => frame.id === id);
	}

	get events(): Frame[] { return this.frames.filter((frame) => frame.type === "event"); }
	close(): void { this.socket.destroy(); }
	async waitClosed(ms = 3000): Promise<void> { await until("the socket to close", () => this.closed, ms); }
}

/** Leaves a dead socket file at `path` the way kill -9 does (Node unlinks on close): bind in a child, then SIGKILL it. Rejects fast if the child fails before binding. */
export async function leaveBehindSocket(path: string): Promise<void> {
	const child = spawn(process.execPath, ["-e", `require("net").createServer().on("error", (e) => { console.error(e); process.exit(2); }).listen(${JSON.stringify(path)}, () => console.log("up"))`], { stdio: ["ignore", "pipe", "inherit"] });
	await new Promise<void>((resolve, reject) => {
		child.stdout.once("data", () => resolve());
		child.once("error", reject);
		child.once("exit", (code, signal) => reject(new Error(`child exited before binding (code ${code}, signal ${signal})`)));
	});
	const exited = new Promise<void>((resolve) => { child.once("exit", () => resolve()); });
	child.kill("SIGKILL");
	await exited;
}

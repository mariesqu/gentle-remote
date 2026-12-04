import { spawn } from "node:child_process";
import { mkdtempSync, realpathSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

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

	static async connect(path: string): Promise<TestClient> {
		const socket = connect(path);
		const client = new TestClient(socket);
		socket.setEncoding("utf8");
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
		await new Promise<void>((resolve, reject) => { socket.once("connect", () => resolve()); socket.once("error", reject); });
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

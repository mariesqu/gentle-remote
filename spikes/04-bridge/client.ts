import { connect, type Socket } from "node:net";

// THROWAWAY: stands in for the Rust host client (later task T6).

export type Frame = Record<string, any>;

export class BridgeClient {
	readonly frames: Frame[] = [];
	closed = false;
	private waiters: Array<{ test: (frame: Frame) => boolean; resolve: (frame: Frame) => void }> = [];
	private nextId = 1;
	private readonly socket: Socket;
	private constructor(socket: Socket) { this.socket = socket; }

	static async connect(path: string): Promise<BridgeClient> {
		const socket = connect(path);
		const client = new BridgeClient(socket);
		socket.setEncoding("utf8");
		let buffer = "";
		socket.on("data", (chunk: string) => {
			buffer += chunk;
			let index: number;
			while ((index = buffer.indexOf("\n")) >= 0) {
				const frame = JSON.parse(buffer.slice(0, index)) as Frame;
				buffer = buffer.slice(index + 1);
				client.frames.push(frame);
				client.waiters = client.waiters.filter((waiter) => {
					if (!waiter.test(frame)) return true;
					waiter.resolve(frame);
					return false;
				});
			}
		});
		socket.on("close", () => { client.closed = true; });
		socket.on("error", () => { client.closed = true; });
		await new Promise<void>((resolve, reject) => { socket.once("connect", () => resolve()); socket.once("error", reject); });
		return client;
	}

	/** First frame matching `test`, already received or still to come. */
	waitFor(test: (frame: Frame) => boolean, ms = 5000): Promise<Frame> {
		const seen = this.frames.find(test);
		if (seen) return Promise.resolve(seen);
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => reject(new Error(`timed out; frames: ${JSON.stringify(this.frames.map((f) => f.kind ?? f.type)).slice(0, 600)}`)), ms);
			this.waiters.push({ test, resolve: (frame) => { clearTimeout(timer); resolve(frame); } });
		});
	}

	async request(command: Frame): Promise<Frame> {
		const id = `c${this.nextId++}`;
		this.socket.write(`${JSON.stringify({ ...command, id })}\n`);
		return this.waitFor((frame) => frame.type !== "event" && frame.id === id);
	}

	get events(): Frame[] { return this.frames.filter((frame) => frame.type === "event"); }
	close(): void { this.socket.destroy(); }
	waitClosed(ms = 3000): Promise<void> {
		if (this.closed) return Promise.resolve();
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => reject(new Error("socket was not closed")), ms);
			this.socket.once("close", () => { clearTimeout(timer); resolve(); });
		});
	}
}

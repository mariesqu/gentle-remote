// Test launcher used by the Rust shell-client integration tests (crates/shell-client/tests/node_bridge.rs):
// runs the real BridgeServer on a socket path and is driven over stdin, one command per line:
//   emit <kind> <json>        append one event
//   flood <count> <bytes>     append <count> message events of about <bytes> each, in one synchronous burst
//   close                     emit a session shutdown event, close and exit
// Every command is answered with one stdout line: `ok <rev>`.
// argv: <socket path> [json BridgeServer options]
import { createInterface } from "node:readline";
import { BridgeServer } from "../src/server.ts";
import type { EventKind } from "../src/protocol.ts";

const [sockPath, rawOptions] = process.argv.slice(2);
if (!sockPath) { console.error("usage: launcher.ts <socket path> [json options]"); process.exit(2); }
const server = await BridgeServer.open({ sockPath, sessionId: "launcher-session", ...(rawOptions ? JSON.parse(rawOptions) : {}) });
console.log(`ready ${server.epoch}`);

for await (const line of createInterface({ input: process.stdin })) {
	const [command, first, ...rest] = line.split(" ");
	if (command === "emit") server.emit(first as EventKind, JSON.parse(rest.join(" ")));
	else if (command === "flood") for (let i = 0; i < Number(first); i++) server.emit("message", { i, filler: "x".repeat(Number(rest[0])) });
	else if (command === "close") { server.close({ kind: "session", data: { phase: "shutdown", reason: "launcher" } }); console.log(`ok ${server.rev}`); process.exit(0); }
	console.log(`ok ${server.rev}`);
}
server.close();

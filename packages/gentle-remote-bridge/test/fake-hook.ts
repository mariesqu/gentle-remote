// A fake of the Gentle Shell remote decision hook's pending decisions (T40, lib/remote-decision-hook.ts):
// the same shape, with the terminal's answer and a refusing `resolve` under the test's control.

export type CloseReason = "answered_here" | "cancelled" | "resolved_remotely";

export interface FakeDecision {
	id: string;
	kind: string;
	/** What `resolve` accepted, in order. */
	resolved: unknown[];
	/** Makes `resolve` answer false, as when the decision was settled in the same instant. */
	refuse: boolean;
	/** The Mac terminal answers. */
	terminal(): void;
	/** The tool call or session ends. */
	cancel(): void;
	onClosed(callback: (reason: CloseReason) => void): () => void;
	resolve(choice: unknown): boolean;
	[key: string]: unknown;
}

export function fake(kind: "tool" | "ask_user", id: string, fields: Record<string, unknown>): FakeDecision {
	let reason: CloseReason | undefined;
	const callbacks = new Set<(reason: CloseReason) => void>();
	const close = (why: CloseReason): void => {
		if (reason !== undefined) return;
		reason = why;
		for (const callback of [...callbacks]) callback(why);
		callbacks.clear();
	};
	const decision: FakeDecision = {
		...fields, kind, id, resolved: [], refuse: false,
		terminal: () => close("answered_here"),
		cancel: () => close("cancelled"),
		onClosed(callback) {
			if (reason !== undefined) { callback(reason); return () => undefined; }
			callbacks.add(callback);
			return () => { callbacks.delete(callback); };
		},
		resolve(choice) {
			if (reason !== undefined || decision.refuse) return false;
			decision.resolved.push(choice);
			close("resolved_remotely");
			return true;
		},
	};
	return decision;
}

export const toolDecision = (id = "req-tool-1", fields: Record<string, unknown> = {}): FakeDecision =>
	fake("tool", id, { toolName: "bash", title: "Run command", message: "rm -rf build/", ...fields });

export const askDecision = (id = "req-ask-1", fields: Record<string, unknown> = {}): FakeDecision =>
	fake("ask_user", id, { question: "Which database?", options: [{ label: "postgres" }, { label: "sqlite", description: "embedded" }], ...fields });

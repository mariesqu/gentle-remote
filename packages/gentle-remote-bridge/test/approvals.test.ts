import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { join } from "node:path";
import test, { after, type TestContext } from "node:test";
import { Approvals, HOOK_REGISTRY_KEY, type PendingDecision } from "../src/approvals.ts";
import { approvalDigest, hostKeyFingerprint, parseDecision, respondMessage } from "../src/phone-request.ts";
import { TrustStore } from "../src/trust.ts";
import { buildRegistry, identityFile, installFile, newDevice, newKeyPair, signDer, type BuiltDevice } from "./registry-builder.ts";
import { askDecision, toolDecision, type FakeDecision } from "./fake-hook.ts";
import { scratchDir as makeScratchDir, until } from "./support.ts";

// The coordinator against a fake Gentle Shell decision hook, with a real TrustStore over registries
// built and signed by the test builder. Nothing here needs Pi or a socket.

const scratchDirs: string[] = [];
const scratchDir = (): string => { const dir = makeScratchDir(); scratchDirs.push(dir); return dir; };
after(() => { for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true }); });

const holder = globalThis as unknown as { [HOOK_REGISTRY_KEY]?: unknown };
const NOW = 1_800_000_000_000;
const NOW_S = NOW / 1000;
const identityPublicKey = Buffer.alloc(32, 7);
const hex = (text: string): Buffer => Buffer.from(text, "hex");

// ---- the world -------------------------------------------------------------------------------------

interface Event { kind: string; data: Record<string, any>; rev: number }
interface Overrides { device: BuiltDevice; sessionId: string; epoch: string; revision: number; requestId: string; nonce: string; digest: string; decision: string; expires: number; idem: string; hostPublicKey: Buffer; signer: BuiltDevice["approval"]["privateKey"] }

function world(t: TestContext, options: { ttlMs?: number; maxIdemKeysPerDevice?: number; maxIdemKeys?: number } = {}) {
	const dir = scratchDir();
	const phone = newDevice("Pixel");
	const tablet = newDevice("Tablet");
	const chain = buildRegistry([[phone, tablet], [phone]]);
	const registryFile = join(dir, "registry");
	const identity = join(dir, "identity");
	installFile(registryFile, chain.at(0));
	installFile(identity, identityFile(identityPublicKey));
	const events: Event[] = [];
	const errors: string[] = [];
	const clock = { now: NOW };
	const flags = { emitThrows: false };
	delete holder[HOOK_REGISTRY_KEY];
	const approvals = new Approvals({
		sessionId: "sess-1", epoch: "ep-1",
		emit: (kind, data) => { if (flags.emitThrows) throw new Error("the stream broke"); events.push({ kind, data: data as Record<string, any>, rev: events.length + 1 }); return events.length; },
		trust: new TrustStore({ registryFile, identityFile: identity }),
		clock: () => clock.now, ttlMs: options.ttlMs, onError: (message) => errors.push(message),
		maxIdemKeysPerDevice: options.maxIdemKeysPerDevice, maxIdemKeys: options.maxIdemKeys,
	});
	approvals.attach();
	t.after(() => { approvals.detach(); delete holder[HOOK_REGISTRY_KEY]; });
	const notify = (decision: FakeDecision): void => { for (const listener of [...(holder[HOOK_REGISTRY_KEY] as Set<(d: PendingDecision) => void>)]) listener(decision as unknown as PendingDecision); };
	const approvalEvents = (): Event[] => events.filter((e) => e.kind === "approval");
	const closeEvents = (): Event[] => events.filter((e) => e.kind === "approval_close");

	/** A `permission_respond` command for an emitted approval event, signed like a phone; `over` changes what is signed. */
	const respondTo = (event: Event, over: Partial<Overrides> = {}) => {
		const f: Overrides = {
			device: phone, sessionId: "sess-1", epoch: "ep-1", revision: event.rev, requestId: event.data.request_id, nonce: event.data.host_nonce, digest: event.data.digest,
			decision: "allow_once", expires: NOW_S + 60, idem: "idem-0000000000001", hostPublicKey: identityPublicKey, signer: phone.approval.privateKey, ...over,
		};
		const message = respondMessage({ hostFingerprint: hostKeyFingerprint(f.hostPublicKey), sessionId: f.sessionId, epoch: f.epoch, revision: f.revision, requestId: f.requestId, hostNonce: hex(f.nonce), digest: hex(f.digest), decision: parseDecision(f.decision), expires: f.expires, idem: f.idem });
		return {
			cmd: "permission_respond", id: "c1", device_fingerprint: f.device.fingerprint,
			request: { session_id: f.sessionId, epoch: f.epoch, revision: f.revision, request_id: f.requestId, host_nonce: f.nonce, digest: f.digest, decision: f.decision, expires: f.expires, idem: f.idem, sig: signDer(f.signer, message).toString("base64") },
		};
	};
	const status = (command: Record<string, unknown>): string => { const reply = approvals.respond(command as never) as unknown as Record<string, string>; return reply.type === "permission_result" ? reply.status! : `${reply.type}:${reply.code}`; };
	return { phone, tablet, chain, registryFile, identity, events, errors, clock, flags, approvals, notify, approvalEvents, closeEvents, respondTo, status };
}

// ---- subscribing to the hook -------------------------------------------------------------------------

test("with no hook loaded the bridge creates the registry and the hook finds the same Set later", (t) => {
	delete holder[HOOK_REGISTRY_KEY];
	const w = world(t);
	const set = holder[HOOK_REGISTRY_KEY];
	assert.ok(set instanceof Set);
	assert.equal(set.size, 1);
	const hookSide = (holder[HOOK_REGISTRY_KEY] ??= new Set()); // what the hook module does when it loads second
	assert.equal(hookSide, set);
	w.approvals.detach();
	assert.equal(set.size, 0);
});

test("with the hook loaded first the bridge adds its listener to the hook's Set, and detach removes only its own", (t) => {
	const hookSet = new Set<unknown>();
	const other = () => undefined;
	hookSet.add(other);
	holder[HOOK_REGISTRY_KEY] = hookSet;
	t.after(() => { delete holder[HOOK_REGISTRY_KEY]; });
	const late = new Approvals({ sessionId: "s", epoch: "e", emit: () => 1, trust: new TrustStore({ registryFile: "/nope", identityFile: "/nope" }), clock: () => NOW });
	late.attach();
	assert.equal(holder[HOOK_REGISTRY_KEY], hookSet);
	assert.equal(hookSet.size, 2);
	late.detach();
	assert.deepEqual([...hookSet], [other]);
});

test("a registry value that is not a Set is reported once and approvals are skipped", (t) => {
	const w = world(t);
	w.approvals.detach();
	for (const value of [{}, "x", 7, { add() { /* a duck is not a Set */ }, delete() { /* no */ } }]) {
		holder[HOOK_REGISTRY_KEY] = value;
		const before = w.errors.length;
		w.approvals.attach();
		w.approvals.attach();
		assert.equal(w.errors.length - before, 1, JSON.stringify(value));
		assert.equal(holder[HOOK_REGISTRY_KEY], value, "left untouched");
		w.approvals.detach();
	}
	assert.match(w.errors[0]!, /gentle-remote-bridge/);
});

test("an older Gentle Shell never notifies: no events and no errors", (t) => {
	const w = world(t);
	assert.deepEqual(w.events, []);
	assert.deepEqual(w.errors, []);
});

// ---- the approval event ------------------------------------------------------------------------------

test("a tool decision becomes an approval event with the digest, a fresh nonce and a 120 s expiry", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	w.notify(toolDecision("req-tool-2"));
	const [first, second] = w.approvalEvents();
	assert.deepEqual(Object.keys(first!.data).sort(), ["digest", "expires", "host_nonce", "message", "request_id", "title", "tool", "type"]);
	assert.deepEqual([first!.data.request_id, first!.data.type, first!.data.tool, first!.data.title, first!.data.message, first!.data.expires], ["req-tool-1", "tool", "bash", "Run command", "rm -rf build/", NOW_S + 120]);
	assert.equal(first!.data.digest, approvalDigest({ requestId: "req-tool-1", kind: "tool", tool: "bash", title: "Run command", message: "rm -rf build/", options: [] }).toString("hex"));
	assert.match(first!.data.host_nonce, /^[0-9a-f]{64}$/);
	assert.notEqual(first!.data.host_nonce, second!.data.host_nonce);
});

test("an ask_user decision becomes an event with the question as the message and its options folded to one string each", (t) => {
	const w = world(t);
	w.notify(askDecision());
	const [event] = w.approvalEvents();
	assert.deepEqual(Object.keys(event!.data).sort(), ["digest", "expires", "host_nonce", "message", "options", "request_id", "title", "type"]);
	assert.deepEqual([event!.data.type, event!.data.title, event!.data.message, event!.data.options], ["ask_user", "Question", "Which database?", ["postgres", "sqlite — embedded"]]);
	assert.equal(event!.data.digest, approvalDigest({ requestId: "req-ask-1", kind: "ask_user", tool: null, title: "Question", message: "Which database?", options: event!.data.options }).toString("hex"));
});

test("a request that cannot be shown exactly is not offered", (t) => {
	const w = world(t);
	const big = (n: number) => "a".repeat(n);
	const cases: Array<[string, FakeDecision]> = [
		["message over 8 KiB", toolDecision("a1", { message: big(8193) })],
		["message of 8 KiB less one multi-byte character", toolDecision("a2", { message: `${big(8191)}é` })],
		["control character", toolDecision("a3", { message: "echo \u0007" })],
		["escape sequence", toolDecision("a4", { message: "\u001b[31mred" })],
		["bidi override in the title", toolDecision("a5", { title: "ok ‮" })],
		["zero-width character", toolDecision("a6", { message: "a​b" })],
		["lone surrogate", toolDecision("a7", { message: "a\ud800b" })],
		["line separator", toolDecision("a16", { message: `a${String.fromCharCode(0x2028)}b` })],
		["paragraph separator", toolDecision("a17", { title: `a${String.fromCharCode(0x2029)}b` })],
		["empty tool name", toolDecision("a8", { toolName: "" })],
		["id that is too long", toolDecision("a".repeat(129))],
		["id that is empty", toolDecision("")],
		["ask_user with no options", askDecision("a9", { options: [] })],
		["option over 256 bytes", askDecision("a10", { options: [{ label: big(257) }] })],
		["option folded over 256 bytes", askDecision("a11", { options: [{ label: big(200), description: big(60) }] })],
		["empty option label", askDecision("a12", { options: [{ label: "" }] })],
		["17 options", askDecision("a13", { options: Array.from({ length: 17 }, (_, i) => ({ label: `o${i}` })) })],
		["control character in an option", askDecision("a14", { options: [{ label: "a\u0000b" }] })],
		["a non-string message", toolDecision("a15", { message: 7 })],
	];
	for (const [name, decision] of cases) {
		const before = w.events.length;
		w.notify(decision);
		assert.equal(w.events.length, before, name);
	}
	// The bounds themselves are fine, and newlines and tabs are allowed in a message.
	w.notify(toolDecision("ok1", { message: big(8192) }));
	w.notify(toolDecision("ok2", { message: "line one\n\tline two" }));
	w.notify(askDecision("ok3", { options: Array.from({ length: 16 }, (_, i) => ({ label: big(256).slice(0, 250) + i })) }));
	assert.deepEqual(w.approvalEvents().map((e) => e.data.request_id), ["ok1", "ok2", "ok3"]);
});

test("a seventeenth pending request, and a repeated id, are not offered", (t) => {
	const w = world(t);
	for (let i = 0; i < 16; i += 1) w.notify(toolDecision(`req-${i}`));
	assert.equal(w.approvalEvents().length, 16);
	w.notify(toolDecision("req-16"));
	w.notify(toolDecision("req-3"));
	assert.equal(w.approvalEvents().length, 16);
	assert.equal(w.approvals.stats().pending, 16);
});

// ---- closing -----------------------------------------------------------------------------------------

test("the terminal answering, a cancellation and a remote answer each emit approval_close with their reason", (t) => {
	const w = world(t);
	const a = toolDecision("a"); const b = toolDecision("b"); const c = toolDecision("c");
	w.notify(a); w.notify(b); w.notify(c);
	a.terminal();
	b.cancel();
	assert.equal(w.status(w.respondTo(w.approvalEvents()[2]!)), "resolved");
	assert.deepEqual(w.closeEvents().map((e) => e.data), [{ request_id: "a", reason: "answered_here" }, { request_id: "b", reason: "cancelled" }, { request_id: "c", reason: "resolved_remotely" }]);
	assert.equal(w.approvals.stats().pending, 0);
});

test("a decision that is already closed when it arrives is not offered", (t) => {
	const w = world(t);
	const done = toolDecision("done");
	done.terminal();
	w.notify(done);
	assert.deepEqual(w.events, []);
	assert.equal(w.approvals.stats().pending, 0);
});

test("a hook whose onClosed throws is not offered: no event, no pending entry, one report", (t) => {
	const w = world(t);
	const broken = toolDecision("broken");
	broken.throwOnClosed = true;
	w.notify(broken);
	w.notify(Object.assign(toolDecision("broken-2"), { throwOnClosed: true }));
	assert.deepEqual(w.events, []);
	assert.equal(w.approvals.stats().pending, 0);
	assert.equal(w.errors.length, 1);
	assert.ok(!w.errors[0]!.includes("broke") && !w.errors[0]!.includes("rm -rf"), "a static line, no request content");
	w.notify(toolDecision("fine")); // the next decision is unaffected
	assert.equal(w.approvalEvents().length, 1);
});

test("a stream that throws never escapes into the hook: not on offer, not on a terminal answer, not on expiry", async (t) => {
	const w = world(t, { ttlMs: 30 });
	w.flags.emitThrows = true;
	const refused = toolDecision("offer-fails");
	w.notify(refused);
	assert.equal(w.approvals.stats().pending, 0);
	assert.equal(refused.watchers(), 0, "the watch registered for it was removed again");
	w.flags.emitThrows = false;
	const answered = toolDecision("answered");
	const slow = toolDecision("slow");
	w.notify(answered); w.notify(slow);
	w.flags.emitThrows = true;
	assert.doesNotThrow(() => answered.terminal()); // the terminal's answer path
	await until("the expiry", () => w.approvals.stats().pending === 0); // the timer path, with nobody to catch
	assert.equal(w.approvals.stats().closed, 2, "both are still known as closed");
});

test("an unsubscribe that throws does not stop a request from closing", (t) => {
	const w = world(t);
	const d = toolDecision();
	d.throwOnUnsubscribe = true;
	w.notify(d);
	assert.equal(w.status(w.respondTo(w.approvalEvents()[0]!)), "resolved");
	assert.deepEqual(w.closeEvents().map((e) => e.data.reason), ["resolved_remotely"]);
	assert.equal(w.approvals.stats().pending, 0);
});

test("an unanswered request expires: approval_close with reason expired, and a late answer is expired", async (t) => {
	const w = world(t, { ttlMs: 30 });
	const d = toolDecision();
	w.notify(d);
	const event = w.approvalEvents()[0]!;
	await until("the expiry", () => w.closeEvents().length === 1);
	assert.deepEqual(w.closeEvents()[0]!.data, { request_id: "req-tool-1", reason: "expired" });
	assert.equal(w.status(w.respondTo(event)), "expired");
	assert.deepEqual(d.resolved, []);
	d.terminal(); // the terminal prompt was still open; its answer adds nothing
	assert.equal(w.closeEvents().length, 1);
});

test("detach drops every pending request and its timer: nothing is emitted afterwards, not even at the deadline", async (t) => {
	const w = world(t, { ttlMs: 30 });
	const d = toolDecision();
	w.notify(d);
	const emitted = w.events.length;
	w.approvals.detach();
	assert.equal(w.approvals.stats().pending, 0);
	assert.equal(d.watchers(), 0);
	await new Promise((resolve) => setTimeout(resolve, 120)); // well past the 30 ms ttl
	assert.equal(w.events.length, emitted);
	assert.deepEqual(w.closeEvents(), []);
	d.terminal();
	assert.deepEqual(w.closeEvents(), []);
});

// ---- the verification order --------------------------------------------------------------------------

test("a valid signed answer resolves the request once", (t) => {
	const w = world(t);
	const d = toolDecision();
	w.notify(d);
	assert.equal(w.status(w.respondTo(w.approvalEvents()[0]!)), "resolved");
	assert.deepEqual(d.resolved, ["allow_once"]);
	const deny = toolDecision("req-2");
	w.notify(deny);
	assert.equal(w.status(w.respondTo(w.approvalEvents()[1]!, { decision: "deny", idem: "idem-0000000000002" })), "resolved");
	assert.deepEqual(deny.resolved, ["deny"]);
});

test("an ask_user answer resolves with the zero-based option", (t) => {
	const w = world(t);
	const d = askDecision();
	w.notify(d);
	assert.equal(w.status(w.respondTo(w.approvalEvents()[0]!, { decision: "answer:1" })), "resolved");
	assert.deepEqual(d.resolved, [{ option: 1 }]);
});

test("step 1: a malformed command, an unparseable decision and a missing id are refused before anything else", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const good = w.respondTo(w.approvalEvents()[0]!);
	const without = structuredClone(good) as Record<string, any>;
	delete without.request.sig;
	assert.equal(w.status(without), "invalid");
	const badDecision = structuredClone(good) as Record<string, any>;
	badDecision.request.decision = "ALLOW_ONCE";
	assert.equal(w.status(badDecision), "invalid");
	assert.equal(w.status({ ...good, id: undefined }), "error:invalid");
	assert.equal(w.approvals.stats().pending, 1);
});

test("step 2: a device that is not in the signed list, or an unusable trust file, is unauthorized", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	assert.equal(w.status(w.respondTo(event, { device: newDevice("Stranger"), signer: newKeyPair().privateKey })), "unauthorized");
	installFile(w.identity, identityFile(identityPublicKey), 0o644);
	assert.equal(w.status(w.respondTo(event)), "unauthorized");
	installFile(w.identity, identityFile(identityPublicKey));
	assert.equal(w.status(w.respondTo(event)), "resolved");
});

test("a revoked device is unauthorized at the very next answer", (t) => {
	const w = world(t);
	w.notify(toolDecision("one"));
	w.notify(toolDecision("two"));
	const [one, two] = w.approvalEvents();
	assert.equal(w.status(w.respondTo(one!)), "resolved");
	installFile(w.registryFile, w.chain.bytes); // the head signs a list without the tablet
	assert.equal(w.status(w.respondTo(two!, { device: w.tablet, signer: w.tablet.approval.privateKey, idem: "idem-0000000000002" })), "unauthorized");
	assert.equal(w.status(w.respondTo(two!, { idem: "idem-0000000000003" })), "resolved");
});

test("step 3: the signed expiry must lie within 30 s before and 150 s after now, and is checked before the signature", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	for (const expires of [NOW_S - 31, NOW_S + 151]) assert.equal(w.status(w.respondTo(event, { expires })), "expired", String(expires));
	// A window failure with a bad signature is still `expired`: the signature is not looked at yet.
	const forged = w.respondTo(event, { expires: NOW_S + 400 }) as Record<string, any>;
	forged.request.sig = "MAYCAQECAQE=";
	assert.equal(w.status(forged), "expired");
	assert.equal(w.status(w.respondTo(event, { expires: NOW_S - 30, idem: "idem-0000000000002" })), "resolved");
	w.notify(toolDecision("req-2"));
	assert.equal(w.status(w.respondTo(w.approvalEvents()[1]!, { expires: NOW_S + 150, idem: "idem-0000000000003" })), "resolved");
});

test("step 4: a signature that does not verify is unauthorized, whatever else is wrong", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	const flipped = w.respondTo(event) as Record<string, any>;
	flipped.request.decision = "deny"; // signed for allow_once
	assert.equal(w.status(flipped), "unauthorized");
	assert.equal(w.status(w.respondTo(event, { signer: w.tablet.approval.privateKey })), "unauthorized"); // another device's key
	assert.equal(w.status(w.respondTo(event, { hostPublicKey: Buffer.alloc(32, 8) })), "unauthorized"); // signed for another host
	assert.equal(w.status(w.respondTo(event, { sessionId: "other", signer: w.tablet.approval.privateKey })), "unauthorized"); // a later check never shows through
	const high = w.respondTo(event) as Record<string, any>;
	high.request.sig = Buffer.alloc(8).toString("base64");
	assert.equal(w.status(high), "unauthorized");
	assert.equal(w.approvals.stats().idemKeys, 0, "no key is stored for a signature that did not verify");
});

test("step 5: an idem is remembered per device; a retry is already_resolved, another request is a conflict", (t) => {
	const w = world(t);
	w.notify(toolDecision("one")); w.notify(toolDecision("two"));
	const [one, two] = w.approvalEvents();
	assert.equal(w.status(w.respondTo(one!)), "resolved");
	assert.equal(w.status(w.respondTo(one!)), "already_resolved");
	assert.equal(w.status(w.respondTo(one!, { idem: "idem-0000000000002" })), "conflict"); // the same device, another idem
	assert.equal(w.status(w.respondTo(two!)), "conflict"); // the same idem on another request
	assert.equal(w.status(w.respondTo(two!, { device: w.tablet, signer: w.tablet.approval.privateKey })), "resolved"); // keys are per device
	assert.equal(w.approvals.stats().idemKeys, 2); // only the answers that resolved: the phone's one, the tablet's one
});

/** Resolves `count` fresh requests as `device`, one idem each. */
function resolveMany(w: ReturnType<typeof world>, count: number, over: Partial<Overrides> = {}, prefix = "fill"): void {
	for (let i = 0; i < count; i += 1) {
		const decision = toolDecision(`${prefix}-${i}`);
		w.notify(decision);
		const event = w.approvalEvents().find((e) => e.data.request_id === `${prefix}-${i}`)!;
		assert.equal(w.status(w.respondTo(event, { idem: `idem-${prefix}-${String(i).padStart(8, "0")}`, ...over })), "resolved", `${prefix} ${i}`);
	}
}

test("step 5: a device has 64 keys; at its quota its next answer is a conflict, another device is not blocked, and keys leave once expiry plus 30 s has passed", (t) => {
	const w = world(t);
	resolveMany(w, 64);
	assert.equal(w.approvals.stats().idemKeys, 64);
	w.notify(toolDecision("next"));
	const next = w.approvalEvents().find((e) => e.data.request_id === "next")!;
	assert.equal(w.status(w.respondTo(next, { idem: "idem-0000000000099" })), "conflict"); // the phone is full
	assert.equal(w.approvals.stats().pending, 1, "nothing was resolved");
	assert.equal(w.status(w.respondTo(next, { device: w.tablet, signer: w.tablet.approval.privateKey, idem: "idem-0000000000098" })), "resolved"); // the tablet is not
	w.notify(toolDecision("later"));
	const later = w.approvalEvents().find((e) => e.data.request_id === "later")!;
	w.clock.now = NOW + 91_000; // each key was signed with expires = now + 60 s; +30 s skew has passed
	assert.equal(w.status(w.respondTo(later, { idem: "idem-0000000000097", expires: NOW_S + 91 + 60 })), "resolved");
	assert.equal(w.approvals.stats().idemKeys, 1, "every earlier key is gone, the tablet's too; only the phone's new one is left");
});

test("step 5: a global backstop bounds all devices together", (t) => {
	const w = world(t, { maxIdemKeysPerDevice: 5, maxIdemKeys: 6 });
	resolveMany(w, 4);
	resolveMany(w, 2, { device: w.tablet, signer: w.tablet.approval.privateKey }, "tab");
	assert.equal(w.approvals.stats().idemKeys, 6);
	w.notify(toolDecision("over"));
	const over = w.approvalEvents().find((e) => e.data.request_id === "over")!;
	assert.equal(w.status(w.respondTo(over, { idem: "idem-0000000000099" })), "conflict"); // the phone has room, the table does not
});

test("step 5: an answer refused at step 6 stores no key, so its retry gets the same verdict and the key stays free", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	const refusals: Array<[string, Partial<Overrides>, string]> = [
		["decision that does not fit", { decision: "answer:0" }, "invalid"],
		["another session", { sessionId: "another" }, "invalid"],
		["stale epoch", { epoch: "stale" }, "conflict"],
		["unknown request", { requestId: "unknown" }, "invalid"],
		["wrong nonce", { nonce: "ab".repeat(32) }, "invalid"],
	];
	for (const [name, over, verdict] of refusals) {
		for (let attempt = 0; attempt < 3; attempt += 1) assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000001", ...over })), verdict, `${name}, attempt ${attempt}`);
	}
	assert.equal(w.approvals.stats().idemKeys, 0);
	assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000001" })), "resolved"); // the same key, now with a good answer
	assert.equal(w.approvals.stats().idemKeys, 1);
	// A hook that refuses at the last moment stores nothing either.
	const refusing = toolDecision("late");
	refusing.refuse = true;
	w.notify(refusing);
	const late = w.approvalEvents().find((e) => e.data.request_id === "late")!;
	assert.equal(w.status(w.respondTo(late, { idem: "idem-0000000000002" })), "conflict");
	assert.equal(w.approvals.stats().idemKeys, 1);
});

test("step 6: session, epoch, request, revision, nonce, digest and decision are each checked against the pending request", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	w.notify(askDecision());
	const [tool, ask] = w.approvalEvents();
	let n = 0;
	const idem = () => `idem-step6-${String(n += 1).padStart(6, "0")}`;
	assert.equal(w.status(w.respondTo(tool!, { sessionId: "another-session", idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(tool!, { epoch: "stale-epoch", idem: idem() })), "conflict");
	assert.equal(w.status(w.respondTo(tool!, { requestId: "unknown", idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(tool!, { revision: tool!.rev + 1, idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(tool!, { nonce: "ab".repeat(32), idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(tool!, { digest: "cd".repeat(32), idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(tool!, { decision: "answer:0", idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(ask!, { decision: "allow_once", idem: idem() })), "invalid");
	assert.equal(w.status(w.respondTo(ask!, { decision: "answer:2", idem: idem() })), "invalid");
	assert.equal(w.approvals.stats().pending, 2, "nothing was resolved");
	assert.equal(w.status(w.respondTo(tool!, { idem: idem() })), "resolved");
});

test("step 6: a pending request past its own deadline is expired, even with a fresh signed expiry", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	w.clock.now = NOW + 121_000;
	assert.equal(w.status(w.respondTo(event, { expires: NOW_S + 121 + 60 })), "expired");
	assert.deepEqual(w.closeEvents().map((e) => e.data.reason), ["expired"]);
});

test("step 7: first resolver wins, whoever it is", (t) => {
	const w = world(t);
	const fromTerminal = toolDecision("t1");
	w.notify(fromTerminal);
	fromTerminal.terminal();
	assert.equal(w.status(w.respondTo(w.approvalEvents()[0]!)), "conflict"); // the Mac answered first
	assert.deepEqual(fromTerminal.resolved, []);

	const contested = toolDecision("t2");
	w.notify(contested);
	const event = w.approvalEvents()[1]!;
	assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000002" })), "resolved");
	assert.equal(w.status(w.respondTo(event, { device: w.tablet, signer: w.tablet.approval.privateKey, idem: "idem-0000000000003" })), "conflict"); // another device, too late
	assert.deepEqual(contested.resolved, ["allow_once"]);

	const refusing = toolDecision("t3");
	refusing.refuse = true; // the hook says no: it was decided in the same instant
	w.notify(refusing);
	assert.equal(w.status(w.respondTo(w.approvalEvents()[2]!, { idem: "idem-0000000000004" })), "conflict");
});

test("the nonce is single-use: a closed request refuses a second answer, and a mismatch on a closed request is invalid", (t) => {
	const w = world(t);
	w.notify(toolDecision());
	const event = w.approvalEvents()[0]!;
	assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000001" })), "resolved");
	assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000002", decision: "deny" })), "conflict");
	assert.equal(w.status(w.respondTo(event, { idem: "idem-0000000000003", nonce: "ab".repeat(32) })), "invalid");
});

test("what the bridge remembers is bounded: closed requests, pending requests and idem keys", (t) => {
	const w = world(t);
	for (let i = 0; i < 100; i += 1) { const d = toolDecision(`bulk-${i}`); w.notify(d); d.terminal(); }
	assert.equal(w.approvals.stats().pending, 0);
	assert.ok(w.approvals.stats().closed <= 64);
	assert.equal(w.closeEvents().length, 100);
});

// ---- the offers still pending (carried in the hello, so a late phone sees them) --------------------------

test("pendingOffers lists each open request with its exact event data and the revision it was emitted at", (t) => {
	const w = world(t);
	assert.deepEqual(w.approvals.pendingOffers(), []);
	w.notify(toolDecision());
	w.notify(askDecision());
	const [tool, ask] = w.approvalEvents();
	assert.deepEqual(w.approvals.pendingOffers(), [{ revision: tool!.rev, data: tool!.data }, { revision: ask!.rev, data: ask!.data }]);
	assert.deepEqual(w.approvals.pendingOffers().map((o) => o.revision), [1, 2]);
});

test("a request leaves pendingOffers when it closes (terminal, cancel, remote answer) and when it expires, even before its timer runs", (t) => {
	const w = world(t);
	const a = toolDecision("a"); const b = toolDecision("b"); const c = toolDecision("c"); const d = toolDecision("d");
	w.notify(a); w.notify(b); w.notify(c); w.notify(d);
	a.terminal();
	b.cancel();
	assert.equal(w.status(w.respondTo(w.approvalEvents()[2]!)), "resolved");
	assert.deepEqual(w.approvals.pendingOffers().map((o) => o.data.request_id), ["d"]);
	w.clock.now = NOW + 120_000; // the signed expiry second has come; the timer has not fired
	assert.deepEqual(w.approvals.pendingOffers(), []);
});

test("pendingOffers holds at most 16 and nothing after detach", (t) => {
	const w = world(t);
	for (let i = 0; i < 20; i += 1) w.notify(toolDecision(`bulk-${i}`));
	assert.equal(w.approvals.pendingOffers().length, 16);
	w.approvals.detach();
	assert.deepEqual(w.approvals.pendingOffers(), []);
});

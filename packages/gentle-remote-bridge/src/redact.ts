// Text that leaves the extension for the mobile stream: stringify, redact, clip.
//
// Redaction here is BEST EFFORT. It masks common, recognisable secret shapes (private key blocks,
// bearer and API tokens, cloud keys, URL credentials, `password=...` style assignments) so that an
// ordinary transcript does not carry them to a phone by accident. It cannot find a secret that has
// no recognisable shape, and it is not a security boundary. The full redaction policy (what is
// shown on mobile, what is withheld, per-tool rules) is decided in EPIC-5; until then treat every
// streamed string as potentially sensitive and keep it inside the end-to-end encrypted channel.

/** Work bound for the regexes below: longer text is cut first (surrogate safe), then redacted. */
const REDACT_INPUT_CAP = 16 * 1024;
const MASK = "[REDACTED]";

const KEY_NAMES = "password|passwd|pwd|passphrase|secret|token(?!s)|api[_-]?key|access[_-]?key|authorization|credentials?|private[_-]?key";

/** A base64/JWT-like token: has a digit, base64 punctuation, or several capitals mixed with lowercase. Plain words do not qualify. */
function looksLikeCredential(token: string): boolean {
	if (/\d/.test(token) || /[+/=]/.test(token) || token.split(".").length === 3) return true;
	return /[a-z]/.test(token) && (token.match(/[A-Z]/g)?.length ?? 0) >= 2;
}

const RULES: Array<[RegExp, string | ((...match: string[]) => string)]> = [
	// PEM private key blocks, also when the block is cut off before its END line.
	[/-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g, "[REDACTED private key]"],
	// JSON web tokens.
	[/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,}/g, MASK],
	// Well-known token prefixes: OpenAI/Anthropic style, GitHub, Slack, Google API keys.
	[/\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[\w-]{30,})/g, MASK],
	// AWS access key ids.
	[/\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[A-Z0-9]{16}\b/g, MASK],
	// Credentials inside a URL: scheme://user:password@host
	[/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, `$1${MASK}@`],
	// Authorization schemes: only a credential-shaped token follows (see looksLikeCredential), never prose.
	[/\b(Bearer|Basic)(\s+)([A-Za-z0-9._~+/=-]{12,})/gi, (all: string, scheme: string, space: string, token: string) => (looksLikeCredential(token) ? `${scheme}${space}${MASK}` : all)],
	// key = value, key: value, "key": "value" for secret-looking key names.
	[
		new RegExp(`(["']?[\\w-]{0,40}(?:${KEY_NAMES})[\\w-]{0,40}["']?\\s*[:=]\\s*)("(?:[^"\\\\]|\\\\.)*"|'[^']*'|[^\\s,;&"']+)`, "gi"),
		(_all: string, key: string, value: string) => `${key}${value.startsWith('"') ? `"${MASK}"` : value.startsWith("'") ? `'${MASK}'` : MASK}`,
	],
];

/** Masks common secret shapes in `text`. Best effort, see the file comment. */
export function redact(text: string): string {
	let out = text.length > REDACT_INPUT_CAP ? clip(text, REDACT_INPUT_CAP) : text;
	for (const [pattern, replacement] of RULES) out = out.replace(pattern, replacement as never);
	return out;
}

const LEAF_BUDGET = 2000;
const MAX_DEPTH = 8;

/** Copies `value` with every string leaf redacted on its own, so quotes that JSON.stringify would escape cannot hide a secret. */
function redactLeaves(value: unknown, budget: { left: number }, depth = 0): unknown {
	if (typeof value === "string") return redact(value);
	if (value === null || typeof value !== "object" || depth >= MAX_DEPTH || budget.left <= 0) return value;
	if (Array.isArray(value)) return value.map((item) => { budget.left -= 1; return redactLeaves(item, budget, depth + 1); });
	const out: Record<string, unknown> = {};
	for (const [key, item] of Object.entries(value)) {
		if (budget.left-- <= 0) break;
		out[key] = redactLeaves(item, budget, depth + 1);
	}
	return out;
}

export const toText = (value: unknown): string => {
	if (typeof value === "string") return value;
	try { return JSON.stringify(value) ?? ""; } catch { return ""; }
};

/** Cuts to at most `max` UTF-16 units plus an ellipsis, never splitting a surrogate pair. */
export function clip(value: unknown, max = 2000): string {
	const text = toText(value);
	if (text.length <= max) return text;
	let end = max;
	const last = text.charCodeAt(end - 1);
	if (last >= 0xd800 && last <= 0xdbff) end -= 1; // a high surrogate at the cut would lose its pair
	return `${text.slice(0, end)}…`;
}

/** What the extension sends for free text: redacted first (so a secret is never cut in half), then clipped. */
export const safeText = (value: unknown, max = 2000): string => clip(redact(toText(typeof value === "string" ? value : redactLeaves(value, { left: LEAF_BUDGET }))), max);

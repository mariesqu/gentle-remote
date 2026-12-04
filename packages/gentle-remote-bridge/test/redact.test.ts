import assert from "node:assert/strict";
import test from "node:test";
import { clip, redact, safeText } from "../src/redact.ts";

test("clip never splits a UTF-16 surrogate pair and keeps short text untouched", () => {
	assert.equal(clip("abc", 3), "abc");
	for (const max of [1, 2, 3, 4, 5]) {
		const out = clip("😀".repeat(6), max);
		assert.ok(out.isWellFormed(), `max ${max} produced a lone surrogate`);
		assert.ok(out.endsWith("…"));
		assert.ok(out.length - 1 <= max);
	}
	assert.equal(clip("😀😀", 3), "😀…");
	assert.equal(clip({ a: 1 }), '{"a":1}');
	assert.equal(clip(undefined), "");
	const circular: Record<string, unknown> = {};
	circular.self = circular;
	assert.equal(clip(circular), "", "unserializable values become empty text");
});

const secrets: Array<[string, string]> = [
	["a bearer token", "curl -H 'Authorization: Bearer abcDEF1234567890xyz' https://x"],
	["an OpenAI style key", "key is sk-proj-abcdefghijklmnop1234567890"],
	["a GitHub token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
	["an AWS access key id", "AKIAIOSFODNN7EXAMPLE"],
	["an AWS secret", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
	["a JWT", "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"],
	["a password assignment", "export DB_PASSWORD=hunter2hunter2"],
	["a quoted json password", '{"password":"correct horse battery"}'],
	["a url credential", "postgres://admin:s3cr3tpass@db.internal:5432/app"],
	["a private key block", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"],
	["an unterminated private key block", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"],
];

test("redact masks common secret shapes and keeps the surrounding text", () => {
	const needles = ["abcDEF1234567890xyz", "abcdefghijklmnop1234567890", "ghp_abcdefgh", "IOSFODNN7EXAMPLE", "wJalrXUtnFEMI", "c2lnbmF0dXJl", "hunter2hunter2", "correct horse", "s3cr3tpass", "b3BlbnNzaC1rZXk", "MIIEowIBAAKCAQEA"];
	for (const [name, input] of secrets) {
		const out = redact(`before ${input} after`);
		assert.ok(out.startsWith("before ") && (name.startsWith("an unterminated") || out.endsWith(" after")), `${name}: context kept (${out})`);
		assert.match(out, /\[REDACTED/, `${name} is masked`);
		for (const needle of needles) assert.ok(!out.includes(needle), `${name} still leaks ${needle}: ${out}`);
	}
});

test("redact leaves ordinary text alone", () => {
	for (const text of ["hello world", "max_tokens=4096", "the password policy changed", "ls -la /tmp", "const x = { a: 1 };", "see https://example.com/path"]) {
		assert.equal(redact(text), text);
	}
});

test("safeText redacts before it clips, so a secret is never cut in half and left readable", () => {
	const text = `${"x".repeat(1990)} password=hunter2hunter2`;
	const out = safeText(text, 2000);
	assert.ok(!out.includes("hunter"));
	assert.ok(out.length <= 2001);
	assert.ok(safeText("😀".repeat(5000), 7).isWellFormed());
	assert.ok(safeText("a".repeat(1_000_000)).length <= 2001, "huge input stays bounded");
});

test("redact masks double-quoted secrets inside JSON-stringified tool args", () => {
	const cases: unknown[] = [
		{ command: 'echo {"password":"hunter2hunter2"} > cfg.json' },
		{ nested: { body: JSON.stringify({ api_key: "abcd-1234-efgh-5678", token: "zzzzyyyyxxxx1111" }) } },
		['curl -d "secret=topsecretvalue99"'],
	];
	for (const value of cases) {
		const out = safeText(value, 2000);
		assert.match(out, /\[REDACTED\]/, out);
		for (const needle of ["hunter2hunter2", "abcd-1234-efgh-5678", "zzzzyyyyxxxx1111", "topsecretvalue99"]) assert.ok(!out.includes(needle), `${needle} leaks: ${out}`);
	}
	assert.equal(safeText({ a: 1, b: ["x", true] }), '{"a":1,"b":["x",true]}', "ordinary structures are unchanged");
	const circular: Record<string, unknown> = {};
	circular.self = circular;
	assert.equal(safeText(circular), "");
});

test("redact does not mask ordinary prose after basic or bearer, but still masks credential-shaped tokens", () => {
	for (const text of ["a basic implementation of the parser", "Basic authentication is weak", "the bearer certificates were renewed", "Bearer token rotation", "Basic configuration"]) {
		assert.equal(redact(text), text);
	}
	for (const text of ["Authorization: Basic dXNlcjpwYXNzd29yZA==", "Bearer eyJhbGciOiJIUzI1NiJ9", "bearer abcDEF1234567890xyz", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ"]) {
		const out = redact(text);
		assert.match(out, /\[REDACTED\]/, text);
		assert.ok(!/dXNlcjpwYXNzd29yZA|eyJhbGci|abcDEF1234|QWxhZGRpbjpv/.test(out), out);
	}
});

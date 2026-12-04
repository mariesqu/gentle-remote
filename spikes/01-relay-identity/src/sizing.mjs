// Spike 6 sizing: real buildDesktopFeedSnapshot from the pinned Gentle Shell (d351ebc), typical vs cap-saturated input.
// Synthetic inputs only: no real session data is read.
const lib = await import(new URL('../../.upstream/gentle-shell/lib/desktop-feed.ts', import.meta.url).href)
const { buildDesktopFeedSnapshot: build, DESKTOP_FEED_LIMITS: L } = lib
const S = (n, c = 'x') => c.repeat(n)
const base = (over = {}) => ({
  now: Date.now(),
  identity: { sessionId: '0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', sessionFile: '/Users/someone/.pi/agent/sessions/--Users-someone-project--/2026-12-01T10-00-00-000Z_0198a1b2.jsonl', sessionName: 'Fix login flow', cwd: '/Users/someone/project', realCwd: '/Users/someone/project', pid: 1234, ppid: 1, ancestors: [1, 2, 3], mode: 'interactive', agentDir: '/Users/someone/.pi/agent', env: {} },
  branch: 'feature/login', model: { id: 'claude-opus-5-5', provider: 'anthropic', reasoning: true }, thinkingLevel: 'high', subscription: true,
  profile: { name: 'default', tier: 'standard' }, context: { percent: 41.2, tokens: 82000, contextWindow: 200000 },
  usage: undefined, permission: { mode: 'normal', defaultMode: 'normal' },
  todo: { tasks: [], nextId: 1, updatedTurn: null },
  changes: { model: { files: [], added: 0, deleted: 0 }, worktrees: [] },
  agents: [], jobs: [], review: undefined,
  stats: { cost: 3.2, input: 1e6, output: 1e5, cacheRead: 5e6, cacheWrite: 1e5, turns: 120, toolCalls: 400, toolErrors: 3, spanMs: 3.6e6, cacheHitRate: 0.8, models: [{ model: 'claude-opus-5-5', turns: 120, tokens: 1e6, cost: 3.2 }] },
  activity: { working: true, blocked: 0, blockedLabel: undefined, streaming: true, phase: undefined },
  pendingQuestion: undefined, commands: [],
  ...over
})
const cmds = (n, d) => Array.from({ length: n }, (_, i) => ({ name: `cmd-${i}-${S(10)}`, description: S(d), source: i % 3 ? 'skill' : 'extension' }))
const typical = base({
  todo: { tasks: Array.from({ length: 12 }, (_, i) => ({ id: i, title: 'Implement step ' + i + ' of the plan', status: 'pending', note: i % 3 ? undefined : 'short note' })), nextId: 13, updatedTurn: 3 },
  changes: { model: { files: Array.from({ length: 25 }, (_, i) => ({ path: `src/module${i}/component-${i}.tsx`, added: 10, deleted: 3, status: 'modified' })), added: 250, deleted: 75 }, worktrees: [{ root: '/Users/someone/project', branch: 'feature/login', model: { files: new Array(25) } }] },
  agents: Array.from({ length: 4 }, (_, i) => ({ id: 'a' + i, agent: 'sdd-apply', status: 'running', model: 'claude-sonnet-5-5', thinking: 'medium', lastStep: 'running', usage: { total: 50000, cost: 0.4 } })),
  jobs: Array.from({ length: 5 }, (_, i) => ({ id: 'j' + i, label: 'pnpm test --filter pkg' + i, status: i ? 'done' : 'running', startedAt: Date.now() - 1e5, endedAt: i ? Date.now() : undefined, exitCode: i ? 0 : undefined })),
  commands: cmds(60, 80)
})
const max = base({
  identity: { ...base().identity, sessionFile: S(4096), cwd: S(4096), realCwd: S(4096), sessionName: S(500), ancestors: Array.from({ length: 8 }, (_, i) => i + 1) },
  usage: { provider: S(500), status: 'ok', plan: S(500), fetchedAt: 1, limits: Array.from({ length: L.usageLimits }, () => ({ name: S(500), limitReached: false, windows: Array.from({ length: L.usageWindows }, () => ({ label: S(500), usedPercent: 1, windowSeconds: 1, resetAt: 1 })) })) },
  usageProviders: Array.from({ length: L.usageProviders }, () => ({ provider: S(500), status: 'ok', plan: S(500), fetchedAt: 1, limits: Array.from({ length: L.usageLimits }, () => ({ name: S(500), limitReached: false, windows: Array.from({ length: L.usageWindows }, () => ({ label: S(500), usedPercent: 1, windowSeconds: 1, resetAt: 1 })) })) })),
  todo: { tasks: Array.from({ length: L.todo }, (_, i) => ({ id: i, title: S(500), status: 'pending', note: S(500) })), nextId: 101, updatedTurn: 3 },
  changes: { model: { files: Array.from({ length: L.changes }, () => ({ path: S(1000), added: 1, deleted: 1, status: 'modified' })), added: 1, deleted: 1 }, worktrees: Array.from({ length: L.worktrees }, () => ({ root: S(1000), branch: S(500), model: { files: [] } })) },
  agents: Array.from({ length: L.agents }, () => ({ id: S(500), agent: S(500), status: 'running', model: S(500), thinking: S(500), lastStep: 'running', usage: { total: 1, cost: 1 } })),
  jobs: Array.from({ length: L.jobs }, (_, i) => ({ id: S(500), label: S(500), status: i % 2 ? 'running' : 'done', startedAt: 1, endedAt: 2, exitCode: 0 })),
  pendingQuestion: { kind: 'questionnaire', tool: 'ask_user_question', toolCallId: S(100), question: S(2000), header: S(500), options: Array.from({ length: 10 }, () => ({ label: S(500), description: S(500) })), multi: false, custom: true, questions: Array.from({ length: 4 }, () => ({ question: S(2000), header: S(500), options: Array.from({ length: 10 }, () => ({ label: S(500), description: S(500) })), multi: false, custom: true })), promptKind: null, terminalOnly: false, openedAt: new Date().toISOString() },
  commands: cmds(300, 200)
})
const bytes = (o) => Buffer.byteLength(JSON.stringify(o))
const out = {}
for (const [name, input] of [['typical', typical], ['cap-saturated (no profiles)', max]]) {
  const snap = build(input)
  const sections = Object.fromEntries(Object.entries(snap).map(([k, v]) => [k, bytes(v)]).sort((a, b) => b[1] - a[1]).slice(0, 6))
  out[name] = { totalBytes: bytes(snap), KiB: +(bytes(snap) / 1024).toFixed(1), topSections: sections }
}
// Profiles section is not exercised (needs AgentModelConfig); bound it from the clip limits in lib/desktop-feed.ts profilesSection.
const roleMax = (128 + 500 + 500) + 60, profileMax = L.profileRoles * roleMax + 128 + 64 + 700 + 200
out['profiles upper bound (20 profiles x 40 roles, all strings at cap)'] = { bytes: L.profiles * profileMax, KiB: Math.round((L.profiles * profileMax) / 1024) }
out['profiles typical (3 profiles x 12 roles ~190 B/role)'] = { bytes: 3 * (12 * 190 + 300), KiB: +(3 * (12 * 190 + 300) / 1024).toFixed(1) }
console.log(JSON.stringify(out, null, 2))
// 500-message transcript estimate (assumptions, no real transcripts read). Message JSON bytes incl. tool calls/results.
const MiB = 1048576
const rows = [['lean (text-only, 1 KiB/msg)', 1024], ['typical agentic (4 KiB/msg avg incl. tool results)', 4096], ['heavy (16 KiB/msg: large file reads, diffs)', 16384], ['very heavy (64 KiB/msg: unbounded tool output)', 65536]]
for (const [label, per] of rows) {
  const raw = 500 * per
  const b64 = Math.ceil(raw * 4 / 3) // if ciphertext is base64-in-JSON (encoding unverified: spike 3)
  console.log(label.padEnd(54), `raw ${(raw / MiB).toFixed(2)} MiB`, `| x4/3 ${(b64 / MiB).toFixed(2)} MiB`, `| vs 1 MiB: ${raw > MiB ? 'OVER' : 'ok'} | vs 8 MiB frame: ${b64 > 8 * MiB ? 'OVER' : 'ok'}`)
}

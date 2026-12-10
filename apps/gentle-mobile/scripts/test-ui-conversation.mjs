import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { toItems, summarize, parseBlocks, parseInline, statePill, followOnScrollEvent, PREVIEW_LINES } = await import('../src/ui/conversation.ts')

let n = 0
const user = text => ({ id: n++, kind: 'user', text })
const asst = text => ({ id: n++, kind: 'assistant', text })
const tool = (name, args, status = 'done') => ({ id: n++, kind: 'tool', toolCallId: `t${n}`, name, args, status })

test('a prompt is a user item; consecutive assistant text merges into one bubble keeping the first id', () => {
  const a = user('fix it'), b = asst('Looking'), c = asst('at it'), d = asst('now')
  const items = toItems([a, b, c, d])
  assert.deepEqual(items.map(i => i.kind), ['user', 'assistant'])
  assert.equal(items[0].text, 'fix it')
  assert.equal(items[1].text, 'Looking\n\nat it\n\nnow')
  assert.equal(items[1].id, b.id)
})

test('assistant text separated by a tool or a prompt stays in separate bubbles', () => {
  const items = toItems([asst('a'), tool('read', '{"path":"/x"}'), asst('b'), user('q'), asst('c')])
  assert.deepEqual(items.map(i => i.kind), ['assistant', 'tool', 'assistant', 'user', 'assistant'])
})

test('tool summaries: path, command, other args, none', () => {
  assert.equal(summarize('read', '{"path":"/etc/hosts"}'), 'read /etc/hosts')
  assert.equal(summarize('Edit', '{"file_path":"/a/b.ts","old":"x"}'), 'Edit /a/b.ts')
  assert.equal(summarize('bash', '{"command":"ls -la"}'), 'bash: ls -la')
  assert.equal(summarize('grep', '{"pattern":"foo"}'), 'grep foo')
  assert.equal(summarize('weird', 'plain   text\nargs'), 'weird plain text args')
  assert.equal(summarize('noop', ''), 'noop')
  assert.equal(summarize('bash', '{"command":"a\\nb"}'), 'bash: a b')
})

test('a long summary is cut to one short line', () => {
  const s = summarize('bash', JSON.stringify({ command: 'x'.repeat(300) }))
  assert.ok(s.length <= 80 && s.endsWith('…'))
})

test('a tool card carries status, summary and a collapsed detail', () => {
  const [card] = toItems([tool('bash', '{"command":"ls"}', 'running')])
  assert.deepEqual([card.kind, card.status, card.summary, card.name], ['tool', 'running', 'bash: ls', 'bash'])
  assert.equal(card.detail, '{"command":"ls"}')
  for (const status of ['done', 'error']) assert.equal(toItems([tool('x', '', status)])[0].status, status)
  assert.equal(toItems([tool('x', '')])[0].detail, '')
})

test('other roles become a result item, notes stay notes, unknown kinds pass through as notes', () => {
  const items = toItems([
    { id: 1, kind: 'message', text: 'output' },
    { id: 2, kind: 'note', text: 'compacted' },
    { id: 3, kind: 'mystery', text: 'hmm' },
    { id: 4, kind: 'tool' },
    null,
  ])
  assert.deepEqual(items.map(i => i.kind), ['result', 'note', 'note', 'tool', 'note'])
  assert.equal(items[2].text, 'hmm')
  assert.equal(items[3].summary, 'tool')
})

test('empty input gives no items', () => assert.deepEqual(toItems([]), []))

test('blocks: fenced code is split from text, an open fence (streaming) runs to the end', () => {
  assert.deepEqual(parseBlocks('before\n```js\nlet a = 1\n```\nafter'), [
    { code: false, text: 'before' }, { code: true, text: 'let a = 1' }, { code: false, text: 'after' },
  ])
  assert.deepEqual(parseBlocks('x\n```\nopen'), [{ code: false, text: 'x' }, { code: true, text: 'open' }])
  assert.deepEqual(parseBlocks('plain'), [{ code: false, text: 'plain' }])
  assert.deepEqual(parseBlocks(''), [])
})

test('inline: code spans are split out, an unclosed backtick stays text', () => {
  assert.deepEqual(parseInline('run `ls` now'), [
    { code: false, text: 'run ' }, { code: true, text: 'ls' }, { code: false, text: ' now' },
  ])
  assert.deepEqual(parseInline('a ` b'), [{ code: false, text: 'a ` b' }])
  assert.deepEqual(parseInline('<b>x</b>'), [{ code: false, text: '<b>x</b>' }])
})

test('follow: an auto-scroll that is not at the bottom yet keeps following (new lines are still seen)', () => {
  const f = { following: true, seen: 3 }
  assert.deepEqual(followOnScrollEvent(f, { atBottom: false, byUser: false }, 9), f)
  assert.deepEqual(followOnScrollEvent(f, { atBottom: true, byUser: false }, 9), { following: true, seen: 9 })
})

test('follow: a user scroll up stops following; the seen counter freezes', () => {
  assert.deepEqual(followOnScrollEvent({ following: true, seen: 3 }, { atBottom: false, byUser: true }, 9), { following: false, seen: 3 })
  const paused = { following: false, seen: 3 }
  assert.deepEqual(followOnScrollEvent(paused, { atBottom: false, byUser: true }, 12), paused)
  assert.deepEqual(followOnScrollEvent(paused, { atBottom: false, byUser: false }, 12), paused)
})

test('follow: a user scroll back to the bottom resumes', () => {
  assert.deepEqual(followOnScrollEvent({ following: false, seen: 3 }, { atBottom: true, byUser: true }, 12), { following: true, seen: 12 })
})

test('a result longer than the preview is flagged long; a short one is not', () => {
  const many = Array.from({ length: PREVIEW_LINES + 1 }, (_, i) => `l${i}`).join('\n')
  const [a, b, c] = toItems([{ id: 1, kind: 'message', text: many }, { id: 2, kind: 'message', text: 'short' }, { id: 3, kind: 'message', text: 'x'.repeat(2000) }])
  assert.deepEqual([a.long, b.long, c.long], [true, false, true])
  assert.equal(PREVIEW_LINES, 6)
})

test('state pill: Needs you beats Working beats Open', () => {
  const base = { working: false, questionOpen: false, approvals: [] }
  assert.deepEqual(statePill(base), { text: 'Open', tone: 'ok' })
  assert.deepEqual(statePill({ ...base, working: true }), { text: 'Working…', tone: 'info' })
  assert.deepEqual(statePill({ ...base, working: true, questionOpen: true }), { text: 'Needs you', tone: 'warn' })
  assert.deepEqual(statePill({ ...base, approvals: [{}] }), { text: 'Needs you', tone: 'warn' })
})

import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { buildInbox, inboxSubtitle, needsYouCount, INBOX_EMPTY } = await import('../src/ui/inbox.ts')
const { BOTS, BOT_STATES, BOTS_BANNER, BOTS_NOTE, botsNeedingYou } = await import('../src/ui/bots-preview.ts')
const { initial, reduce, current } = await import('../src/ui/router.ts')

const NOW = 1_800_000_000_000
const session = (id, state, ago, over = {}) => ({
  id, title_or_folder: `title-${id}`, cwd_display: '~/projects/app', state,
  last_activity_ms: ago === null ? null : NOW - ago * 60_000, pending_approvals: state === 'waiting_approval' ? 1 : 0, ...over,
})
const mac = (conn, label, sessions) => ({ conn, label, sessions })

test('sessions of all Macs are grouped by state in the order needs you, working, open', () => {
  const inbox = buildInbox([
    mac('m1', 'MacBook Pro', [session('a', 'idle', 1), session('b', 'working', 2), session('c', 'waiting_approval', 3)]),
    mac('m2', 'Mac mini', [session('d', 'working', 4), session('e', 'unknown', 5)]),
  ], NOW)
  assert.deepEqual(inbox.groups.map(g => [g.key, g.title, g.count]), [
    ['needs_you', 'NEEDS YOU', 1], ['working', 'WORKING', 2], ['open', 'OPEN', 2],
  ])
  assert.deepEqual(inbox.groups.map(g => g.tone), ['warn', 'accent', 'idle'])
  assert.deepEqual(inbox.groups[0].entries.map(e => [e.id, e.conn, e.macLabel, e.status]), [['c', 'm1', 'MacBook Pro', 'Waiting for you']])
  assert.equal(inbox.groups[1].entries[0].status, 'Working…')
  assert.equal(inbox.groups[2].entries[0].status, 'Open · ready for a message')
  assert.equal(inbox.multiMac, true)
})

test('an empty group is left out and a single Mac needs no machine chip', () => {
  const inbox = buildInbox([mac('m1', 'MacBook Pro', [session('a', 'idle', 1)])], NOW)
  assert.deepEqual(inbox.groups.map(g => g.key), ['open'])
  assert.equal(inbox.multiMac, false)
})

test('within a group the newest activity comes first; no activity last; ties keep a stable order', () => {
  const inbox = buildInbox([
    mac('m1', 'A', [session('old', 'working', 30), session('none', 'working', null), session('new', 'working', 1)]),
    mac('m2', 'B', [session('mid', 'working', 10), session('tie', 'working', 10)]),
  ], NOW)
  assert.deepEqual(inbox.groups[0].entries.map(e => e.id), ['new', 'mid', 'tie', 'old', 'none'])
  assert.equal(inbox.groups[0].entries[0].activity, '1 min ago')
  assert.equal(inbox.groups[0].entries[3].activity, '30 min ago')
  assert.equal(inbox.groups[0].entries[4].activity, null)
})

test('an entry keeps title (id fallback), folder and pending count', () => {
  const [entry] = buildInbox([mac('m1', 'A', [session('abcdef0123456789', 'waiting_approval', 1, { title_or_folder: null, cwd_display: null, pending_approvals: 2 })])], NOW).groups[0].entries
  assert.deepEqual([entry.title, entry.folder, entry.pending], ['abcdef01', null, 2])
})

test('subtitle: counts of needs you and working, or the quiet wording', () => {
  assert.equal(inboxSubtitle(1, 2), '1 needs you · 2 working')
  assert.equal(inboxSubtitle(3, 0), '3 need you')
  assert.equal(inboxSubtitle(0, 2), 'Nothing needs you · 2 working')
  assert.equal(inboxSubtitle(0, 0), 'Nothing needs you')
  const inbox = buildInbox([mac('m1', 'A', [session('a', 'waiting_approval', 1), session('b', 'working', 1), session('c', 'working', 2)])], NOW)
  assert.equal(inbox.subtitle, '1 needs you · 2 working')
})

test('the empty state says nothing needs you, with a line of explanation', () => {
  const inbox = buildInbox([mac('m1', 'A', [])], NOW)
  assert.equal(inbox.groups.length, 0)
  assert.equal(inbox.total, 0)
  assert.equal(INBOX_EMPTY.title, 'Nothing needs you')
  assert.ok(INBOX_EMPTY.body.length > 10)
  assert.equal(buildInbox([], NOW).total, 0)
})

test('the tab badge counts sessions that need you across Macs', () => {
  assert.equal(needsYouCount([]), 0)
  assert.equal(needsYouCount([
    mac('m1', 'A', [session('a', 'waiting_approval', 1), session('b', 'working', 1)]),
    mac('m2', 'B', [session('c', 'waiting_approval', 1), session('d', 'waiting_approval', 2)]),
  ]), 3)
  assert.equal(needsYouCount([mac('m1', 'A', [session('a', 'idle', 1)])]), 0)
})

test('bots preview data: 3 or 4 bots, each with a name, assignment, state and machine; no bot id repeats', () => {
  assert.ok(BOTS.length >= 3 && BOTS.length <= 4)
  assert.equal(new Set(BOTS.map(b => b.id)).size, BOTS.length)
  for (const b of BOTS) {
    for (const key of ['id', 'name', 'assignment', 'machine']) assert.ok(typeof b[key] === 'string' && b[key].length > 0, key)
    assert.ok(b.state in BOT_STATES)
  }
  assert.deepEqual(Object.keys(BOT_STATES).sort(), ['needs_you', 'rest', 'scheduled', 'working'])
  for (const s of Object.values(BOT_STATES)) assert.ok(s.label.length > 0)
  assert.deepEqual(BOTS.map(b => b.state).sort(), ['needs_you', 'rest', 'scheduled', 'working'])
  assert.equal(BOTS.find(b => b.name === 'Release notes').assignment, 'Scheduled weekdays 09:00')
  assert.equal(BOTS_BANNER, "Bots run on your Mac. This is a preview of how they'll look here.")
  assert.equal(BOTS_NOTE, 'Preview: bots are coming soon')
  assert.equal(botsNeedingYou(), 1)
})

test('router: the tab action shows Bots on top of Inbox, and Inbox resets; back from Bots returns to Inbox', () => {
  const bots = reduce(initial, { type: 'tab', tab: 'bots' })
  assert.deepEqual(bots.map(r => r.name), ['home', 'bots'])
  assert.equal(reduce(bots, { type: 'tab', tab: 'bots' }), bots)
  assert.deepEqual(reduce(bots, { type: 'pop' }), initial)
  assert.deepEqual(reduce(bots, { type: 'tab', tab: 'home' }), initial)
  assert.equal(current(reduce(initial, { type: 'tab', tab: 'home' })).name, 'home')
})

test('isTabRoute: Inbox and Bots are tab screens; sessions, pairing and debug are not', async () => {
  const { isTabRoute } = await import('../src/ui/router.ts')
  assert.equal(isTabRoute({ name: 'home' }), true)
  assert.equal(isTabRoute({ name: 'bots' }), true)
  for (const route of [{ name: 'session', conn: 'c', sessionId: 's' }, { name: 'pair' }, { name: 'debug' }]) assert.equal(isTabRoute(route), false)
})

test('the session list keeps refreshing across Inbox, Bots, and stops on a non-tab screen', async () => {
  const { isTabRoute } = await import('../src/ui/router.ts')
  const { createHomeRefresh } = await import('../src/ui/home-refresh.ts')
  const intervals = []
  const refresh = createHomeRefresh({
    targets: () => [], setEvery: (fn) => { const h = { live: true }; intervals.push(h); return h }, clearEvery: h => { h.live = false },
  })
  const show = route => refresh.setVisible(isTabRoute(route))
  show({ name: 'home' })
  show({ name: 'bots' })
  assert.equal(intervals.length, 1)
  assert.equal(intervals[0].live, true)
  show({ name: 'session', conn: 'c', sessionId: 's' })
  assert.equal(intervals[0].live, false)
})

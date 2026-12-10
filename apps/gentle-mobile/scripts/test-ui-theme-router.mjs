import assert from 'node:assert/strict'
import { test } from 'node:test'
import './mobile-test-hooks.mjs'

const { light, dark, paletteFor, toneColors, contrast, MIN_TARGET } = await import('../src/ui/theme.ts')
const { initial, reduce, canGoBack, current, dropMissing } = await import('../src/ui/router.ts')
const { bottomInset, BASE_BOTTOM, NAV_BAR_CLEARANCE } = await import('../src/ui/theme.ts')
const { createBackStack } = await import('../src/ui/back.ts')

test('back stack: nothing registered does not handle; the newest interceptor is asked first and a handled press stops there', () => {
  const back = createBackStack()
  assert.equal(back.handle(), false)
  const calls = []
  const offOld = back.push(() => { calls.push('old'); return true })
  const offNew = back.push(() => { calls.push('new'); return true })
  assert.equal(back.handle(), true)
  assert.deepEqual(calls, ['new'])
  offNew()
  assert.equal(back.handle(), true)
  assert.deepEqual(calls, ['new', 'old'])
  offOld()
  assert.equal(back.handle(), false)
})

test('back stack: an interceptor that declines passes the press on; removing twice is harmless; order is by registration, not by renewal', () => {
  const back = createBackStack()
  const calls = []
  const offA = back.push(() => { calls.push('a'); return true })
  const offB = back.push(() => { calls.push('b'); return false })
  assert.equal(back.handle(), true)
  assert.deepEqual(calls, ['b', 'a'])
  offB(); offB()
  assert.equal(back.handle(), true)
  offA()
  assert.equal(back.handle(), false)
})

test('bottom inset: clears the navigation bar when the window is drawn under it, else the plain margin', () => {
  // Edge to edge: the window is as tall as the screen, so the bar is under the content.
  assert.equal(bottomInset(2400, 2400), NAV_BAR_CLEARANCE)
  assert.equal(bottomInset(2400, 2399), NAV_BAR_CLEARANCE)
  // The window already stops above the bar (a 3-button bar is 48 dp, a gesture bar about 24): no extra clearance.
  assert.equal(bottomInset(2400, 2352), BASE_BOTTOM)
  assert.equal(bottomInset(2400, 2376), BASE_BOTTOM)
  assert.ok(NAV_BAR_CLEARANCE >= 48 && BASE_BOTTOM >= 24)
})

test('both palettes define the same tokens, as 6-digit colours (line and scrim carry alpha)', () => {
  assert.deepEqual(Object.keys(light).sort(), Object.keys(dark).sort())
  for (const palette of [light, dark]) {
    for (const [name, value] of Object.entries(palette)) assert.match(value, /^#[0-9a-f]{6}([0-9a-f]{2})?$/, name)
  }
  assert.equal(light.accent, '#a62c75')
  assert.equal(dark.accent, '#f095c8')
  assert.equal(light.bg, '#fff8fb')
  assert.equal(dark.bg, '#060407')
})

test('the palette follows the phone: dark is dark, anything else is light', () => {
  assert.equal(paletteFor('dark'), dark)
  assert.equal(paletteFor('light'), light)
  assert.equal(paletteFor(null), light)
  assert.equal(paletteFor(undefined), light)
})

test('text pairs keep 4.5:1 contrast in both themes', () => {
  for (const [name, p] of [['light', light], ['dark', dark]]) {
    assert.ok(contrast(p.fg, p.bg) >= 4.5, `${name} fg/bg`)
    assert.ok(contrast(p.muted, p.bg) >= 4.5, `${name} muted/bg`)
    assert.ok(contrast(p.muted, p.surf) >= 4.5, `${name} muted/surf`)
    assert.ok(contrast(p.on, p.accent) >= 4.5, `${name} on/accent`)
    assert.ok(contrast(p.accent, p.bg) >= 4.5, `${name} accent/bg`)
    for (const tone of ['ok', 'info', 'warn', 'err', 'idle']) {
      const { fg, bg } = toneColors(p, tone)
      assert.ok(contrast(fg, bg) >= 4.5, `${name} ${tone}`)
    }
  }
  assert.equal(contrast('#000000', '#ffffff'), 21)
  assert.equal(MIN_TARGET, 44)
})

const S1 = { name: 'session', conn: 'c1', sessionId: 'a' }
const S2 = { name: 'session', conn: 'c1', sessionId: 'b' }

test('the stack starts on home; push adds, an identical top is not pushed twice, pop never empties it', () => {
  assert.deepEqual(initial, [{ name: 'home' }])
  let stack = reduce(initial, { type: 'push', route: S1 })
  assert.deepEqual(stack, [{ name: 'home' }, S1])
  assert.equal(reduce(stack, { type: 'push', route: { ...S1 } }), stack)
  stack = reduce(stack, { type: 'push', route: S2 })
  assert.equal(current(stack), S2)
  assert.equal(canGoBack(stack), true)
  stack = reduce(stack, { type: 'pop' })
  assert.equal(current(stack), S1)
  stack = reduce(reduce(stack, { type: 'pop' }), { type: 'pop' })
  assert.deepEqual(stack, [{ name: 'home' }])
  assert.equal(canGoBack(stack), false)
  assert.equal(reduce(initial, { type: 'pop' }), initial)
})

test('reset goes back to home', () => {
  const stack = reduce(reduce(initial, { type: 'push', route: { name: 'debug' } }), { type: 'push', route: S1 })
  assert.deepEqual(reduce(stack, { type: 'reset' }), initial)
})

test('a session route whose Mac is gone is dropped; other routes stay', () => {
  const stack = [{ name: 'home' }, { name: 'debug' }, S1, { name: 'session', conn: 'c2', sessionId: 'z' }]
  assert.deepEqual(dropMissing(stack, new Set(['c2'])), [{ name: 'home' }, { name: 'debug' }, { name: 'session', conn: 'c2', sessionId: 'z' }])
  assert.equal(dropMissing(stack, new Set(['c1', 'c2'])), stack)
})

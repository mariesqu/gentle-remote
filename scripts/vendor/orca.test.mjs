import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const source = 'mobile/src/example.ts'
const bytes = Buffer.from('export const example = 1\r\n')
const license = 'Fixture MIT notice\n'
const hash = (data) => createHash('sha256').update(data).digest('hex')

function fixture(t, includeSource = true) {
  const root = fs.mkdtempSync(join(tmpdir(), 'orca-vendor-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const checkout = join(root, 'upstream')
  const repo = join(root, 'gentle')
  const script = join(repo, 'scripts/vendor/orca.mjs')
  const inventory = join(repo, 'docs/adr/0021-orca-closure-inventory.txt')
  const write = (path, data) => {
    fs.mkdirSync(join(path, '..'), { recursive: true })
    fs.writeFileSync(path, data)
  }
  const git = (...args) => {
    const r = spawnSync('git', ['-C', checkout, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  write(join(checkout, 'LICENSE'), license)
  if (includeSource) write(join(checkout, source), bytes)
  git('init', '--quiet')
  git('-c', 'core.autocrlf=false', 'add', '.')
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Fixture')
  git('remote', 'add', 'origin', 'https://github.com/owner/repo.git')
  const sha = git('rev-parse', 'HEAD')
  write(inventory, `# ADR-0021 Orca source inventory at ${sha}\n1 R ${source}\n`)
  write(script, fs.readFileSync(new URL('./orca.mjs', import.meta.url)))
  const vendor = join(repo, 'vendor')
  const target = join(vendor, 'orca', sha)
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { cwd: root, encoding: 'utf8' })
  return { checkout, vendor, target, sha, run, write, git }
}

function state(path) {
  if (!fs.existsSync(path)) return null
  if (!fs.statSync(path).isDirectory()) return fs.readFileSync(path)
  return fs.readdirSync(path).filter((name) => name !== '.git').sort()
    .map((name) => [name, state(join(path, name))])
}

function pass(result) {
  assert.equal(result.status, 0, result.stderr)
  assert.equal(result.stdout, '')
  assert.equal(result.stderr, '')
}

function refuse(f, message, ...args) {
  const before = state(f.vendor)
  const checkoutBefore = state(f.checkout)
  const gitBefore = f.git('status', '--porcelain', '--untracked-files=all')
  const result = f.run(...args)
  assert.equal(result.status, 1, result.stderr)
  assert.equal(result.stdout, '')
  assert.equal(result.stderr, `orca vendor: ${message}\n`)
  assert.deepEqual(state(f.vendor), before)
  assert.deepEqual(state(f.checkout), checkoutBefore)
  assert.equal(f.git('status', '--porcelain', '--untracked-files=all'), gitBefore)
}

test('copies pinned blobs and licence, re-runs identically, and verifies without checkout', (t) => {
  const f = fixture(t)
  pass(f.run('vendor', f.checkout, f.sha))
  assert.deepEqual(state(join(f.target, source)), bytes)
  assert.equal(fs.readFileSync(join(f.target, 'LICENSE'), 'utf8'), license)
  const provenance = fs.readFileSync(join(f.target, 'PROVENANCE.md'), 'utf8')
  assert.match(provenance, /unmodified/)
  assert.ok(provenance.includes(f.sha))
  assert.match(provenance, /^- Upstream: https:\/\/github\.com\/owner\/repo$/m)
  assert.ok(provenance.includes(f.git('log', '-1', '--format=%cs')))
  assert.ok(provenance.includes(`node scripts/vendor/orca.mjs vendor <orca-checkout> ${f.sha}`))
  const manifest = `${hash(license)}  LICENSE\n${hash(provenance)}  PROVENANCE.md\n${hash(bytes)}  ${source}\n`
  assert.equal(fs.readFileSync(join(f.target, 'MANIFEST.sha256'), 'utf8'), manifest)
  const before = state(f.vendor)
  pass(f.run('vendor', f.checkout, f.sha))
  assert.deepEqual(state(f.vendor), before)
  fs.renameSync(f.checkout, `${f.checkout}-unavailable`)
  pass(f.run('verify'))
  assert.deepEqual(state(f.vendor), before)
})

test('re-vendors identical bytes across equivalent HTTPS and SSH remotes', (t) => {
  const f = fixture(t)
  pass(f.run('vendor', f.checkout, f.sha))
  const before = state(f.vendor)
  for (const remote of ['git@github.com:owner/repo.git', 'ssh://git@github.com/owner/repo.git/', 'https://github.com/owner/repo/']) {
    f.git('remote', 'set-url', 'origin', remote)
    pass(f.run('vendor', f.checkout, f.sha))
    assert.deepEqual(state(f.vendor), before)
  }
})

test('omits credentials from HTTPS provenance', (t) => {
  const f = fixture(t)
  f.git('remote', 'set-url', 'origin', 'https://user:token@github.com/owner/repo.git')
  pass(f.run('vendor', f.checkout, f.sha))
  const provenance = fs.readFileSync(join(f.target, 'PROVENANCE.md'), 'utf8')
  assert.match(provenance, /^- Upstream: https:\/\/github\.com\/owner\/repo$/m)
  assert.doesNotMatch(provenance, /user:token|token@/)
})

test('rejects an unparseable remote before writing without echoing it', (t) => {
  const f = fixture(t)
  f.git('remote', 'set-url', 'origin', './not-a-public-remote')
  refuse(f, 'cannot canonicalize origin URL', 'vendor', f.checkout, f.sha)
})

function replaceProvenance(f, edit) {
  const path = join(f.target, 'PROVENANCE.md')
  const old = fs.readFileSync(path, 'utf8')
  const updated = edit(old)
  f.write(path, updated)
  const manifest = join(f.target, 'MANIFEST.sha256')
  f.write(manifest, fs.readFileSync(manifest, 'utf8').replace(`${hash(old)}  PROVENANCE.md`, `${hash(updated)}  PROVENANCE.md`))
}

test('regenerates only legacy provenance and its manifest hash', (t) => {
  const f = fixture(t)
  pass(f.run('vendor', f.checkout, f.sha))
  const canonical = state(f.vendor)
  replaceProvenance(f, (p) => p.replace(/^- Upstream: .*$/m, '- Upstream: ssh://github.com/owner/repo.git'))
  assert.notDeepEqual(state(f.vendor), canonical)
  pass(f.run('vendor', f.checkout, f.sha))
  assert.deepEqual(state(f.vendor), canonical)
  pass(f.run('verify'))
})

test('rejects non-URL provenance drift even if the manifest matches it', (t) => {
  const f = fixture(t)
  pass(f.run('vendor', f.checkout, f.sha))
  replaceProvenance(f, (p) => p.replace('unmodified', 'modified'))
  refuse(f, 'snapshot differs from generated bytes: MANIFEST.sha256', 'vendor', f.checkout, f.sha)
})

test('rejects a mismatched checkout HEAD before writing', (t) => {
  const f = fixture(t)
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '--quiet', '--allow-empty', '-m', 'Different HEAD')
  refuse(f, `checkout HEAD does not match ${f.sha}`, 'vendor', f.checkout, f.sha)
})

test('rejects a dirty checkout before writing', (t) => {
  const f = fixture(t)
  f.write(join(f.checkout, 'untracked.txt'), 'dirty')
  refuse(f, 'checkout is dirty', 'vendor', f.checkout, f.sha)
})

test('rejects a missing inventory blob before writing', (t) => {
  const f = fixture(t, false)
  refuse(f, `missing or non-regular Git blob: ${source}`, 'vendor', f.checkout, f.sha)
})

for (const [name, mutate, message] of [
  ['modified file', (f) => f.write(join(f.target, source), 'drift'), `modified file: ${source}`],
  ['extra file', (f) => f.write(join(f.target, 'extra.txt'), 'extra'), 'unexpected file: extra.txt'],
  ['missing source', (f) => fs.unlinkSync(join(f.target, source)), `missing file: ${source}`],
  ['missing licence', (f) => fs.unlinkSync(join(f.target, 'LICENSE')), 'missing file: LICENSE'],
]) {
  test(`verify and re-vendor reject ${name} without changing the snapshot`, (t) => {
    const f = fixture(t)
    pass(f.run('vendor', f.checkout, f.sha))
    mutate(f)
    refuse(f, message, 'verify')
    refuse(f, message, 'vendor', f.checkout, f.sha)
  })
}

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../../', import.meta.url))
const manifestName = 'MANIFEST.sha256'
const provenanceName = 'PROVENANCE.md'
const shaPattern = /^[0-9a-f]{40}$/
const digest = (data) => createHash('sha256').update(data).digest('hex')

function requireThat(condition, message) {
  if (!condition) throw new Error(message)
}

function inventory() {
  const [header, ...rows] = readFileSync(join(root, 'docs/adr/0021-orca-closure-inventory.txt'), 'utf8').split(/\r?\n/)
  const pin = /^# ADR-0021 Orca source inventory at ([0-9a-f]{40})$/.exec(header)?.[1]
  requireThat(pin, 'invalid inventory pin')
  const paths = new Set(['LICENSE', provenanceName, manifestName])
  for (const row of rows) {
    if (!row || row.startsWith('#')) continue
    const path = /^\d+ [RT] ([\w.@+/-]+)$/.exec(row)?.[1]
    requireThat(path && path.split('/').every((part) => part && !part.startsWith('.')), 'invalid inventory path')
    requireThat(!paths.has(path), `duplicate inventory path: ${path}`)
    paths.add(path)
  }
  requireThat(paths.size > 3, 'empty source inventory')
  return { pin, paths: [...paths].sort() }
}

function directory(path) {
  const stat = lstatSync(path, { throwIfNoEntry: false })
  requireThat(!stat || stat.isDirectory(), `not a directory: ${path}`)
  return Boolean(stat)
}

function readSnapshot(target, paths) {
  const allowed = new Set(paths)
  const dirs = new Set()
  for (const path of paths) {
    for (let parent = dirname(path); parent !== '.'; parent = dirname(parent)) dirs.add(parent)
  }
  const found = new Map()
  function walk(prefix) {
    for (const name of readdirSync(join(target, prefix)).sort()) {
      const path = prefix + name
      const stat = lstatSync(join(target, path))
      if (stat.isDirectory()) {
        requireThat(dirs.has(path), `unexpected directory: ${path}`)
        walk(`${path}/`)
      } else {
        requireThat(stat.isFile() && allowed.has(path), `unexpected file: ${path}`)
        found.set(path, readFileSync(join(target, path)))
      }
    }
  }
  walk('')
  for (const path of paths) requireThat(found.has(path), `missing file: ${path}`)
  return found
}

function manifest(files, paths) {
  return Buffer.from(paths.filter((path) => path !== manifestName)
    .map((path) => `${digest(files.get(path))}  ${path}\n`).join(''))
}

function verify(target, paths) {
  const files = readSnapshot(target, paths)
  const lines = files.get(manifestName).toString('utf8').split('\n')
  const hashed = paths.filter((path) => path !== manifestName)
  requireThat(lines.length === hashed.length + 1 && lines.pop() === '', 'invalid manifest length or terminator')
  for (const [index, path] of hashed.entries()) {
    const match = /^([0-9a-f]{64})  (.+)$/.exec(lines[index])
    requireThat(match?.[2] === path, `invalid manifest entry: ${path}`)
    requireThat(digest(files.get(path)) === match[1], `modified file: ${path}`)
  }
  return files
}

function canonicalUrl(remote) {
  let parsed
  try {
    parsed = new URL(remote.replace(/^git@([\w.-]+):/, 'ssh://git@$1/'))
  } catch {
    return null
  }
  const path = parsed.pathname.replace(/\/+$/, '').replace(/\.git$/, '')
  if (!['https:', 'http:', 'ssh:', 'git:'].includes(parsed.protocol) ||
      !/^[\w.-]+$/.test(parsed.hostname) || !/^\/(?:[\w.+-]+\/)+[\w.+-]+$/.test(path)) return null
  // Do not include userinfo, query strings or fragments in generated files or diagnostics.
  return `https://${parsed.host.toLowerCase()}${path}`
}

function upstreamFiles(checkout, sha, paths) {
  const git = (args, input) => execFileSync('git', ['-c', 'core.fsmonitor=false', ...args], {
    cwd: checkout, input, stdio: ['pipe', 'pipe', 'ignore'], maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1', GIT_NO_LAZY_FETCH: '1' }
  })
  const line = (...args) => git(args).toString('utf8').trim()
  requireThat(realpathSync(line('rev-parse', '--show-toplevel')) === checkout, 'expected the Orca checkout root')
  requireThat(line('rev-parse', 'HEAD') === sha, `checkout HEAD does not match ${sha}`)
  requireThat(!line('status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none'), 'checkout is dirty')

  // Read immutable regular-file blobs, not filtered working files or archive substitutions.
  const sources = paths.filter((path) => path !== manifestName && path !== provenanceName)
  const entries = git(['ls-tree', '-rz', sha, '--', ...sources]).toString('utf8').split('\0')
  const ids = new Map()
  for (const entry of entries) {
    const match = /^100(?:644|755) blob ([0-9a-f]{40})\t(.+)$/.exec(entry)
    if (match) ids.set(match[2], match[1])
  }
  for (const path of sources) requireThat(ids.has(path), `missing or non-regular Git blob: ${path}`)
  const raw = git(['cat-file', '--batch'], sources.map((path) => `${ids.get(path)}\n`).join(''))
  const files = new Map()
  let offset = 0
  for (const path of sources) {
    const newline = raw.indexOf(10, offset)
    const match = /^([0-9a-f]{40}) blob (\d+)$/.exec(raw.toString('ascii', offset, newline))
    requireThat(match?.[1] === ids.get(path), `invalid Git blob response: ${path}`)
    const end = newline + 1 + Number(match[2])
    requireThat(raw[end] === 10, `truncated Git blob: ${path}`)
    files.set(path, raw.subarray(newline + 1, end))
    offset = end + 1
  }
  requireThat(offset === raw.length, 'unexpected Git blob data')

  let url = 'unknown'
  try {
    url = canonicalUrl(line('remote', 'get-url', 'origin'))
  } catch (error) {
    if (error.status !== 2) throw error // Origin not configured.
  }
  requireThat(url, 'cannot canonicalize origin URL')
  files.set(provenanceName, Buffer.from([
    '# Orca snapshot', '', `- Upstream: ${url}`, `- Commit: ${sha}`,
    `- Upstream commit date: ${line('show', '-s', '--format=%cs', sha)}`,
    `- Command: \`node scripts/vendor/orca.mjs vendor <orca-checkout> ${sha}\``,
    '- Source and MIT licence: unmodified.', ''
  ].join('\n')))
  files.set(manifestName, manifest(files, paths))
  return files
}

function main(args) {
  const [mode, checkout, sha] = args
  if (mode === '--help' && args.length === 1) {
    console.log('Usage: node scripts/vendor/orca.mjs vendor <orca-checkout> <full-sha> | verify')
    return
  }
  requireThat((mode === 'vendor' && args.length === 3 && shaPattern.test(sha)) ||
    (mode === 'verify' && args.length === 1), 'expected vendor <orca-checkout> <full-sha> or verify')
  const { pin, paths } = inventory()
  if (mode === 'vendor') requireThat(sha === pin, `expected inventory SHA ${pin}`)
  const vendor = join(root, 'vendor')
  const orca = join(vendor, 'orca')
  const target = join(orca, pin)
  const exists = directory(vendor) && directory(orca) && directory(target)
  if (mode === 'verify') {
    requireThat(exists, `missing snapshot: ${pin}`)
    verify(target, paths)
    return
  }

  const files = upstreamFiles(realpathSync(checkout), pin, paths)
  if (exists) {
    const existing = verify(target, paths)
    // Allow only the legacy URL spelling to change, after verifying all stored hashes.
    const oldProvenance = existing.get(provenanceName)
    const newProvenance = files.get(provenanceName)
    const normalized = oldProvenance.toString('utf8').replace(/^- Upstream: (.+)$/m, (line, url) => {
      const canonical = canonicalUrl(url)
      return canonical ? `- Upstream: ${canonical}` : line
    })
    const refresh = !oldProvenance.equals(newProvenance) && Buffer.from(normalized).equals(newProvenance) &&
      existing.get(manifestName).equals(manifest(existing, paths))
    const generated = [provenanceName, manifestName]
    for (const path of paths) {
      if (refresh && generated.includes(path)) continue
      requireThat(files.get(path).equals(existing.get(path)), `snapshot differs from generated bytes: ${path}`)
    }
    if (refresh) {
      for (const path of generated) writeFileSync(join(target, path), files.get(path))
    }
    return
  }
  mkdirSync(orca, { recursive: true })
  mkdirSync(target)
  for (const path of paths) {
    const output = join(target, path)
    mkdirSync(dirname(output), { recursive: true })
    writeFileSync(output, files.get(path), { flag: 'wx' })
  }
}

try {
  main(process.argv.slice(2))
} catch (error) {
  console.error(`orca vendor: ${error.message}`)
  process.exitCode = 1
}

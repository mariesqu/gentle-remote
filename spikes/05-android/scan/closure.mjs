// Transitive import closure of Orca mobile roots. Usage: node closure.mjs <orcaRoot> <rootsFile-or-comma-list>
// Reports per root: file count, any file under src/main (or other non-shared host dirs), and external packages.
import fs from 'node:fs'
import path from 'node:path'

const orca = path.resolve(process.argv[2])
const roots = process.argv[3].split(',').map((r) => path.resolve(orca, r))
const mobileSrc = path.join(orca, 'mobile/src')
const EXT = ['.ts', '.tsx', '.js', '.mjs', '/index.ts', '/index.tsx', '/index.js']
const re = /(?:import|export)\s[^'"`;]*?from\s*['"]([^'"]+)['"]|import\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)/g

function resolveFile(base) {
  if (fs.existsSync(base) && fs.statSync(base).isFile()) return base
  for (const e of EXT) if (fs.existsSync(base + e) && fs.statSync(base + e).isFile()) return base + e
  // platform suffix (.web.ts etc.) deliberately ignored: native graph only
  return null
}

function walkRoot(r) {
  if (fs.statSync(r).isDirectory()) {
    return fs.readdirSync(r, { recursive: true })
      .map((f) => path.join(r, f))
      .filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\.|\.web\.|test-fixture|test-support/.test(f))
  }
  return [r]
}

function closure(startFiles) {
  const seen = new Set()
  const external = new Map()
  const unresolved = new Set()
  const stack = [...startFiles]
  while (stack.length) {
    const f = stack.pop()
    if (seen.has(f)) continue
    seen.add(f)
    const text = fs.readFileSync(f, 'utf8')
    for (const m of text.matchAll(re)) {
      const spec = m[1] ?? m[2] ?? m[3] ?? m[4]
      if (!spec) continue
      if (/^import\s+type/.test(m[0]) || /^export\s+type/.test(m[0])) continue
      let target = null
      if (spec.startsWith('.')) target = resolveFile(path.resolve(path.dirname(f), spec))
      else if (spec.startsWith('@/')) target = resolveFile(path.join(mobileSrc, spec.slice(2)))
      else {
        const pkg = spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0]
        if (!pkg.startsWith('node:')) {
          if (!external.has(pkg)) external.set(pkg, new Set())
          external.get(pkg).add(path.relative(orca, f))
        }
        continue
      }
      if (target) stack.push(target)
      else unresolved.add(`${path.relative(orca, f)} -> ${spec}`)
    }
  }
  return { seen, external, unresolved }
}

const out = []
for (const r of roots) {
  const files = walkRoot(r)
  const { seen, external, unresolved } = closure(files)
  const rel = [...seen].map((f) => path.relative(orca, f))
  const main = rel.filter((f) => f.startsWith('src/main/'))
  const renderer = rel.filter((f) => f.startsWith('src/renderer/'))
  const shared = rel.filter((f) => f.startsWith('src/shared/'))
  const mobile = rel.filter((f) => f.startsWith('mobile/'))
  out.push({
    root: path.relative(orca, r),
    rootFiles: files.length,
    closureFiles: rel.length,
    mobileFiles: mobile.length,
    sharedFiles: shared.length,
    srcMainFiles: main,
    srcRendererFiles: renderer,
    externalPackages: Object.fromEntries([...external.entries()].sort().map(([k, v]) => [k, v.size])),
    unresolvedCount: unresolved.size
  })
}
console.log(JSON.stringify(out, null, 2))

const { execFileSync } = require('node:child_process')
const { existsSync, realpathSync } = require('node:fs')
const { dirname, join, resolve } = require('node:path')

const pin = '8e2fc8760f659832fbe5e1d948526348839034f4'

function git(cwd, ...args) {
  return execFileSync('git', args, {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' }
  }).trim()
}

function locateOrca() {
  // Same checkout precedence and pin as packages/interop-harness/scripts/prepare-orca.sh.
  let candidate = process.env.GENTLE_REMOTE_ORCA_DIR
  if (!candidate) {
    candidate = join(git(__dirname, 'rev-parse', '--show-toplevel'), 'spikes/.upstream/orca')
    if (!existsSync(candidate)) {
      const common = git(__dirname, 'rev-parse', '--path-format=absolute', '--git-common-dir')
      let main = dirname(common)
      try {
        main = resolve(common, git(__dirname, '--git-dir', common, 'config', '--get', 'core.worktree'))
      } catch (error) {
        if (error.status !== 1) throw error
      }
      candidate = join(main, 'spikes/.upstream/orca')
    }
  }

  try {
    const checkout = realpathSync(candidate)
    if (realpathSync(git(checkout, 'rev-parse', '--show-toplevel')) === checkout &&
        git(checkout, 'rev-parse', 'HEAD') === pin) {
      // Unlike the harness's git archive, this reads the working files directly.
      const changes = git(checkout, 'status', '--porcelain', '--untracked-files=all', '--',
        'mobile/src', 'mobile/modules', 'mobile/rpc-foundation', 'src/shared')
      if (changes) throw new Error('Pinned Orca mobile/shared sources must be clean.')
      return checkout
    }
  } catch (error) {
    if (error.code !== 'ENOENT' && error.status !== 128) throw error
  }
  throw new Error(`Pinned Orca checkout (${pin}) not found at ${candidate}. Set GENTLE_REMOTE_ORCA_DIR to its path.`)
}

module.exports = { locateOrca }

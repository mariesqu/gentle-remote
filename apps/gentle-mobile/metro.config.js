const { getDefaultConfig } = require('expo/metro-config')
const { join, sep } = require('node:path')
const { locateOrca } = require('./resolve-orca.cjs')

const orca = locateOrca()
const config = getDefaultConfig(__dirname)
config.watchFolders = [...(config.watchFolders ?? []), orca]
config.resolver.resolveRequest = (context, name, platform) => {
  if (name.startsWith('@orca-mobile/')) {
    name = join(orca, 'mobile', name.slice('@orca-mobile/'.length))
  } else if (name.startsWith('@orca-shared/')) {
    name = join(orca, 'src', 'shared', name.slice('@orca-shared/'.length))
  } else if (context.originModulePath.startsWith(orca + sep) && !name.startsWith('.')) {
    // Resolve third-party imports from Gentle's app, never Orca's node_modules.
    context = { ...context, originModulePath: join(__dirname, 'index.ts') }
  }
  return context.resolveRequest(context, name, platform)
}

module.exports = config

import { registerHooks } from 'node:module'
import { pathToFileURL } from 'node:url'
import { realpathSync } from 'node:fs'

export const orca = pathToFileURL(realpathSync(process.env.GENTLE_REMOTE_ORCA_COPY) + '/')
const mobile = new URL('mobile/package.json', orca).href

registerHooks({
  resolve(specifier, context, next) {
    if (!context.parentURL?.startsWith(orca.href)) return next(specifier, context)
    if (specifier === 'expo-crypto') {
      return next(new URL('./secure-random.mjs', import.meta.url).href, context)
    }
    try {
      return next(specifier, context)
    } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND') throw error
      if (/^\.{1,2}\//.test(specifier)) return next(specifier + '.ts', context)
      // Shared sources sit above the independent mobile lockfile's node_modules.
      return next(specifier, { ...context, parentURL: mobile })
    }
  }
})

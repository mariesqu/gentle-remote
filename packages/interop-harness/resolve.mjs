import { registerHooks } from 'node:module'
import { sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import vendor from '../../scripts/vendor/orca-path.cjs'

export const orca = pathToFileURL(vendor.locateOrca() + sep)

registerHooks({
  resolve(specifier, context, next) {
    if (!context.parentURL?.startsWith(orca.href)) return next(specifier, context)
    if (specifier === 'expo-crypto') {
      return next(new URL('./secure-random.mjs', import.meta.url).href, context)
    }
    if (!/^(?:\.|\/|[a-z][a-z\d+.-]*:)/i.test(specifier)) {
      // Resolve bare imports against the harness lockfile, never from the vendor tree.
      return next(specifier, { ...context, parentURL: import.meta.url })
    }
    try {
      return next(specifier, context)
    } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND' || !/^\.{1,2}\//.test(specifier)) throw error
      return next(specifier + '.ts', context)
    }
  }
})

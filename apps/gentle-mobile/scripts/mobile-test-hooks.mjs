// Test support: import this first. It resolves the Orca pin and replaces the native modules the mobile
// sources import (keystore, secure store, AsyncStorage, crypto) with in-memory fakes on globalThis.
import { registerHooks } from 'node:module'
import { pathToFileURL } from 'node:url'
import vendor from '../../../scripts/vendor/orca-path.cjs'

export const keys = (globalThis.reconnectKeys = {})
export const storage = (globalThis.reconnectStorage = {})
export const secrets = (globalThis.reconnectSecrets = new Map())
export const journal = new Map()
Object.assign(storage, {
  getItem: async key => journal.get(key) ?? null,
  setItem: async (key, value) => { journal.set(key, value) },
  removeItem: async key => { journal.delete(key) },
})

const pin = pathToFileURL(vendor.locateOrca() + '/')
const mobile = new URL('mobile/', pin)
const shared = new URL('src/shared/', pin)
registerHooks({
  resolve(name, context, next) {
    if (name.startsWith('@orca-mobile/')) return next(new URL(name.slice(13) + '.ts', mobile).href, context)
    if (name.startsWith('@orca-shared/')) return next(new URL(name.slice(13) + '.ts', shared).href, context)
    if (name === 'expo-modules-core') return next('data:text/javascript,export const requireNativeModule = () => globalThis.reconnectKeys', context)
    if (name === '@react-native-async-storage/async-storage') return next('data:text/javascript,export default globalThis.reconnectStorage', context)
    if (name === 'expo-secure-store') {
      return next('data:text/javascript,export const setItemAsync=(k,v)=>globalThis.reconnectSecrets.set(k,v),getItemAsync=async k=>globalThis.reconnectSecrets.get(k)??null,deleteItemAsync=k=>globalThis.reconnectSecrets.delete(k)', context)
    }
    if (name === 'expo-crypto') return next('data:text/javascript,export { randomBytes as getRandomBytes } from "node:crypto"', context)
    if (!name.startsWith('.')) return next(name, context.parentURL?.startsWith(pin.href) ? { ...context, parentURL: import.meta.url } : context)
    try { return next(name, context) } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND' || name.endsWith('.ts')) throw error
      return next(name + '.ts', context)
    }
  },
})

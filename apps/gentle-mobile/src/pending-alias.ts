type PendingAliasDeps = {
  getItem(): Promise<string | null>
  removeItem(): Promise<void>
  deleteKey(alias: string): Promise<void>
  publicKey(alias: string): Promise<string | null>
}

export async function clearPendingAlias(deps: PendingAliasDeps, alias: string): Promise<void> {
  await deps.deleteKey(alias)
  if (await deps.publicKey(alias) !== null) throw new Error('Ordinary key remains after deletion')
  await deps.removeItem()
}

export async function checkPendingGeneration<T>(
  deps: PendingAliasDeps,
  alias: string,
  generate: () => Promise<T>,
  verify: (key: T) => Promise<boolean>,
  verifyRefusal: (error: unknown) => Promise<boolean>,
): Promise<boolean> {
  let key: T
  try {
    key = await generate()
  } catch (error) {
    try {
      return await verifyRefusal(error)
    } finally {
      // Rejected generation did not transfer ownership of the alias.
      await deps.removeItem()
    }
  }
  try {
    return await verify(key)
  } finally {
    await clearPendingAlias(deps, alias)
  }
}

export async function recoverPendingAlias(deps: PendingAliasDeps): Promise<boolean> {
  try {
    const alias = await deps.getItem()
    if (alias === null) return true
    if (!/^gentle-ordinary-check-(connection|approval)-[0-9a-f]{32}$/.test(alias)) {
      await deps.removeItem()
      return false
    }
    await clearPendingAlias(deps, alias)
    return true
  } catch {
    return false
  }
}

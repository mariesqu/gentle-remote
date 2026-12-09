/** Whether what the owner typed is the start of the registry-head digest the Mac printed. The phone never
 * shows the digest it fetched: a confirm that only echoed it would prove nothing. At least 8 hex characters
 * are required (the Mac prints 12); case and spaces are ignored. */
export function matchesDigestPrefix(typed: string, digest: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(digest)) return false
  const prefix = typed.replace(/\s+/g, '').toLowerCase()
  return /^[0-9a-f]{8,64}$/.test(prefix) && digest.startsWith(prefix)
}

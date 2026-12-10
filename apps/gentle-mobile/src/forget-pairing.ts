import AsyncStorage from '@react-native-async-storage/async-storage'
import { keystore } from './keystore'
import { loadRecords, removeRecord } from './pairing-registration'
import { removePin, serialized } from './pin-store'
import type { ReconnectManager } from './reconnect-manager'
import { removeResumeToken } from './resume-credential'
import { createLastKnown, type KeyValueStore } from './ui/last-known'

/**
 * Remove everything this phone keeps for one Mac connection: its reconnect attempt, registry pin, relay
 * resume token, last-known session list, its two Keystore keys and, last, the paired record.
 *
 * The approval key is NOT shared: `pairWithHost` generates a fresh `gr-approve-…` alias for every pairing and
 * stores it in that Mac's record, so deleting it cannot affect another Mac (it is still kept if another
 * record happens to name the same alias).
 *
 * The Mac is never contacted: its registry is the Mac's business (run `gentle-remote revoke` there).
 *
 * `manager.forget` aborts the dial in flight and waits for it; the cleanup then runs in the connection's
 * reconnect queue (`serialized`), so no reconnect of this Mac writes its pin or record after cleanup starts.
 *
 * Idempotent: every missing piece is fine. The record goes last, so a key that cannot be deleted leaves the
 * record in place and Forget can simply be tried again; that failure is thrown after the row is restored.
 */
export async function forgetPairing(
  conn: string, manager: Pick<ReconnectManager, 'forget' | 'refresh'>, store: KeyValueStore = AsyncStorage,
): Promise<void> {
  try {
    await manager.forget(conn)
    await serialized(conn, async () => {
      const records = await loadRecords()
      const approve = records.find(r => r.conn === conn)?.approve
      const shared = approve !== undefined && records.some(r => r.conn !== conn && (r.approve === approve || r.conn === approve))
      const steps = await Promise.allSettled([
        removePin(conn),
        removeResumeToken(conn),
        createLastKnown(store).remove(conn),
        keystore.delete(conn),
        ...(approve !== undefined && !shared ? [keystore.delete(approve)] : []),
      ])
      const failed = steps.find(step => step.status === 'rejected')
      if (failed) throw failed.reason
      await removeRecord(conn)
    })
  } finally {
    // Drops nothing it should keep: a removed record stays gone; a kept one (after a failure) is shown again.
    await manager.refresh()
  }
}

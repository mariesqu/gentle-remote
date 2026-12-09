import { AppState, PermissionsAndroid } from 'react-native'
import { createConnectionService } from './connection-service'
import { createEventLog, describeEvent, type EventLog } from './event-log'
import { keystore } from './keystore'
import { loadRecords } from './pairing-registration'
import { createReconnectController } from './reconnect-controller'
import { createReconnectManager, type ReconnectManager } from './reconnect-manager'
import { clearRevoked, confirmPin, reconnectSession } from './reconnect-session'

export type Reconnect = { manager: ReconnectManager; log: EventLog; dispose(): void }

/** Reconnect every paired Mac and keep the foreground service up while any controller is live. Release
 * builds run this too; only the debug screen is `__DEV__`. Loaded lazily by App so a native module that
 * fails to load cannot stop the app from starting. */
export function startReconnect(): Reconnect {
  const log = createEventLog()
  const service = createConnectionService({
    start: (title, text) => keystore.startConnectionService(title, text),
    stop: () => keystore.stopConnectionService(),
    requestPermission: () => PermissionsAndroid.request(PermissionsAndroid.PERMISSIONS.POST_NOTIFICATIONS),
    log: message => { console.log(message); log.push(message) },
  })
  const manager = createReconnectManager({
    loadRecords,
    createController: (record, hooks) => createReconnectController({
      record, reconnect: reconnectSession, clearRevoked, confirmPin,
      isLocked: () => keystore.isDeviceLocked(), ...hooks,
    }),
    service,
    onEvent: (label, event) => {
      const line = describeEvent(event)
      if (line === null) return
      // The `reconnect:` lines are the evidence the A22 run reads from logcat (`adb logcat -s ReactNativeJS`).
      if (event.type === 'log' && line.startsWith('reconnect:')) console.log(line)
      log.push(`${label} ${line}`)
    },
  })
  const subscription = AppState.addEventListener('change', state => {
    manager.appState(state)
    if (state === 'active') void manager.refresh()
  })
  void manager.refresh()
  return { manager, log, dispose() { subscription.remove(); void manager.dispose() } }
}

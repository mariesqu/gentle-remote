import { AppState, PermissionsAndroid } from 'react-native'
import { createConnectionService } from './connection-service'
import { keystore } from './keystore'
import { createTickWatch, emitNativeTick, monotonicNow } from './native-timers'
import { loadRecords } from './pairing-registration'
import { createReconnectController } from './reconnect-controller'
import { wireReconnect, type Reconnect } from './reconnect-core'
import { clearRevoked, confirmPin, reconnectSession } from './reconnect-session'

export type { Reconnect } from './reconnect-core'

// The foreground service ticks about once a second from a native thread, which keeps running with the
// screen off. The ticks fire the due timers of native-timers.ts (backoff, probes, deadlines): React
// Native's own timers do not run while the phone is locked. One subscription for the process.
// The watch logs once when the service is running but no tick arrives (its module lost the tick sink). It
// runs on a plain JS timer, so while the phone is locked it reports at the first check after unlock.
const tickWatch = createTickWatch({
  now: monotonicNow,
  isRunning: () => keystore.isConnectionServiceRunning(),
  log: message => console.log(message),
})
try {
  keystore.addListener('onConnectionTick', () => { tickWatch.tick(); emitNativeTick() })
  setInterval(() => tickWatch.check(), 5000)
} catch { console.log('connection service: tick listener failed') }

// One glue object per process: the native service is one thing, so the idea of what it is doing must be
// one too. A second wiring instance (a remount) shares it instead of keeping its own, stale idea.
const service = createConnectionService({
  start: (title, text) => keystore.startConnectionService(title, text),
  update: text => keystore.updateConnectionService(text),
  isRunning: () => keystore.isConnectionServiceRunning(),
  stop: () => keystore.stopConnectionService(),
  requestPermission: () => PermissionsAndroid.request(PermissionsAndroid.PERMISSIONS.POST_NOTIFICATIONS),
  log: message => console.log(message),
})

/** Reconnect every paired Mac and keep the foreground service up while any controller is live. Release
 * builds run this too; only the debug screen is `__DEV__`. Loaded lazily by App so a native module that
 * fails to load cannot stop the app from starting. Use `mountExclusive` so instances never overlap. */
export function startReconnect(): Reconnect {
  return wireReconnect({
    appState: AppState,
    service,
    loadRecords,
    createController: (record, hooks) => createReconnectController({
      record, reconnect: reconnectSession, clearRevoked, confirmPin,
      isLocked: () => keystore.isDeviceLocked(),
      isServiceRunning: () => keystore.isConnectionServiceRunning(),
      initialAppState: AppState.currentState ?? undefined, ...hooks,
    }),
    // The `reconnect:` lines are the evidence the A22 run reads from logcat (`adb logcat -s ReactNativeJS`).
    console: line => console.log(line),
  })
}

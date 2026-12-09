// The JS half of the keep-alive Headless JS task. React Native's JavaTimerManager runs JS timers from a
// Choreographer frame callback and removes it while the host activity is paused (the phone is locked)
// unless a Headless JS task is active (react-native 0.88.1, JavaTimerManager.kt `onHostPause`,
// `clearFrameCallback`). The native `ConnectionService` starts one long-lived task with this key while it
// runs; the task does nothing but stay pending, so the controller's backoff timers and the transport's
// probe and deadline timers keep firing while locked.

export const KEEP_ALIVE_TASK = 'GentleRemoteKeepAlive'

export type KeepAlive = {
  /** For `AppRegistry.registerHeadlessTask(KEEP_ALIVE_TASK, keepAlive.taskProvider)`. */
  taskProvider(): (data: unknown) => Promise<void>
  /** End the pending task (the native side also finishes it when the service is destroyed). */
  release(): void
}

export function createKeepAlive(): KeepAlive {
  let pending: (() => void) | null = null
  const release = () => {
    const done = pending
    pending = null
    done?.()
  }
  return {
    // A second task (a restarted service) frees the first, so no promise is left pending for good.
    taskProvider: () => () => new Promise<void>(resolve => {
      release()
      pending = resolve
    }),
    release,
  }
}

export const keepAlive = createKeepAlive()

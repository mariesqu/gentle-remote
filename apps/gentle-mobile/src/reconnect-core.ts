import type { ConnectionService } from './connection-service'
import { createEventLog, describeEvent, type EventLog } from './event-log'
import type { ControllerEvent } from './reconnect-controller'
import { createReconnectManager, type ManagerDeps, type ReconnectManager } from './reconnect-manager'

// The wiring with every native dependency passed in, so it runs under node:test.

/** Every controller `reset` and `push` event, with the label of its Mac (log lines are not passed on).
 * A listener that throws is skipped: the UI can never break the reconnect. */
export type FrameBus = { subscribe(listener: (label: string, event: ControllerEvent) => void): () => void }

export type Reconnect = { manager: ReconnectManager; log: EventLog; frames: FrameBus; dispose(): Promise<void> }

export type AppStateSource = {
  addEventListener(type: 'change', handler: (state: string) => void): { remove(): void }
}

export type CoreDeps = {
  appState: AppStateSource
  service: ConnectionService
  loadRecords: ManagerDeps['loadRecords']
  createController: ManagerDeps['createController']
  /** Receives the `reconnect:` lines the A22 run reads from logcat. */
  console?: (line: string) => void
}

/** Reconnect every paired Mac and keep the foreground service in line with them. */
export function wireReconnect(deps: CoreDeps): Reconnect {
  const log = createEventLog()
  const listeners = new Set<Parameters<FrameBus['subscribe']>[0]>()
  const frames: FrameBus = {
    subscribe(listener) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
  }
  const manager = createReconnectManager({
    loadRecords: deps.loadRecords,
    createController: deps.createController,
    service: deps.service,
    onEvent: (label, event) => {
      if (event.type !== 'log') {
        for (const listener of [...listeners]) {
          try { listener(label, event) } catch { /* a UI bug must not stop the reconnect */ }
        }
      }
      const line = describeEvent(event)
      if (line === null) return
      if (event.type === 'log' && line.startsWith('reconnect:')) deps.console?.(line)
      log.push(`${label} ${line}`)
    },
  })
  const subscription = deps.appState.addEventListener('change', state => {
    // Back in the foreground a start is allowed again: make sure the service is there before the
    // controllers redial.
    if (state === 'active') void deps.service.reconcile()
    manager.appState(state)
    if (state === 'active') void manager.refresh()
  })
  void manager.refresh()
  return {
    manager, log, frames,
    async dispose() {
      subscription.remove()
      listeners.clear()
      await manager.dispose()
    },
  }
}

/** Instances must not overlap: a second one starts only after the first finished disposing. */
export type Gate = { tail: Promise<void> }
export const newGate = (): Gate => ({ tail: Promise.resolve() })

/** Start an instance once the previous one is gone and return the unmount function. An unmount before the
 * start (a StrictMode double mount) skips it; an unmount during the start disposes the instance as soon as
 * it exists. A failing start leaves the gate usable. */
export function mountExclusive(gate: Gate, start: () => Promise<Reconnect | null>, onStarted: (instance: Reconnect) => void): () => void {
  let live = true
  const mounted = gate.tail.then(async () => {
    if (!live) return null
    const instance = await start()
    if (instance === null) return null
    if (!live) { await instance.dispose(); return null }
    onStarted(instance)
    return instance
  }).catch(() => null)
  return () => {
    live = false
    gate.tail = mounted.then(instance => instance?.dispose()).catch(() => undefined).then(() => undefined)
  }
}

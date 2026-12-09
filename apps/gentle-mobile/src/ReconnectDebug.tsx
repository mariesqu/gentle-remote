import { useEffect, useState } from 'react'
import { Button, ScrollView, Text, View } from 'react-native'
import type { ControllerState } from './reconnect-controller'
import type { MacRow } from './reconnect-manager'
import type { Reconnect } from './reconnect-wiring'

function useRerender(subscribe: (listener: () => void) => () => void) {
  const [, setTick] = useState(0)
  useEffect(() => subscribe(() => setTick(n => n + 1)), [subscribe])
  return () => setTick(n => n + 1)
}

function describe(state: ControllerState): string {
  switch (state.kind) {
    case 'idle': return 'idle'
    case 'connecting': return `connecting (attempt ${state.attempt})`
    case 'backoff': return `reconnecting in ${Math.ceil(state.delayMs / 1000)} s (attempt ${state.attempt})`
    case 'ready': return `connected, ${state.sessions.length} session${state.sessions.length === 1 ? '' : 's'}${state.unavailable ? ' (list unavailable)' : ''}`
    case 'stopped': return `stopped: ${state.reason.kind}`
  }
}

function MacView({ row, rerender }: { row: MacRow; rerender: () => void }) {
  const { controller } = row
  const state = controller.state
  return (
    <View style={{ gap: 2 }}>
      <Text accessibilityLiveRegion="polite">{row.label}: {describe(state)}</Text>
      {state.kind === 'ready' && state.sessions.map(session => {
        const followed = controller.followed === session.id
        const pending = session.pending_approvals > 0 ? ` · ${session.pending_approvals} pending` : ''
        return (
          <Button key={session.id} title={`${followed ? '▶ ' : ''}${session.title_or_folder ?? session.id.slice(0, 8)} · ${session.state}${pending}`}
            onPress={() => void controller.follow(followed ? null : session.id).finally(rerender)} />
        )
      })}
      {state.kind === 'stopped' && state.reason.kind === 'revoked' && (
        <>
          <Text>{state.reason.message}</Text>
          <Button title="Try again" onPress={() => void controller.tryAgain()} />
        </>
      )}
      {state.kind === 'stopped' && state.reason.kind === 'needs_confirmation' && (
        <>
          <Text>Trust list: counter {state.reason.head.counter}</Text>
          <Text selectable>Digest: {state.reason.head.digest}</Text>
          <Text>Compare this digest with the one the Mac shows, then confirm.</Text>
          <Button title="Confirm trust list" onPress={() => void controller.confirm(state.reason.kind === 'needs_confirmation' ? state.reason.head.digest : '')} />
        </>
      )}
      {state.kind === 'stopped' && state.reason.kind === 'trust_list_changed' && (
        <Text>Trust list changed ({state.reason.code}). This phone will not connect; pair it again.</Text>
      )}
      {state.kind === 'stopped' && state.reason.kind === 'repair_needed' && <Text>{state.reason.message}</Text>}
    </View>
  )
}

export function ReconnectDebug({ reconnect }: { reconnect: Reconnect }) {
  const rerender = useRerender(reconnect.manager.subscribe)
  useRerender(reconnect.log.subscribe)
  const rows = reconnect.manager.rows()
  return (
    <View style={{ width: '90%', gap: 4 }}>
      <Text accessibilityRole="header">Debug: reconnect</Text>
      {rows.length === 0 && <Text>No paired Mac.</Text>}
      {rows.map(row => <MacView key={row.conn} row={row} rerender={rerender} />)}
      <ScrollView style={{ maxHeight: 220 }} nestedScrollEnabled>
        <Text selectable style={{ fontFamily: 'monospace', fontSize: 11 }}>{reconnect.log.lines().join('\n')}</Text>
      </ScrollView>
    </View>
  )
}

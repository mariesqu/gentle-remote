import { useEffect, useState } from 'react'
import { Button, ScrollView, Text, TextInput, View } from 'react-native'
import { matchesDigestPrefix } from './confirm-prefix'
import type { ControllerState } from './reconnect-controller'
import type { MacRow } from './reconnect-manager'
import type { Reconnect } from './reconnect-core'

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

// The phone does not show the digest it fetched: the owner types the start of the one the Mac printed, and
// the confirmation goes through only when it matches.
function ConfirmTrust({ controller, head }: { controller: MacRow['controller']; head: { counter: number; digest: string } }) {
  const [typed, setTyped] = useState('')
  const [mismatch, setMismatch] = useState(false)
  return (
    <>
      <Text>Trust list: counter {head.counter}. Type the first 8 characters of the digest the Mac printed (the serve start line or the pair output), then confirm.</Text>
      <TextInput accessibilityLabel="Digest prefix from the Mac" placeholder="First 8 hex characters of the Mac's digest"
        value={typed} onChangeText={value => { setTyped(value); setMismatch(false) }}
        autoCapitalize="none" autoComplete="off" autoCorrect={false} maxLength={64} />
      {mismatch && <Text accessibilityLiveRegion="polite">Does not match the Mac; do not confirm.</Text>}
      <Button title="Confirm trust list" disabled={typed.trim().length === 0} onPress={() => {
        if (!matchesDigestPrefix(typed, head.digest)) return setMismatch(true)
        void controller.confirm(head.digest)
      }} />
    </>
  )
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
        <ConfirmTrust controller={controller} head={state.reason.head} />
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

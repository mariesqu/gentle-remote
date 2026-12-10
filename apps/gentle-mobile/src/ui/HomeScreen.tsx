import { Pressable, ScrollView, Text, View } from 'react-native'
import type { MacRow } from '../reconnect-manager'
import type { KnownList } from './last-known'
import { macStatus, relativeTime, rowsFrom, rowsFromKnown, showsLastKnown, type Row } from './session-rows'
import { MIN_TARGET, space, type Palette } from './theme'
import { useBottomInset } from './hooks'
import { Banner, Button, Chip, Header, MONO, Rail, Screen } from './parts'

function SessionRow({ p, row, onPress, lastKnown }: { p: Palette; row: Row; onPress?: () => void; lastKnown?: boolean }) {
  const body = (
    <View style={{ flexDirection: 'row', alignItems: 'center', paddingVertical: 12, paddingRight: space.lg, minHeight: MIN_TARGET, opacity: lastKnown ? 0.85 : 1 }}>
      <Rail p={p} tone={row.tone} dashed={lastKnown} />
      <View style={{ flex: 1, gap: 6 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
          <Text numberOfLines={1} style={{ flex: 1, color: p.fg, fontSize: 16, fontWeight: '600' }}>{row.title}</Text>
          {row.activity ? <Text style={{ color: p.muted, fontSize: 12, fontFamily: MONO }}>{row.activity}</Text> : null}
        </View>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
          <Chip p={p} tone={row.tone} text={row.stateLabel} />
          {row.folder ? <Text numberOfLines={1} style={{ flex: 1, color: p.muted, fontSize: 13, fontFamily: MONO }}>{row.folder}</Text> : null}
        </View>
      </View>
      {row.pending > 0 && (
        <View accessibilityLabel={`${row.pending} waiting for approval`}
          style={{ minWidth: 24, height: 24, borderRadius: 12, backgroundColor: p.warn, alignItems: 'center', justifyContent: 'center', marginLeft: space.sm }}>
          <Text style={{ color: p.bg, fontWeight: '700', fontSize: 12, fontFamily: MONO }}>{row.pending}</Text>
        </View>
      )}
    </View>
  )
  const divider = { borderBottomWidth: 1, borderBottomColor: p.line }
  return onPress
    ? <Pressable accessibilityRole="button" accessibilityLabel={`${row.title}, ${row.stateLabel}`} onPress={onPress} style={divider}>{body}</Pressable>
    : <View style={divider}>{body}</View>
}

function Eyebrow({ p, text }: { p: Palette; text: string }) {
  return <Text style={{ color: p.muted, fontSize: 11.5, letterSpacing: 1, textTransform: 'uppercase', fontWeight: '600', paddingHorizontal: space.lg, paddingTop: space.lg, paddingBottom: space.sm }}>{text}</Text>
}

function Empty({ p }: { p: Palette }) {
  return (
    <View style={{ alignItems: 'center', gap: space.md, padding: 32 }}>
      <Text style={{ color: p.fg, fontSize: 18, fontWeight: '600' }}>No live sessions</Text>
      <Text style={{ color: p.muted, textAlign: 'center' }}>Nothing is running on this Mac. Start a session in Gentle Shell and it appears here.</Text>
      <Button p={p} label="New session" note="Coming soon" disabled />
    </View>
  )
}

function MacSection({ p, mac, known, now, onOpen }: {
  p: Palette; mac: MacRow; known: KnownList | null | undefined; now: number; onOpen: (sessionId: string) => void
}) {
  const state = mac.controller.state
  const status = macStatus(state)
  return (
    <View>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm, paddingHorizontal: space.lg, paddingTop: space.lg }}>
        <Text accessibilityRole="header" style={{ flex: 1, color: p.fg, fontSize: 20, fontWeight: '600' }}>{mac.label}</Text>
        <Chip p={p} tone={status.tone} text={status.text} />
      </View>
      {status.detail ? <Banner p={p} tone={status.tone === 'ok' ? 'warn' : status.tone}>{status.detail}</Banner> : null}
      {state.kind === 'ready' && (state.sessions.length === 0
        ? (state.unavailable ? null : <Empty p={p} />)
        : rowsFrom(state.sessions, now).map(row => <SessionRow key={row.id} p={p} row={row} onPress={() => onOpen(row.id)} />))}
      {showsLastKnown(state) && (known && known.sessions.length > 0 ? (
        <View>
          <Eyebrow p={p} text={`Last known · not live · ${relativeTime(known.asOf, now) ?? 'just now'}`} />
          {rowsFromKnown(known).map(row => <SessionRow key={row.id} p={p} row={row} lastKnown />)}
        </View>
      ) : (
        <Text style={{ color: p.muted, padding: space.lg }}>No sessions saved from the last time this Mac was reached.</Text>
      ))}
    </View>
  )
}

export function HomeScreen({ p, macs, known, now, onOpen, onPair, onDebug }: {
  p: Palette; macs: MacRow[]; known: Record<string, KnownList | null | undefined>; now: number
  onOpen: (conn: string, sessionId: string) => void; onPair: () => void; onDebug: (() => void) | null
}) {
  const bottom = useBottomInset()
  return (
    <Screen p={p}>
      <Header p={p} title="Gentle Remote" />
      <ScrollView contentContainerStyle={{ paddingBottom: bottom }}>
        {macs.map(mac => <MacSection key={mac.conn} p={p} mac={mac} known={known[mac.conn]} now={now} onOpen={id => onOpen(mac.conn, id)} />)}
        <Pressable accessibilityRole="button" onPress={onPair} style={{ minHeight: MIN_TARGET, justifyContent: 'center', padding: space.lg }}>
          <Text style={{ color: p.accent, fontWeight: '600' }}>Pair another Mac</Text>
        </Pressable>
        {onDebug && (
          <Pressable accessibilityRole="button" onPress={onDebug} style={{ minHeight: MIN_TARGET, justifyContent: 'center', padding: space.lg }}>
            <Text style={{ color: p.accent, fontWeight: '600' }}>Debug</Text>
          </Pressable>
        )}
      </ScrollView>
    </Screen>
  )
}

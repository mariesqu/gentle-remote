import { Pressable, ScrollView, Text, View } from 'react-native'
import type { MacRow } from '../reconnect-manager'
import { buildInbox, INBOX_EMPTY, type GroupKey, type InboxEntry, type MacSessions } from './inbox'
import type { KnownList } from './last-known'
import { macStatus, relativeTime, rowsFromKnown, showsLastKnown, type Row } from './session-rows'
import { MIN_TARGET, space, toneColors, type Palette } from './theme'
import { Banner, Button, Chip, ListCard, MONO, Rail, Screen, type Mark } from './parts'

/** The sessions of the Macs that are live now (the Inbox shows only these; a Mac being reached again shows its last-known list). */
export function liveSessions(macs: readonly MacRow[]): MacSessions[] {
  return macs.flatMap(mac => (mac.controller.state.kind === 'ready' ? [{ conn: mac.conn, label: mac.label, sessions: mac.controller.state.sessions }] : []))
}

const MARKS: Record<GroupKey, Mark> = { needs_you: 'pulse', working: 'spin', open: 'dot' }

function LastKnownRow({ p, row }: { p: Palette; row: Row }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', paddingVertical: space.md, paddingRight: space.lg, minHeight: MIN_TARGET, opacity: 0.85, borderBottomWidth: 1, borderBottomColor: p.line }}>
      <Rail p={p} tone={row.tone} dashed />
      <View style={{ flex: 1, gap: 6 }}>
        <Text numberOfLines={1} style={{ color: p.fg, fontSize: 15, fontWeight: '600' }}>{row.title}</Text>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
          <Chip p={p} tone={row.tone} text={row.stateLabel} />
          {row.folder ? <Text numberOfLines={1} style={{ flex: 1, color: p.muted, fontSize: 13, fontFamily: MONO }}>{row.folder}</Text> : null}
        </View>
      </View>
    </View>
  )
}

function Eyebrow({ p, text, color }: { p: Palette; text: string; color?: string }) {
  return (
    <Text accessibilityRole="header" style={{ color: color ?? p.muted, fontSize: 11.5, letterSpacing: 1.2, textTransform: 'uppercase', fontWeight: '700', paddingHorizontal: space.lg, paddingTop: space.lg, paddingBottom: space.sm }}>
      {text}
    </Text>
  )
}

function EntryCard({ p, entry, multiMac, onOpen }: { p: Palette; entry: InboxEntry; multiMac: boolean; onOpen: () => void }) {
  const tone = entry.group === 'needs_you' ? 'warn' : entry.group === 'working' ? 'accent' : 'idle'
  const chips = [
    ...(entry.folder ? [{ text: entry.folder, mono: true }] : []),
    ...(multiMac ? [{ text: entry.macLabel }] : []),
  ]
  return (
    <ListCard p={p} tone={tone} mark={MARKS[entry.group]} title={entry.title} trailing={entry.activity} status={entry.status} chips={chips}
      badge={entry.pending} emphasis={entry.group === 'needs_you' ? 'warn' : entry.group === 'working' ? 'accent' : undefined}
      label={`${entry.title}, ${entry.status}${multiMac ? `, on ${entry.macLabel}` : ''}`} hint="Opens the session" onPress={onOpen} />
  )
}

function Empty({ p }: { p: Palette }) {
  return (
    <View style={{ alignItems: 'center', gap: space.md, padding: 32 }}>
      <Text style={{ color: p.fg, fontSize: 18, fontWeight: '600' }}>{INBOX_EMPTY.title}</Text>
      <Text style={{ color: p.muted, textAlign: 'center' }}>{INBOX_EMPTY.body}</Text>
      <Button p={p} label="New session" note="Coming soon" disabled />
    </View>
  )
}

/** A Mac, compact: its name and state; the reason it is not live; the saved list while it is being reached again. */
function MacStrip({ p, mac, known, now, onForget }: { p: Palette; mac: MacRow; known: KnownList | null | undefined; now: number; onForget: () => void }) {
  const state = mac.controller.state
  const status = macStatus(state)
  return (
    <View>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm, paddingHorizontal: space.lg, minHeight: MIN_TARGET }}>
        <Text accessibilityRole="header" numberOfLines={1} style={{ flex: 1, color: p.fg, fontSize: 16, fontWeight: '600' }}>{mac.label}</Text>
        <Chip p={p} tone={status.tone} text={status.text} />
        <Pressable accessibilityRole="button" accessibilityLabel={`Forget ${mac.label}`} accessibilityHint="Asks to confirm, then removes this Mac from this phone"
          onPress={onForget} style={({ pressed }) => ({ minHeight: MIN_TARGET, justifyContent: 'center', paddingHorizontal: space.sm, opacity: pressed ? 0.6 : 1 })}>
          <Text style={{ color: p.muted, fontSize: 13.5, fontWeight: '600' }}>Forget</Text>
        </Pressable>
      </View>
      {status.detail ? <Banner p={p} tone={status.tone === 'ok' ? 'warn' : status.tone}>{status.detail}</Banner> : null}
      {showsLastKnown(state) && (known && known.sessions.length > 0 ? (
        <View>
          <Eyebrow p={p} text={`Last known · not live · ${relativeTime(known.asOf, now) ?? 'just now'}`} />
          {rowsFromKnown(known).map(row => <LastKnownRow key={row.id} p={p} row={row} />)}
        </View>
      ) : (
        <Text style={{ color: p.muted, padding: space.lg }}>No sessions saved from the last time this Mac was reached.</Text>
      ))}
    </View>
  )
}

export function HomeScreen({ p, macs, known, now, onOpen, onPair, onForget, onDebug }: {
  p: Palette; macs: MacRow[]; known: Record<string, KnownList | null | undefined>; now: number
  onOpen: (conn: string, sessionId: string) => void; onPair: () => void; onForget: (mac: MacRow) => void; onDebug: (() => void) | null
}) {
  const inbox = buildInbox(liveSessions(macs), now)
  const anyReady = macs.some(mac => mac.controller.state.kind === 'ready' && !mac.controller.state.unavailable)
  // Macs that need pairing again stay listed, below the others.
  const stopped = (mac: MacRow) => mac.controller.state.kind === 'stopped'
  const ordered = [...macs.filter(mac => !stopped(mac)), ...macs.filter(stopped)]
  return (
    <Screen p={p}>
      <ScrollView contentContainerStyle={{ paddingBottom: space.xl }}>
        <View style={{ paddingHorizontal: space.lg, paddingTop: space.lg, paddingBottom: space.xs }}>
          <Text accessibilityRole="header" style={{ color: p.fg, fontSize: 28, fontWeight: '700' }}>Inbox</Text>
          <Text style={{ color: p.muted, fontSize: 14 }}>{inbox.subtitle}</Text>
        </View>
        {inbox.groups.map(group => (
          <View key={group.key}>
            <Eyebrow p={p} color={toneColors(p, group.tone).fg} text={`${group.title} · ${group.count}`} />
            {group.entries.map(entry => (
              <EntryCard key={entry.conn + entry.id} p={p} entry={entry} multiMac={inbox.multiMac} onOpen={() => onOpen(entry.conn, entry.id)} />
            ))}
          </View>
        ))}
        {inbox.total === 0 && anyReady ? <Empty p={p} /> : null}
        <Eyebrow p={p} text="Your Macs" />
        {ordered.map(mac => <MacStrip key={mac.conn} p={p} mac={mac} known={known[mac.conn]} now={now} onForget={() => onForget(mac)} />)}
        <Pressable accessibilityRole="button" onPress={onPair} style={({ pressed }) => ({ minHeight: MIN_TARGET, justifyContent: 'center', padding: space.lg, opacity: pressed ? 0.6 : 1 })}>
          <Text style={{ color: p.accent, fontWeight: '600' }}>Pair another Mac</Text>
        </Pressable>
        {onDebug && (
          <Pressable accessibilityRole="button" onPress={onDebug} style={({ pressed }) => ({ minHeight: MIN_TARGET, justifyContent: 'center', padding: space.lg, opacity: pressed ? 0.6 : 1 })}>
            <Text style={{ color: p.accent, fontWeight: '600' }}>Debug</Text>
          </Pressable>
        )}
      </ScrollView>
    </Screen>
  )
}

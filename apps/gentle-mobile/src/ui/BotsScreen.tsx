import { useState } from 'react'
import { ScrollView, Text, View } from 'react-native'
import { BOT_STATES, BOTS, BOTS_BANNER, BOTS_NOTE, type Bot } from './bots-preview'
import { Banner, Chip, ListCard, Screen, type Mark } from './parts'
import { space, type Palette } from './theme'

const MARKS: Record<Bot['state'], Mark> = { needs_you: 'pulse', working: 'spin', scheduled: 'dot', rest: 'dot' }

/** The Bots tab: sample cards only, marked as a preview. Nothing here acts and nothing touches the network. */
export function BotsScreen({ p }: { p: Palette }) {
  const [note, setNote] = useState<string | null>(null)
  return (
    <Screen p={p}>
      <View style={{ paddingHorizontal: space.lg, paddingTop: space.lg, paddingBottom: space.sm, flexDirection: 'row', alignItems: 'center', gap: space.md }}>
        <View style={{ flex: 1 }}>
          <Text accessibilityRole="header" style={{ color: p.fg, fontSize: 28, fontWeight: '700' }}>Bots</Text>
          <Text style={{ color: p.muted, fontSize: 14 }}>Named agents on your Macs</Text>
        </View>
        <Chip p={p} tone="accent" text="Preview" />
      </View>
      <ScrollView contentContainerStyle={{ paddingBottom: space.xl }}>
        <Banner p={p} tone="info">{BOTS_BANNER}</Banner>
        {note ? <Banner p={p} tone="idle">{note}</Banner> : null}
        <View style={{ height: space.md }} />
        {BOTS.map(bot => {
          const state = BOT_STATES[bot.state]
          return (
            <ListCard key={bot.id} p={p} tone={state.tone} mark={MARKS[bot.state]} title={bot.name} trailing="Preview"
              status={`${state.label} · ${bot.assignment}`} chips={[{ text: bot.machine }]}
              emphasis={bot.state === 'needs_you' ? 'warn' : bot.state === 'working' ? 'accent' : undefined}
              label={`${bot.name}, ${state.label}, ${bot.assignment}, on ${bot.machine}. Preview`} hint="Shows a preview note"
              onPress={() => setNote(BOTS_NOTE)} />
          )
        })}
      </ScrollView>
    </Screen>
  )
}

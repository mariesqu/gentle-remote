import type { ReactNode } from 'react'
import { Pressable, StatusBar, Text, View } from 'react-native'
import { MIN_TARGET, RAIL_WIDTH, radius, space, toneColors, type Palette, type Tone } from './theme'

// Small building blocks of the Mix design. Colour is never the only signal: every state has a word.

/** The app is assumed to draw under the status bar, so content starts below it (no insets library; to be checked on the A22). */
export const TOP_INSET = StatusBar.currentHeight ?? 0
export const BOTTOM_INSET = 24
export const MONO = 'monospace'

export function Screen({ p, children }: { p: Palette; children: ReactNode }) {
  return <View style={{ flex: 1, backgroundColor: p.bg, paddingTop: TOP_INSET }}>{children}</View>
}

export function Chip({ p, tone, text }: { p: Palette; tone: Tone; text: string }) {
  const { fg, bg } = toneColors(p, tone)
  return (
    <View style={{ backgroundColor: bg, borderRadius: radius.chip, minHeight: 26, paddingHorizontal: 10, justifyContent: 'center' }}>
      <Text style={{ color: fg, fontSize: 12, fontWeight: '600' }}>{text}</Text>
    </View>
  )
}

export function Rail({ p, tone, dashed }: { p: Palette; tone: Tone; dashed?: boolean }) {
  const color = tone === 'idle' ? p.line : toneColors(p, tone).fg
  return dashed
    ? <View style={{ width: 0, alignSelf: 'stretch', marginRight: space.xs, borderLeftWidth: 3, borderStyle: 'dashed', borderColor: p.line }} />
    : <View style={{ width: RAIL_WIDTH, alignSelf: 'stretch', borderTopRightRadius: 3, borderBottomRightRadius: 3, backgroundColor: color, marginRight: space.md }} />
}

export function Header({ p, title, subtitle, onBack, right }: {
  p: Palette; title: string; subtitle?: string | null; onBack?: () => void; right?: ReactNode
}) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', minHeight: 56, paddingHorizontal: space.sm }}>
      {onBack && (
        <Pressable accessibilityRole="button" accessibilityLabel="Back" onPress={onBack}
          style={{ width: MIN_TARGET, height: MIN_TARGET, alignItems: 'center', justifyContent: 'center' }}>
          <Text style={{ color: p.fg, fontSize: 22 }}>←</Text>
        </Pressable>
      )}
      <View style={{ flex: 1, paddingHorizontal: space.sm }}>
        <Text accessibilityRole="header" numberOfLines={1} style={{ color: p.fg, fontSize: 18, fontWeight: '600' }}>{title}</Text>
        {subtitle ? <Text numberOfLines={1} style={{ color: p.muted, fontSize: 12, fontFamily: MONO }}>{subtitle}</Text> : null}
      </View>
      {right}
    </View>
  )
}

export function Button({ p, label, note, onPress, disabled }: {
  p: Palette; label: string; note?: string; onPress?: () => void; disabled?: boolean
}) {
  return (
    <View style={{ alignItems: 'center', gap: space.xs }}>
      <Pressable accessibilityRole="button" accessibilityState={{ disabled: !!disabled }} disabled={disabled} onPress={onPress}
        style={{
          minHeight: 48, minWidth: MIN_TARGET, paddingHorizontal: 20, borderRadius: radius.control, justifyContent: 'center',
          backgroundColor: disabled ? p.surf2 : p.accent,
        }}>
        <Text style={{ color: disabled ? p.muted : p.on, fontWeight: '600', fontSize: 14.5, textAlign: 'center' }}>{label}</Text>
      </Pressable>
      {note ? <Text style={{ color: p.muted, fontSize: 12.5 }}>{note}</Text> : null}
    </View>
  )
}

export function Banner({ p, tone, children }: { p: Palette; tone: Tone; children: ReactNode }) {
  const { fg, bg } = toneColors(p, tone)
  return (
    <View accessibilityLiveRegion="polite" style={{ marginHorizontal: space.md, marginVertical: space.xs, padding: 12, borderRadius: 16, backgroundColor: bg }}>
      <Text style={{ color: fg, fontSize: 13.5 }}>{children}</Text>
    </View>
  )
}

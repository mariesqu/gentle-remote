import { useEffect, useRef, useState, type ReactNode } from 'react'
import { AccessibilityInfo, Animated, Easing, Pressable, StatusBar, Text, View } from 'react-native'
import { MIN_TARGET, RAIL_WIDTH, radius, space, toneColors, type Palette, type Tone } from './theme'

// Small building blocks of the Mix design. Colour is never the only signal: every state has a word.

/** The app is assumed to draw under the status bar, so content starts below it (no insets library; to be checked on the A22). */
export const TOP_INSET = StatusBar.currentHeight ?? 0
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

function useReduceMotion(): boolean {
  const [reduce, setReduce] = useState(false)
  useEffect(() => {
    let live = true
    void AccessibilityInfo.isReduceMotionEnabled().then(v => { if (live) setReduce(v) })
    const subscription = AccessibilityInfo.addEventListener('reduceMotionChanged', setReduce)
    return () => { live = false; subscription.remove() }
  }, [])
  return reduce
}

/** A 0..1 value that loops while `on` (a spin runs one way, a pulse goes there and back). */
function useLoop(on: boolean, ms: number, spin: boolean): Animated.Value {
  const value = useRef(new Animated.Value(0)).current
  useEffect(() => {
    if (!on) { value.setValue(0); return undefined }
    const to = (toValue: number, duration: number, easing = Easing.inOut(Easing.sin)) => Animated.timing(value, { toValue, duration, easing, useNativeDriver: true })
    const loop = Animated.loop(spin ? to(1, ms, Easing.linear) : Animated.sequence([to(1, ms / 2), to(0, ms / 2)]))
    loop.start()
    return () => loop.stop()
  }, [on, ms, spin, value])
  return value
}

export type Mark = 'pulse' | 'spin' | 'dot'

/** The state mark of a card: a pulsing dot (needs you), a small spinner (working) or a still dot. Decorative: the state is also a word. */
export function StateMark({ p, tone, kind }: { p: Palette; tone: Tone; kind: Mark }) {
  const reduce = useReduceMotion()
  const color = toneColors(p, tone).fg
  const t = useLoop(!reduce && kind !== 'dot', kind === 'spin' ? 900 : 1600, kind === 'spin')
  const hidden = { accessibilityElementsHidden: true, importantForAccessibility: 'no-hide-descendants' } as const
  if (kind === 'spin') {
    return <Animated.View {...hidden} style={{
      width: 16, height: 16, borderRadius: 8, borderWidth: 2, borderColor: p.line, borderTopColor: color,
      transform: [{ rotate: t.interpolate({ inputRange: [0, 1], outputRange: ['0deg', '360deg'] }) }],
    }} />
  }
  return (
    <View {...hidden} style={{ width: 16, height: 16, alignItems: 'center', justifyContent: 'center' }}>
      {kind === 'pulse' && <Animated.View style={{
        position: 'absolute', width: 16, height: 16, borderRadius: 8, backgroundColor: color,
        opacity: t.interpolate({ inputRange: [0, 1], outputRange: [0.4, 0] }),
        transform: [{ scale: t.interpolate({ inputRange: [0, 1], outputRange: [0.5, 1.3] }) }],
      }} />}
      <View style={{ width: 8, height: 8, borderRadius: 4, backgroundColor: color }} />
    </View>
  )
}

/** The card of the Inbox and of Bots: rounded, a state mark, a title, a status word, chips; it eases in on press. */
export function ListCard({ p, tone, mark, title, trailing, status, chips, badge, emphasis, onPress, label, hint }: {
  p: Palette; tone: Tone; mark: Mark; title: string; trailing?: string | null; status: string; chips: { text: string; mono?: boolean }[]
  badge?: number; emphasis?: 'warn' | 'accent'; onPress: () => void; label: string; hint?: string
}) {
  const reduce = useReduceMotion()
  const scale = useRef(new Animated.Value(1)).current
  const press = (to: number) => Animated.spring(scale, { toValue: to, speed: 40, bounciness: 0, useNativeDriver: true }).start()
  const ring = useLoop(!reduce && emphasis === 'warn', 2000, false)
  const edge = emphasis === 'warn' ? p.warn : emphasis === 'accent' ? p.accent : p.line
  return (
    <Animated.View style={{ transform: [{ scale }], marginHorizontal: space.lg, marginBottom: space.md }}>
      <Pressable accessibilityRole="button" accessibilityLabel={label} accessibilityHint={hint} onPress={onPress}
        onPressIn={() => press(0.98)} onPressOut={() => press(1)}
        style={({ pressed }) => ({
          minHeight: MIN_TARGET, borderRadius: 18, borderWidth: emphasis ? 1.5 : 1, borderColor: edge, padding: space.lg, gap: space.sm,
          backgroundColor: pressed ? p.surf2 : emphasis === 'warn' ? p.warnbg : p.surf,
        })}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
          <StateMark p={p} tone={tone} kind={mark} />
          <Text numberOfLines={1} style={{ flex: 1, color: p.fg, fontSize: 16.5, fontWeight: '600' }}>{title}</Text>
          {trailing ? <Text style={{ color: p.muted, fontSize: 12, fontFamily: MONO }}>{trailing}</Text> : null}
          {badge ? (
            <View style={{ minWidth: 24, height: 24, borderRadius: 12, backgroundColor: p.warn, alignItems: 'center', justifyContent: 'center' }}>
              <Text style={{ color: p.bg, fontWeight: '700', fontSize: 12, fontFamily: MONO }}>{badge}</Text>
            </View>
          ) : null}
        </View>
        <Text style={{ color: toneColors(p, tone).fg, fontSize: 13.5, fontWeight: '500' }}>{status}</Text>
        {chips.length > 0 && (
          <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: space.sm }}>
            {chips.map(chip => (
              <View key={chip.text} style={{ backgroundColor: p.surf2, borderRadius: radius.chip, paddingHorizontal: 10, paddingVertical: 4, maxWidth: '100%' }}>
                <Text numberOfLines={1} style={{ color: p.muted, fontSize: 12, fontFamily: chip.mono ? MONO : undefined }}>{chip.text}</Text>
              </View>
            ))}
          </View>
        )}
      </Pressable>
      {emphasis === 'warn' && <Animated.View pointerEvents="none" style={{
        position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, borderRadius: 18, borderWidth: 3, borderColor: p.warn,
        opacity: ring.interpolate({ inputRange: [0, 1], outputRange: [0, 0.35] }),
      }} />}
    </Animated.View>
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

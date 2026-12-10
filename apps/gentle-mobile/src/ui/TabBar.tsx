import { Pressable, Text, View } from 'react-native'
import { useBottomInset } from './hooks'
import { MONO } from './parts'
import type { Tab } from './router'
import { MIN_TARGET, radius, space, type Palette } from './theme'

const TABS: { tab: Tab; label: string }[] = [{ tab: 'home', label: 'Inbox' }, { tab: 'bots', label: 'Bots' }]

/** The bottom tab bar: Inbox (with the count of sessions that need you) and Bots. Each tab is a word, not only a colour. */
export function TabBar({ p, active, needsYou, onSelect }: { p: Palette; active: Tab; needsYou: number; onSelect: (tab: Tab) => void }) {
  const bottom = useBottomInset()
  return (
    <View accessibilityRole="tablist" style={{
      flexDirection: 'row', backgroundColor: p.surf, borderTopWidth: 1, borderTopColor: p.line,
      paddingTop: space.sm, paddingBottom: bottom, paddingHorizontal: space.lg,
    }}>
      {TABS.map(({ tab, label }) => {
        const selected = tab === active
        const badge = tab === 'home' ? needsYou : 0
        return (
          <Pressable key={tab} accessibilityRole="tab" accessibilityState={{ selected }}
            accessibilityLabel={badge > 0 ? `${label}, ${badge} need you` : label} onPress={() => onSelect(tab)}
            style={{ flex: 1, minHeight: MIN_TARGET, alignItems: 'center', justifyContent: 'center' }}>
            <View style={{
              flexDirection: 'row', alignItems: 'center', gap: space.sm, minHeight: 36, paddingHorizontal: 20,
              borderRadius: radius.sheet, backgroundColor: selected ? p.tint : 'transparent',
            }}>
              <Text style={{ color: selected ? p.accent : p.muted, fontSize: 15, fontWeight: selected ? '700' : '500' }}>{label}</Text>
              {badge > 0 && (
                <View style={{ minWidth: 20, height: 20, borderRadius: 10, paddingHorizontal: 5, backgroundColor: p.warn, alignItems: 'center', justifyContent: 'center' }}>
                  <Text style={{ color: p.bg, fontSize: 11.5, fontWeight: '700', fontFamily: MONO }}>{badge}</Text>
                </View>
              )}
            </View>
          </Pressable>
        )
      })}
    </View>
  )
}

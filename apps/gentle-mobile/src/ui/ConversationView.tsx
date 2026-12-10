import { memo, useEffect, useRef, useState } from 'react'
import { Animated, Pressable, ScrollView, Text, View, type ScrollViewInstance } from 'react-native'
import { followOnLines, unseen, type FeedState, type Follow } from './feed'
import { PREVIEW_LINES, followOnScrollEvent, parseBlocks, parseInline, toItems, type Item, type Segment } from './conversation'
import { MONO } from './parts'
import { radius, space, toneColors, type Palette, type Tone } from './theme'

const CARD = {
  running: { mark: '◌', word: 'running', tone: 'info' },
  done: { mark: '✓', word: 'done', tone: 'ok' },
  error: { mark: '✕', word: 'failed', tone: 'err' },
} as const satisfies Record<string, { mark: string; word: string; tone: Tone }>

function Inline({ p, source }: { p: Palette; source: string }) {
  const parts: Segment[] = parseInline(source)
  return (
    <Text selectable style={{ color: p.fg, fontSize: 15, lineHeight: 22 }}>
      {parts.map((s, i) => s.code
        ? <Text key={i} style={{ fontFamily: MONO, fontSize: 13.5, backgroundColor: p.surf2, color: p.accent }}>{` ${s.text} `}</Text>
        : s.text)}
    </Text>
  )
}

function Rich({ p, text }: { p: Palette; text: string }) {
  return (
    <View style={{ gap: space.sm }}>
      {parseBlocks(text).map((b, i) => b.code
        ? (
          <ScrollView key={i} horizontal showsHorizontalScrollIndicator={false}
            style={{ backgroundColor: p.bg, borderRadius: 12, borderWidth: 1, borderColor: p.line }} contentContainerStyle={{ padding: space.md }}>
            <Text selectable style={{ color: p.fg, fontFamily: MONO, fontSize: 12.5, lineHeight: 18 }}>{b.text}</Text>
          </ScrollView>
        )
        : <Inline key={i} p={p} source={b.text} />)}
    </View>
  )
}

function ToolCard({ p, item }: { p: Palette; item: Extract<Item, { kind: 'tool' }> }) {
  const [open, setOpen] = useState(false)
  const c = CARD[item.status]
  const { fg, bg } = toneColors(p, c.tone)
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={`Tool ${item.summary}, ${c.word}`} accessibilityState={{ expanded: open }}
      onPress={() => item.detail !== '' && setOpen(o => !o)}
      style={{ alignSelf: 'flex-start', maxWidth: '92%', backgroundColor: p.surf, borderRadius: 14, borderWidth: 1, borderColor: p.line, borderLeftWidth: 4, borderLeftColor: fg, paddingVertical: space.sm, paddingHorizontal: space.md, gap: space.xs }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
        <View style={{ width: 22, height: 22, borderRadius: 11, backgroundColor: bg, alignItems: 'center', justifyContent: 'center' }}>
          <Text style={{ color: fg, fontSize: 12, fontWeight: '700' }}>{c.mark}</Text>
        </View>
        <Text numberOfLines={open ? undefined : 1} style={{ flexShrink: 1, color: p.fg, fontFamily: MONO, fontSize: 12.5 }}>{item.summary}</Text>
        <Text style={{ color: fg, fontSize: 11.5, fontWeight: '600' }}>{c.word}</Text>
      </View>
      {open && <Text selectable style={{ color: p.muted, fontFamily: MONO, fontSize: 12 }}>{item.detail}</Text>}
    </Pressable>
  )
}

function Result({ p, item }: { p: Palette; item: Extract<Item, { kind: 'result' }> }) {
  const [all, setAll] = useState(false)
  return (
    <View style={{ alignSelf: 'flex-start', maxWidth: '94%', backgroundColor: p.surf2, borderRadius: 14, padding: space.md, gap: space.xs }}>
      <Text selectable numberOfLines={all ? undefined : PREVIEW_LINES} style={{ color: p.muted, fontFamily: MONO, fontSize: 12 }}>{item.text}</Text>
      {item.long && (
        <Pressable accessibilityRole="button" accessibilityState={{ expanded: all }} onPress={() => setAll(a => !a)} hitSlop={8}>
          <Text style={{ color: p.accent, fontSize: 12.5, fontWeight: '600' }}>{all ? 'Show less' : 'Show all'}</Text>
        </Pressable>
      )}
    </View>
  )
}

const ItemView = memo(function ItemView({ p, item }: { p: Palette; item: Item }) {
  switch (item.kind) {
    case 'user': return (
      <View style={{ alignSelf: 'flex-end', maxWidth: '85%', backgroundColor: p.tint, borderRadius: 20, borderBottomRightRadius: 6, paddingVertical: 10, paddingHorizontal: 14, borderWidth: 1, borderColor: p.line }}>
        <Text selectable style={{ color: p.fg, fontSize: 15, lineHeight: 22 }}>{item.text}</Text>
      </View>
    )
    case 'assistant': return (
      <View style={{ alignSelf: 'flex-start', maxWidth: '94%', backgroundColor: p.surf, borderRadius: 20, borderTopLeftRadius: 6, paddingVertical: 10, paddingHorizontal: 14 }}>
        <Rich p={p} text={item.text} />
      </View>
    )
    case 'result': return <Result p={p} item={item} />
    case 'tool': return <ToolCard p={p} item={item} />
    case 'note': return <Text style={{ color: p.muted, fontSize: 12.5, textAlign: 'center' }}>{item.text}</Text>
  }
})

/** Three dots that breathe while the agent works. */
function Working({ p }: { p: Palette }) {
  const pulse = useRef(new Animated.Value(0.3)).current
  useEffect(() => {
    const loop = Animated.loop(Animated.sequence([
      Animated.timing(pulse, { toValue: 1, duration: 600, useNativeDriver: true }),
      Animated.timing(pulse, { toValue: 0.3, duration: 600, useNativeDriver: true }),
    ]))
    loop.start()
    return () => loop.stop()
  }, [pulse])
  return (
    <Animated.View accessible accessibilityLabel="The agent is working" style={{ opacity: pulse, alignSelf: 'flex-start', flexDirection: 'row', gap: 5, backgroundColor: p.surf, borderRadius: 16, paddingVertical: 12, paddingHorizontal: 14 }}>
      {[0, 1, 2].map(i => <View key={i} style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: p.accent }} />)}
    </Animated.View>
  )
}

/** The messages of one session: bubbles, tool cards, smooth follow of the newest line, and a pill to jump back
 * to it once the reader has scrolled up. */
export function Conversation({ p, feed, ready }: { p: Palette; feed: FeedState; ready: boolean }) {
  const scroller = useRef<ScrollViewInstance>(null)
  const [follow, setFollow] = useState<Follow>({ following: true, seen: 0 })
  const followRef = useRef(follow)
  followRef.current = follow
  // True only while the reader's finger (or its fling) moves the list, never for the animated jump to the newest line.
  const byUser = useRef(false)
  useEffect(() => setFollow(f => followOnLines(f, feed.nextId)), [feed.nextId])

  const items = toItems(feed.lines)
  const working = feed.status === 'live' && feed.working === true
  const newCount = unseen(follow, feed.nextId)
  const jump = () => {
    setFollow({ following: true, seen: feed.nextId })
    scroller.current?.scrollToEnd({ animated: true })
  }

  return (
    <View style={{ flex: 1 }}>
      <ScrollView ref={scroller} scrollEventThrottle={32}
        contentContainerStyle={{ padding: space.lg, gap: space.md, flexGrow: 1, justifyContent: 'flex-end' }}
        onContentSizeChange={() => { if (followRef.current.following) scroller.current?.scrollToEnd({ animated: true }) }}
        onScrollBeginDrag={() => { byUser.current = true }}
        onScrollEndDrag={({ nativeEvent }) => { if (Math.abs(nativeEvent.velocity?.y ?? 0) < 0.05) byUser.current = false }}
        onMomentumScrollEnd={() => { byUser.current = false }}
        onScroll={({ nativeEvent: { contentOffset, contentSize, layoutMeasurement } }) => {
          const atBottom = contentOffset.y + layoutMeasurement.height >= contentSize.height - 24
          setFollow(f => followOnScrollEvent(f, { atBottom, byUser: byUser.current }, feed.nextId))
        }}>
        {feed.dropped && <Text style={{ color: p.muted, fontSize: 12.5, textAlign: 'center' }}>Earlier lines are not shown.</Text>}
        {items.map(item => <ItemView key={item.id} p={p} item={item} />)}
        {items.length === 0 && ready && feed.status === 'live' && (
          <Text style={{ color: p.muted, textAlign: 'center' }}>No lines yet. New activity appears here.</Text>
        )}
        {working && <Working p={p} />}
      </ScrollView>
      {!follow.following && (
        <Pressable accessibilityRole="button" accessibilityLabel={newCount > 0 ? `${newCount} new lines, jump to the latest` : 'Paused, jump to the latest'}
          onPress={jump}
          style={{ position: 'absolute', alignSelf: 'center', bottom: space.lg, minHeight: 40, paddingHorizontal: 16, borderRadius: radius.sheet, justifyContent: 'center', backgroundColor: p.accent }}>
          <Text style={{ color: p.on, fontWeight: '600', fontSize: 13.5 }}>{newCount > 0 ? `↓ ${newCount} new · Jump to latest` : '↓ Jump to latest'}</Text>
        </Pressable>
      )}
    </View>
  )
}

import { useCallback, useEffect, useRef, useState } from 'react'
import { Pressable, ScrollView, Text, View, type ScrollViewInstance } from 'react-native'
import type { MacRow } from '../reconnect-manager'
import { followOnLines, followOnScroll, unseen, type FeedState, type Follow, type Line } from './feed'
import { macStatus, rowsFrom } from './session-rows'
import { radius, space, type Palette, type Tone } from './theme'
import type { Responder } from '../approval-respond'
import { Composer } from './Composer'
import type { DraftStore } from './draft-store'
import { ApprovalSheet } from './ApprovalSheet'
import { noteFor, visibleNote, type ApprovalNote } from './approvals'
import { useBottomInset } from './hooks'
import { Banner, Chip, Header, MONO, Screen } from './parts'

const TOOL_MARK = { running: '…', done: '✓', error: '✗' } as const
const TOOL_WORD = { running: 'running', done: 'done', error: 'failed' } as const

function LineView({ p, line }: { p: Palette; line: Line }) {
  switch (line.kind) {
    case 'user': return (
      <View style={{ flexDirection: 'row', gap: 8, backgroundColor: p.tint, borderRadius: 12, padding: 12 }}>
        <Text style={{ color: p.accent, fontFamily: MONO, fontWeight: '700' }}>›</Text>
        <Text selectable style={{ flex: 1, color: p.fg, fontSize: 14 }}>{line.text}</Text>
      </View>
    )
    case 'assistant':
    case 'message': return (
      <View style={{ flexDirection: 'row', gap: 10 }}>
        <View style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: p.fg, marginTop: 8 }} />
        <Text selectable style={{ flex: 1, color: p.fg, fontSize: 14 }}>{line.text}</Text>
      </View>
    )
    case 'tool': return (
      <View accessible accessibilityLabel={`Tool ${line.name}, ${TOOL_WORD[line.status]}`}
        style={{ flexDirection: 'row', alignItems: 'center', gap: 8, minHeight: 36 }}>
        <Text style={{ color: line.status === 'error' ? p.err : line.status === 'done' ? p.ok : p.muted, width: 16 }}>{TOOL_MARK[line.status]}</Text>
        <Text style={{ color: p.fg, fontSize: 13, fontWeight: '600' }}>{line.name}</Text>
        <Text numberOfLines={1} style={{ flex: 1, color: p.muted, fontSize: 12, fontFamily: MONO }}>{line.args}</Text>
      </View>
    )
    case 'note': return <Text style={{ color: p.muted, fontSize: 12.5, textAlign: 'center' }}>{line.text}</Text>
  }
}

export function SessionScreen({ p, mac, sessionId, feed, now, responder, drafts, onBack, onClose, onDebugApproval }: {
  p: Palette; mac: MacRow; sessionId: string; feed: FeedState; now: number; responder: Responder; drafts: DraftStore; onBack: () => void; onClose: () => void
  /** Development builds only: put a fake approval into this feed. Absent in release. */
  onDebugApproval?: (kind: 'tool' | 'ask_user') => void
}) {
  const bottom = useBottomInset()
  // The one owner of the approval banner. It stays until a request with a new id appears (a reader who looks
  // later still learns why a request is gone); the sheet only reports into it through `onNote`.
  const [approvalNote, setApprovalNote] = useState<ApprovalNote | null>(null)
  const listedApprovals = useRef(feed.approvals)
  listedApprovals.current = feed.approvals
  const onNote = useCallback((text: string) => setApprovalNote(noteFor(text, listedApprovals.current)), [])
  const approvalText = visibleNote(approvalNote, feed.approvals)
  // Updater form: it judges the latest note, so a note set in this same commit is never the one dropped.
  useEffect(() => setApprovalNote(n => (n !== null && visibleNote(n, feed.approvals) === null ? null : n)), [feed.approvals])
  const { controller } = mac
  const state = controller.state
  const scroller = useRef<ScrollViewInstance>(null)
  const [follow, setFollow] = useState<Follow>({ following: true, seen: 0 })
  const followRef = useRef(follow)
  followRef.current = follow
  const close = useRef(onClose)
  close.current = onClose

  // Follow this session while the screen is open; the controller re-subscribes it after every reconnect.
  useEffect(() => {
    void controller.follow(sessionId)
    return () => { void controller.follow(null); close.current() }
  }, [controller, sessionId])
  useEffect(() => setFollow(f => followOnLines(f, feed.nextId)), [feed.nextId])

  const listed = state.kind === 'ready' ? state.sessions.find(s => s.id === sessionId) : undefined
  const gone = state.kind === 'ready' && !listed
  const summary = useRef({ title: sessionId.slice(0, 8), folder: null as string | null })
  if (listed) {
    const row = rowsFrom([listed], now)[0]
    summary.current = { title: row.title, folder: row.folder }
  }
  const status = macStatus(state)
  const chip: { text: string; tone: Tone } = state.kind !== 'ready' ? status
    : gone || feed.status === 'ended' ? { text: 'Ended', tone: 'idle' }
    : feed.status === 'live' ? { text: 'Live', tone: 'ok' }
    : { text: 'Loading', tone: 'info' }

  const newCount = unseen(follow, feed.nextId)
  const jump = () => {
    setFollow({ following: true, seen: feed.nextId })
    scroller.current?.scrollToEnd({ animated: true })
  }

  return (
    <Screen p={p}>
      <Header p={p} title={summary.current.title} subtitle={summary.current.folder} onBack={onBack}
        right={<View style={{ flexDirection: 'row', gap: space.xs, paddingRight: space.sm }}>
          {feed.status === 'live' && feed.working === true ? <Chip p={p} tone="info" text="Working" /> : null}
          <Chip p={p} tone={chip.tone} text={chip.text} />
        </View>} />
      {state.kind !== 'ready' && <Banner p={p} tone={status.tone}>{`${status.text}. Nothing from this session is kept on the phone; it reloads when the Mac answers.`}</Banner>}
      {gone && <Banner p={p} tone="idle">This session is no longer running on your Mac.</Banner>}
      {feed.notice && state.kind === 'ready' && <Banner p={p} tone="info">{feed.notice}</Banner>}
      {approvalText && <Banner p={p} tone="info">{approvalText}</Banner>}
      {feed.questionOpen && <Banner p={p} tone="warn">{`Waiting for you at the Mac${feed.prompt ? `: ${feed.prompt}` : ''}`}</Banner>}
      <View style={{ flex: 1 }}>
        <ScrollView ref={scroller} scrollEventThrottle={32}
          contentContainerStyle={{ padding: space.lg, gap: space.md, flexGrow: 1, justifyContent: 'flex-end' }}
          onContentSizeChange={() => { if (followRef.current.following) scroller.current?.scrollToEnd({ animated: false }) }}
          onScroll={({ nativeEvent: { contentOffset, contentSize, layoutMeasurement } }) =>
            setFollow(f => followOnScroll(f, contentOffset.y + layoutMeasurement.height >= contentSize.height - 24, feed.nextId))}>
          {feed.dropped && <Text style={{ color: p.muted, fontSize: 12.5, textAlign: 'center' }}>Earlier lines are not shown.</Text>}
          {feed.lines.map(line => <LineView key={line.id} p={p} line={line} />)}
          {feed.lines.length === 0 && state.kind === 'ready' && feed.status === 'live' && (
            <Text style={{ color: p.muted, textAlign: 'center' }}>No lines yet. New activity appears here.</Text>
          )}
        </ScrollView>
        {!follow.following && (
          <Pressable accessibilityRole="button" accessibilityLabel={newCount > 0 ? `${newCount} new lines, jump to the latest` : 'Paused, jump to the latest'}
            onPress={jump}
            style={{ position: 'absolute', right: space.lg, bottom: space.lg, minHeight: 40, paddingHorizontal: 16, borderRadius: radius.sheet, justifyContent: 'center', backgroundColor: p.accent }}>
            <Text style={{ color: p.on, fontWeight: '600', fontSize: 13.5 }}>{newCount > 0 ? `${newCount} new` : 'Paused'}</Text>
          </Pressable>
        )}
      </View>
      {__DEV__ && onDebugApproval && feed.status === 'live' && (
        <View style={{ flexDirection: 'row', justifyContent: 'center', gap: space.md, paddingTop: space.sm }}>
          <Pressable accessibilityRole="button" onPress={() => onDebugApproval('tool')}><Text style={{ color: p.info, fontSize: 12.5 }}>Debug: fake tool approval</Text></Pressable>
          <Pressable accessibilityRole="button" onPress={() => onDebugApproval('ask_user')}><Text style={{ color: p.info, fontSize: 12.5 }}>Debug: fake question</Text></Pressable>
        </View>
      )}
      {state.kind === 'ready' && !gone && feed.status !== 'ended'
        ? <Composer p={p} mac={mac} sessionId={sessionId} feed={feed} drafts={drafts} />
        : <Text style={{ color: p.muted, fontSize: 12.5, textAlign: 'center', paddingTop: space.sm, paddingBottom: bottom }}>
          Replies need a live session on a connected Mac.
        </Text>}
      {state.kind === 'ready' && feed.status !== 'ended' && (
        <ApprovalSheet p={p} mac={mac} sessionId={sessionId} approvals={feed.approvals} responder={responder} onNote={onNote} />
      )}
    </Screen>
  )
}

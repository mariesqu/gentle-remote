import { useCallback, useEffect, useRef, useState } from 'react'
import { Pressable, Text, View } from 'react-native'
import type { MacRow } from '../reconnect-manager'
import type { FeedState } from './feed'
import { Conversation } from './ConversationView'
import { statePill } from './conversation'
import { macStatus, rowsFrom } from './session-rows'
import { space, type Palette, type Tone } from './theme'
import type { Responder } from '../approval-respond'
import { Composer } from './Composer'
import type { DraftStore } from './draft-store'
import { ApprovalSheet } from './ApprovalSheet'
import { noteFor, visibleNote, type ApprovalNote } from './approvals'
import { useBottomInset } from './hooks'
import { Banner, Chip, Header, Screen } from './parts'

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
  // Development builds only: a long press on the header reveals the debug buttons, so a recording never shows them.
  const [debugOpen, setDebugOpen] = useState(false)
  const close = useRef(onClose)
  close.current = onClose

  // Follow this session while the screen is open; the controller re-subscribes it after every reconnect.
  useEffect(() => {
    void controller.follow(sessionId)
    return () => { void controller.follow(null); close.current() }
  }, [controller, sessionId])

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
    : feed.status === 'live' ? statePill(feed)
    : { text: 'Loading', tone: 'info' }

  return (
    <Screen p={p}>
      <Pressable accessible={false} onLongPress={__DEV__ ? () => setDebugOpen(o => !o) : undefined}>
        <Header p={p} title={summary.current.title} subtitle={summary.current.folder} onBack={onBack}
          right={<View style={{ paddingRight: space.sm }}><Chip p={p} tone={chip.tone} text={chip.text} /></View>} />
      </Pressable>
      {state.kind !== 'ready' && <Banner p={p} tone={status.tone}>{`${status.text}. Nothing from this session is kept on the phone; it reloads when the Mac answers.`}</Banner>}
      {gone && <Banner p={p} tone="idle">This session is no longer running on your Mac.</Banner>}
      {feed.notice && state.kind === 'ready' && <Banner p={p} tone="info">{feed.notice}</Banner>}
      {approvalText && <Banner p={p} tone="info">{approvalText}</Banner>}
      {feed.questionOpen && <Banner p={p} tone="warn">{`Waiting for you at the Mac${feed.prompt ? `: ${feed.prompt}` : ''}`}</Banner>}
      <Conversation p={p} feed={feed} ready={state.kind === 'ready'} />
      {__DEV__ && debugOpen && onDebugApproval && feed.status === 'live' && (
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

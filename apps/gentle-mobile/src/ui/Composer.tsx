import { useEffect, useRef, useState } from 'react'
import { KeyboardAvoidingView, Pressable, Text, TextInput, View } from 'react-native'
import { MAX_PROMPT_BYTES, invalidMessage, validatePrompt, type Sender } from '../prompt-send'
import type { MacRow } from '../reconnect-manager'
import type { FeedState } from './feed'
import { useBottomInset } from './hooks'
import { MIN_TARGET, radius, space, type Palette } from './theme'

/** Show the byte counter once the text is this close to the host's limit. */
const COUNTER_FROM = 3500

/** Why the box cannot send right now, or null when it can. */
export function blockedReason(feed: Pick<FeedState, 'status' | 'working' | 'questionOpen' | 'epoch' | 'revision'>): string | null {
  if (feed.status !== 'live' || feed.epoch === null || feed.revision === null) return 'Replies are available once the session is live.'
  if (feed.questionOpen) return 'A question is waiting for you. Answer it first.'
  if (feed.working === true) return 'The Mac is working. You can reply when it is idle.'
  return null
}

/** The reply box: typed text, signed with the fingerprint (or the PIN) once per send, then written by the Mac
 * into the live session. Signing, sending and retrying belong to the session-level `sender`. */
export function Composer({ p, mac, sessionId, feed, sender }: { p: Palette; mac: MacRow; sessionId: string; feed: FeedState; sender: Sender }) {
  const bottom = useBottomInset()
  const [text, setText] = useState('')
  const [sending, setSending] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const alive = useRef(true)
  useEffect(() => () => { alive.current = false }, [])

  const blocked = blockedReason(feed)
  const check = validatePrompt(text)
  const bytes = check.ok ? check.bytes : check.bytes ?? new TextEncoder().encode(text).length
  const canSend = blocked === null && !sending && check.ok
  const hint = sending ? 'Sending…' : blocked ?? note ?? (!check.ok && text !== '' ? invalidMessage(check) : null)

  const send = () => {
    if (!canSend || feed.epoch === null || feed.revision === null) return
    setSending(true)
    setNote(null)
    void sender.send({ conn: mac.conn, sessionId, approveAlias: mac.approve, hostKeyB64: mac.hostKeyB64 }, { epoch: feed.epoch, revision: feed.revision }, text).then(outcome => {
      if (!alive.current) return
      setSending(false)
      setNote(outcome.message)
      if (outcome.sent) setText('')
    })
  }

  return (
    <KeyboardAvoidingView behavior="padding">
      <View style={{ paddingHorizontal: space.md, paddingTop: space.sm, paddingBottom: Math.max(bottom, space.sm), gap: space.xs, borderTopWidth: 1, borderTopColor: p.line }}>
        {hint && <Text accessibilityLiveRegion="polite" style={{ color: p.muted, fontSize: 12.5 }}>{hint}</Text>}
        <View style={{ flexDirection: 'row', alignItems: 'flex-end', gap: space.sm }}>
          <TextInput value={text} onChangeText={value => { setText(value); setNote(null) }} multiline editable={!sending && blocked === null}
            accessibilityLabel="Reply to this session" placeholder="Reply to this session" placeholderTextColor={p.muted}
            style={{ flex: 1, maxHeight: 140, minHeight: MIN_TARGET, color: p.fg, fontSize: 15, backgroundColor: p.surf, borderRadius: radius.sheet, paddingHorizontal: 14, paddingVertical: 10 }} />
          <Pressable accessibilityRole="button" accessibilityLabel="Send reply" accessibilityState={{ disabled: !canSend }} disabled={!canSend} onPress={send}
            style={{ minHeight: MIN_TARGET, minWidth: MIN_TARGET + 16, paddingHorizontal: 16, borderRadius: radius.sheet, alignItems: 'center', justifyContent: 'center', backgroundColor: canSend ? p.accent : p.surf2 }}>
            <Text style={{ color: canSend ? p.on : p.muted, fontWeight: '600', fontSize: 14 }}>Send</Text>
          </Pressable>
        </View>
        {bytes >= COUNTER_FROM && (
          <Text style={{ color: bytes > MAX_PROMPT_BYTES ? p.err : p.muted, fontSize: 12, textAlign: 'right' }}>{`${bytes} / ${MAX_PROMPT_BYTES} bytes`}</Text>
        )}
      </View>
    </KeyboardAvoidingView>
  )
}

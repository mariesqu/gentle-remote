import { useEffect, useState } from 'react'
import { KeyboardAvoidingView, Pressable, Text, TextInput, View } from 'react-native'
import { scopeOf } from '../approval-respond'
import { MAX_PROMPT_BYTES, invalidMessage, validatePrompt } from '../prompt-send'
import type { MacRow } from '../reconnect-manager'
import { blockedReason } from './composer-gate'
import type { DraftStore } from './draft-store'
import type { FeedState } from './feed'
import { useBottomInset } from './hooks'
import { MIN_TARGET, radius, space, type Palette } from './theme'

/** Show the byte counter once the text is this close to the host's limit. */
const COUNTER_FROM = 3500

/** The reply box: typed text, signed with the fingerprint (or the PIN) once per send, then written by the Mac
 * into the live session. The text, the send in flight and its outcome live in the session-level `drafts`
 * (a reconnect unmounts this box); signing, sending and retrying belong to the `sender` behind it. */
export function Composer({ p, mac, sessionId, feed, drafts }: { p: Palette; mac: MacRow; sessionId: string; feed: FeedState; drafts: DraftStore }) {
  const bottom = useBottomInset()
  const scope = scopeOf(mac.conn, sessionId)
  const [, rerender] = useState(0)
  useEffect(() => drafts.subscribe(scope, () => rerender(n => n + 1)), [drafts, scope])
  const { text, sending, note } = drafts.get(scope)

  const blocked = blockedReason(feed)
  const check = validatePrompt(text)
  const bytes = check.ok ? check.bytes : check.bytes ?? new TextEncoder().encode(text).length
  const canSend = blocked === null && !sending && check.ok
  const hint = sending ? 'Sending…' : blocked ?? note ?? (!check.ok && text !== '' ? invalidMessage(check) : null)

  const send = () => {
    if (!canSend || feed.epoch === null || feed.revision === null) return
    void drafts.send(scope, { conn: mac.conn, sessionId, approveAlias: mac.approve, hostKeyB64: mac.hostKeyB64 }, { epoch: feed.epoch, revision: feed.revision })
  }

  return (
    <KeyboardAvoidingView behavior="padding">
      <View style={{ paddingHorizontal: space.md, paddingTop: space.sm, paddingBottom: Math.max(bottom, space.sm), gap: space.xs, borderTopWidth: 1, borderTopColor: p.line }}>
        {hint && <Text accessibilityLiveRegion="polite" style={{ color: p.muted, fontSize: 12.5 }}>{hint}</Text>}
        <View style={{ flexDirection: 'row', alignItems: 'flex-end', gap: space.sm }}>
          <TextInput value={text} onChangeText={value => drafts.setText(scope, value)} multiline editable={!sending && blocked === null}
            accessibilityLabel="Reply to this session" placeholder="Reply to this session" placeholderTextColor={p.muted}
            style={{ flex: 1, maxHeight: 140, minHeight: MIN_TARGET, color: p.fg, fontSize: 15, backgroundColor: p.surf, borderRadius: radius.sheet, borderWidth: 1, borderColor: p.line, paddingHorizontal: 16, paddingVertical: 10 }} />
          <Pressable accessibilityRole="button" accessibilityLabel="Send reply" accessibilityState={{ disabled: !canSend }} disabled={!canSend} onPress={send}
            style={{ width: MIN_TARGET, height: MIN_TARGET, borderRadius: MIN_TARGET / 2, alignItems: 'center', justifyContent: 'center', backgroundColor: canSend ? p.accent : p.surf2 }}>
            <Text style={{ color: canSend ? p.on : p.muted, fontWeight: '700', fontSize: 20 }}>{sending ? '…' : '↑'}</Text>
          </Pressable>
        </View>
        {bytes >= COUNTER_FROM && (
          <Text style={{ color: bytes > MAX_PROMPT_BYTES ? p.err : p.muted, fontSize: 12, textAlign: 'right' }}>{`${bytes} / ${MAX_PROMPT_BYTES} bytes`}</Text>
        )}
      </View>
    </KeyboardAvoidingView>
  )
}

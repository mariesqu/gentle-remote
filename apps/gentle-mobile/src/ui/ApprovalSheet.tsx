import { useEffect, useMemo, useRef, useState } from 'react'
import { Pressable, ScrollView, Text, View, useWindowDimensions } from 'react-native'
import { CANT_VERIFY, createResponder, type Outcome } from '../approval-respond'
import { signApproval } from '../keystore'
import { setTimer } from '../native-timers'
import type { Decision } from '../phone-request'
import type { MacRow } from '../reconnect-manager'
import { backStack } from './back'
import { endedNote, pending, type Approval } from './approvals'
import { useBottomInset, useNow } from './hooks'
import { Chip, MONO } from './parts'
import { MIN_TARGET, radius, space, type Palette } from './theme'

/** The pending request, exactly as the Mac shows it (never shortened: the box scrolls), answered with the
 * fingerprint (or the PIN) behind a per-use prompt. The message is selectable monospace text. Always mounted
 * while connected, so it can say why a request that was on screen is gone (`onNote`). */
export function ApprovalSheet({ p, mac, sessionId, approvals, onNote }: {
  p: Palette; mac: MacRow; sessionId: string; approvals: readonly Approval[]; onNote: (message: string) => void
}) {
  const now = useNow(approvals.length > 0 ? 1000 : 60_000)
  const bottom = useBottomInset()
  const { height } = useWindowDimensions()
  const macRef = useRef(mac)
  macRef.current = mac
  const [dismissed, setDismissed] = useState<ReadonlySet<string>>(new Set())
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const responder = useMemo(() => createResponder({
    sign: (alias, message, prompt) => signApproval(alias, message, prompt),
    send: params => macRef.current.controller.respond(params),
    sleep: ms => new Promise<void>(resolve => { setTimer(resolve, ms) }),
  }), [])

  const open = pending(approvals, now).filter(a => !dismissed.has(a.requestId))
  const current = open[0]
  const currentId = current?.requestId
  useEffect(() => setNote(null), [currentId])

  // A request that was shown and then ended without this phone answering it (expired, or closed by the Mac)
  // leaves a note, never a silent disappearance. While an answer is in flight its own outcome speaks.
  const shown = useRef(new Map<string, Approval>())
  useEffect(() => { if (current) shown.current.set(current.requestId, current) })
  useEffect(() => {
    if (busy) return
    for (const [id, item] of shown.current) {
      if (dismissed.has(id)) { shown.current.delete(id); continue }
      const text = endedNote(item, approvals.some(a => a.requestId === id), now)
      if (text === null) continue
      shown.current.delete(id)
      onNote(text)
    }
  }, [approvals, now, dismissed, busy])

  // Hardware back closes the sheet first (the request stays open at the Mac) instead of leaving the screen:
  // Root's single back listener asks the back stack before it asks the router.
  useEffect(() => {
    if (!currentId) return
    return backStack.push(() => {
      if (!busy) setDismissed(before => new Set(before).add(currentId))
      return true
    })
  }, [currentId, busy])
  if (!current) return null

  const finish = (item: Approval, outcome: Outcome) => {
    if (outcome.close) {
      setDismissed(before => new Set(before).add(item.requestId))
      if (outcome.message) onNote(outcome.message)
    } else setNote(outcome.message)
  }
  const answer = async (decision: Decision) => {
    if (busy) return
    setBusy(true)
    setNote(null)
    try { finish(current, await responder.respond({ sessionId, approveAlias: mac.approve, hostKeyB64: mac.hostKeyB64 }, current, decision)) } finally { setBusy(false) }
  }

  const left = Math.max(0, current.expires - Math.floor(now / 1000))
  const box = { maxHeight: Math.max(160, height * 0.4), flexGrow: 0, backgroundColor: p.surf2, borderRadius: 12 } as const
  return (
    <View style={{ position: 'absolute', left: 0, right: 0, top: 0, bottom: 0, justifyContent: 'flex-end', backgroundColor: p.scrim }}>
      <View accessibilityViewIsModal style={{
        backgroundColor: p.surf, borderTopLeftRadius: radius.sheet, borderTopRightRadius: radius.sheet,
        padding: space.lg, paddingBottom: bottom, gap: space.md, maxHeight: height * 0.9,
      }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: space.sm }}>
          <Chip p={p} tone="warn" text={current.kind === 'tool' ? 'Permission' : 'Question'} />
          {open.length > 1 && <Chip p={p} tone="idle" text={`1 of ${open.length}`} />}
          <Text style={{ flex: 1, color: p.muted, fontSize: 12.5, textAlign: 'right' }}>{`Expires in ${left}s`}</Text>
        </View>
        {!current.verified ? (
          <>
            <Text accessibilityLiveRegion="polite" style={{ color: p.err, fontSize: 15, fontWeight: '600' }}>{CANT_VERIFY}</Text>
            <Action p={p} label="Dismiss" tone="quiet" onPress={() => setDismissed(before => new Set(before).add(current.requestId))} />
          </>
        ) : (
          <>
            {current.tool !== null && <Text style={{ color: p.fg, fontFamily: MONO, fontSize: 15, fontWeight: '700' }}>{current.tool}</Text>}
            <Text accessibilityRole="header" style={{ color: p.fg, fontSize: 17, fontWeight: '600' }}>{current.title}</Text>
            <ScrollView style={box} contentContainerStyle={{ padding: space.md }} persistentScrollbar nestedScrollEnabled>
              <Text selectable style={{ color: p.fg, fontFamily: MONO, fontSize: 13 }}>{current.message}</Text>
            </ScrollView>
            {current.kind === 'tool' ? (
              <View style={{ flexDirection: 'row', gap: space.md }}>
                <Action p={p} label="Deny" tone="quiet" inRow disabled={busy} onPress={() => void answer({ kind: 'deny' })} />
                <Action p={p} label="Approve" tone="primary" inRow disabled={busy} onPress={() => void answer({ kind: 'allow_once' })} />
              </View>
            ) : (
              <ScrollView style={{ flexGrow: 0, maxHeight: height * 0.35 }} contentContainerStyle={{ gap: space.sm }} nestedScrollEnabled>
                {current.options.map((option, index) => (
                  <Action key={index} p={p} label={option} tone="primary" disabled={busy} onPress={() => void answer({ kind: 'answer', index })} />
                ))}
              </ScrollView>
            )}
            <Text accessibilityLiveRegion="polite" style={{ color: p.muted, fontSize: 12.5, textAlign: 'center' }}>
              {busy ? 'Waiting for your fingerprint or PIN…' : note ?? 'Fingerprint, or your PIN as backup.'}
            </Text>
          </>
        )}
      </View>
    </View>
  )
}

function Action({ p, label, tone, inRow, disabled, onPress }: {
  p: Palette; label: string; tone: 'primary' | 'quiet'; inRow?: boolean; disabled?: boolean; onPress: () => void
}) {
  const primary = tone === 'primary' && !disabled
  return (
    <Pressable accessibilityRole="button" accessibilityState={{ disabled: !!disabled }} disabled={disabled} onPress={onPress}
      style={{
        ...(inRow ? { flex: 1 } : {}), minHeight: MIN_TARGET + 4, paddingHorizontal: 16, paddingVertical: 10, borderRadius: radius.control,
        justifyContent: 'center', backgroundColor: primary ? p.accent : p.surf2,
      }}>
      <Text style={{ color: primary ? p.on : disabled ? p.muted : p.fg, fontWeight: '600', fontSize: 14.5, textAlign: 'center' }}>{label}</Text>
    </Pressable>
  )
}

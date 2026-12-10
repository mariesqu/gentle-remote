import { useEffect, useMemo, useReducer, useRef, useState, type ReactNode } from 'react'
import { Alert, AppState, BackHandler, ScrollView, StatusBar, useColorScheme, View } from 'react-native'
import AsyncStorage from '@react-native-async-storage/async-storage'
import { createResponder } from '../approval-respond'
import { createSender } from '../prompt-send'
import { createDraftStore } from './draft-store'
import { signApproval } from '../keystore'
import { forgetPairing } from '../forget-pairing'
import { setTimer } from '../native-timers'
import { resyncSession, type Reconnect } from '../reconnect-core'
import { backStack } from './back'
import { createFeedStore, type FeedStore } from './feed-store'
import { emptyFeed } from './feed'
import { BotsScreen } from './BotsScreen'
import type { MacRow } from '../reconnect-manager'
import { HomeScreen, liveSessions } from './HomeScreen'
import { needsYouCount } from './inbox'
import { TabBar } from './TabBar'
import { createHomeRefresh, isForeground } from './home-refresh'
import { useNow, useRerender, useTheme } from './hooks'
import { planKnown, type KnownStatus } from './known-sync'
import { createLastKnown, type KnownList } from './last-known'
import { Header, Screen } from './parts'
import { canGoBack, current, dropMissing, initial, isTabRoute, reduce } from './router'
import { SessionScreen } from './SessionScreen'

/** The main UI: the Mac and session list, the live view, the pairing view, and (dev only) the debug screen. */
export function MainUi({ reconnect, debug, pair, linkSeq }: {
  reconnect: Reconnect; debug: ReactNode | null; pair: ReactNode
  /** Changes when a pairing link arrives: the pairing screen opens (it takes the link itself). */
  linkSeq: number | null
}) {
  const p = useTheme()
  const scheme = useColorScheme()
  const now = useNow()
  useRerender(reconnect.manager.subscribe)
  const [rawStack, dispatch] = useReducer(reduce, initial)
  const macs = reconnect.manager.rows()
  const stack = dropMissing(rawStack, new Set(macs.map(mac => mac.conn)))
  const stackRef = useRef(stack)
  stackRef.current = stack

  // A pairing link opens the pairing screen, from home or from a session.
  useEffect(() => { if (linkSeq !== null) dispatch({ type: 'push', route: { name: 'pair' } }) }, [linkSeq])

  // The home list is fetched again every 10 s while home is on screen and the app is in the foreground:
  // nothing pushes a session starting, ending or changing state.
  const refresher = useRef<ReturnType<typeof createHomeRefresh> | null>(null)
  useEffect(() => {
    const refresh = createHomeRefresh({
      targets: () => reconnect.manager.rows().map(mac => ({
        conn: mac.conn, ready: () => mac.controller.state.kind === 'ready', refresh: () => mac.controller.refreshSessions(),
      })),
    })
    refresher.current = refresh
    refresh.setForeground(isForeground(AppState.currentState ?? 'active'))
    const subscription = AppState.addEventListener('change', state => refresh.setForeground(isForeground(state)))
    return () => { subscription.remove(); refresh.dispose(); refresher.current = null }
  }, [reconnect])
  // Inbox and Bots both show the Inbox badge, so both keep the list fresh.
  const onTab = isTabRoute(current(stack))
  useEffect(() => refresher.current?.setVisible(onTab), [onTab, reconnect])

  // The feeds live in memory only, for as long as this UI is mounted. A gap the phone detects is recovered
  // by following the session again (the host resyncs only on its own overflow).
  const [feeds, setFeeds] = useState<FeedStore | null>(null)
  useEffect(() => {
    const store = createFeedStore(reconnect.frames, { resync: (conn, sessionId) => resyncSession(reconnect.manager, conn, sessionId) })
    setFeeds(store)
    return () => { store.dispose(); setFeeds(null) }
  }, [reconnect])
  useRerender(feeds?.subscribe ?? null)

  // The last-known list: saved while a Mac is live, shown while it is being reached again, and forgotten
  // when the Mac is gone from the records or its trust is broken.
  // The approval answers live here, not in a sheet: a signed request and any answer in flight survive the
  // sheet unmounting on a reconnect, and an outcome reaches whichever sheet is mounted.
  const responder = useMemo(() => createResponder({
    sign: (alias, message, prompt) => signApproval(alias, message, prompt),
    send: (params, ctx) => {
      const target = reconnect.manager.rows().find(row => row.conn === ctx.conn)
      if (!target) return Promise.reject(Object.assign(new Error('No such Mac'), { code: 'closed' }))
      return target.controller.respond(params)
    },
    sleep: ms => new Promise<void>(resolve => { setTimer(resolve, ms) }),
  }), [reconnect])

  const sender = useMemo(() => createSender({
    sign: (alias, message, prompt) => signApproval(alias, message, prompt),
    send: (params, ctx) => {
      const target = reconnect.manager.rows().find(row => row.conn === ctx.conn)
      if (!target) return Promise.reject(Object.assign(new Error('No such Mac'), { code: 'closed' }))
      return target.controller.prompt(params)
    },
    sleep: ms => new Promise<void>(resolve => { setTimer(resolve, ms) }),
  }), [reconnect])

  // Reply drafts live here for the same reason: a reconnect unmounts the screen, never the typed text or a send.
  const drafts = useMemo(() => createDraftStore(sender), [sender])

  const lastKnown = useMemo(() => createLastKnown(AsyncStorage), [])
  const [known, setKnown] = useState<Record<string, KnownList | null | undefined>>({})
  const status = useRef(new Map<string, KnownStatus>())
  const loading = useRef(new Set<string>())
  useEffect(() => {
    // Lists of Macs that went away while the app was closed (this UI mounts only once a Mac exists).
    if (macs.length > 0) void lastKnown.prune(macs.map(mac => mac.conn))
  }, [lastKnown])
  useEffect(() => {
    const { plan, after } = planKnown(status.current, macs.map(mac => ({ conn: mac.conn, state: mac.controller.state })))
    status.current = after
    // A result that arrives after the Mac was forgotten (or removed) is dropped.
    const stillKept = (conn: string) => {
      const now = status.current.get(conn)
      return now !== undefined && now !== 'forgotten'
    }
    for (const mac of macs) {
      const state = mac.controller.state
      if (plan.save.includes(mac.conn) && state.kind === 'ready') void lastKnown.save(mac.conn, state.sessions)
    }
    for (const conn of plan.flush) {
      void lastKnown.flush(conn).then(list => { if (list && stillKept(conn)) setKnown(before => ({ ...before, [conn]: list })) })
    }
    for (const conn of plan.forget) {
      loading.current.delete(conn)
      void lastKnown.forget(conn)
      setKnown(before => { const { [conn]: _gone, ...rest } = before; return rest })
    }
    for (const mac of macs) {
      if (after.get(mac.conn) !== 'other' || known[mac.conn] !== undefined || loading.current.has(mac.conn)) continue
      loading.current.add(mac.conn)
      void lastKnown.load(mac.conn)
        .then(list => { if (stillKept(mac.conn)) setKnown(before => ({ ...before, [mac.conn]: list })) })
        .finally(() => loading.current.delete(mac.conn))
    }
  })

  useEffect(() => {
    // The one back listener of the app: an open sheet (or anything else on top) is asked first.
    const subscription = BackHandler.addEventListener('hardwareBackPress', () => {
      if (backStack.handle()) return true
      if (!canGoBack(stackRef.current)) return false
      dispatch({ type: 'pop' })
      return true
    })
    return () => subscription.remove()
  }, [])

  const back = () => dispatch({ type: 'pop' })
  // Forget asks first. The Mac itself is not contacted, so the text says how to remove the phone there.
  const confirmForget = (target: MacRow) => Alert.alert(
    'Forget this Mac?',
    'This phone will stop connecting to it. To remove the phone on the Mac too, run gentle-remote revoke there.',
    [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Forget', style: 'destructive',
        onPress: () => {
          forgetPairing(target.conn, reconnect.manager).catch(() => {
            Alert.alert('Could not forget this Mac', 'Some of its saved data could not be removed. Try again.')
          })
        },
      },
    ],
  )
  const route = current(stack)
  // The tab bar belongs to the two top-level screens; sessions, pairing and debug cover it.
  const showTabs = isTabRoute(route)
  const mac = route.name === 'session' ? macs.find(m => m.conn === route.conn) : undefined
  let screen: ReactNode
  if (route.name === 'session' && mac) {
    screen = (
      <SessionScreen key={route.conn + route.sessionId} p={p} mac={mac} sessionId={route.sessionId} now={now} responder={responder} drafts={drafts}
        feed={feeds?.get(mac.conn, route.sessionId) ?? emptyFeed} onBack={back}
        onClose={() => feeds?.drop(mac.conn, route.sessionId)}
        onDebugApproval={__DEV__ ? kind => { feeds?.debugApproval(mac.conn, route.sessionId, kind) } : undefined} />
    )
  } else if (route.name === 'debug' && debug) {
    screen = (
      <Screen p={p}>
        <Header p={p} title="Debug" onBack={back} />
        <ScrollView contentContainerStyle={{ flexGrow: 1 }}>{debug}</ScrollView>
      </Screen>
    )
  } else if (route.name === 'pair') {
    screen = (
      <Screen p={p}>
        <Header p={p} title="Pair a Mac" onBack={back} />
        <ScrollView contentContainerStyle={{ flexGrow: 1 }} keyboardShouldPersistTaps="handled">{pair}</ScrollView>
      </Screen>
    )
  } else if (route.name === 'bots') {
    screen = <BotsScreen p={p} />
  } else {
    screen = (
      <HomeScreen p={p} macs={macs} known={known} now={now}
        onOpen={(conn, sessionId) => dispatch({ type: 'push', route: { name: 'session', conn, sessionId } })}
        onPair={() => dispatch({ type: 'push', route: { name: 'pair' } })}
        onForget={confirmForget}
        onDebug={debug ? () => dispatch({ type: 'push', route: { name: 'debug' } }) : null} />
    )
  }
  return (
    <>
      <StatusBar barStyle={scheme === 'dark' ? 'light-content' : 'dark-content'} />
      <View style={{ flex: 1 }}>
        <View style={{ flex: 1 }}>{screen}</View>
        {showTabs && <TabBar p={p} active={route.name === 'bots' ? 'bots' : 'home'} needsYou={needsYouCount(liveSessions(macs))}
          onSelect={tab => dispatch({ type: 'tab', tab })} />}
      </View>
    </>
  )
}

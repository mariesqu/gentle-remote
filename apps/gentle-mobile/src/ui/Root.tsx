import { useEffect, useMemo, useReducer, useRef, useState, type ReactNode } from 'react'
import { BackHandler, ScrollView, StatusBar, useColorScheme } from 'react-native'
import AsyncStorage from '@react-native-async-storage/async-storage'
import type { Reconnect } from '../reconnect-core'
import { createFeedStore, type FeedStore } from './feed-store'
import { emptyFeed } from './feed'
import { HomeScreen } from './HomeScreen'
import { useNow, useRerender, useTheme } from './hooks'
import { createLastKnown, type KnownList } from './last-known'
import { Header, Screen } from './parts'
import { canGoBack, current, dropMissing, initial, reduce } from './router'
import { SessionScreen } from './SessionScreen'

/** The main UI: the Mac and session list, the live view, and (dev only) the debug screen. */
export function MainUi({ reconnect, debug }: { reconnect: Reconnect; debug: ReactNode | null }) {
  const p = useTheme()
  const scheme = useColorScheme()
  const now = useNow()
  useRerender(reconnect.manager.subscribe)
  const [rawStack, dispatch] = useReducer(reduce, initial)
  const macs = reconnect.manager.rows()
  const stack = dropMissing(rawStack, new Set(macs.map(mac => mac.conn)))
  const stackRef = useRef(stack)
  stackRef.current = stack

  // The feeds live in memory only, for as long as this UI is mounted.
  const [feeds, setFeeds] = useState<FeedStore | null>(null)
  useEffect(() => {
    const store = createFeedStore(reconnect.frames)
    setFeeds(store)
    return () => { store.dispose(); setFeeds(null) }
  }, [reconnect])
  useRerender(feeds?.subscribe ?? null)

  // The last-known list: saved while a Mac is live, shown while it is being reached again.
  const lastKnown = useMemo(() => createLastKnown(AsyncStorage), [])
  const [known, setKnown] = useState<Record<string, KnownList | null | undefined>>({})
  const wasLive = useRef(new Map<string, boolean>())
  const loading = useRef(new Set<string>())
  useEffect(() => {
    for (const mac of macs) {
      const state = mac.controller.state
      const live = state.kind === 'ready'
      const store = (list: KnownList | null) => setKnown(before => ({ ...before, [mac.conn]: list }))
      if (state.kind === 'ready') void lastKnown.save(mac.conn, state.sessions)
      else if (wasLive.current.get(mac.conn)) void lastKnown.flush(mac.conn).then(list => list && store(list))
      if (!live && known[mac.conn] === undefined && !loading.current.has(mac.conn)) {
        loading.current.add(mac.conn)
        void lastKnown.load(mac.conn).then(store).finally(() => loading.current.delete(mac.conn))
      }
      wasLive.current.set(mac.conn, live)
    }
  })

  useEffect(() => {
    const subscription = BackHandler.addEventListener('hardwareBackPress', () => {
      if (!canGoBack(stackRef.current)) return false
      dispatch({ type: 'pop' })
      return true
    })
    return () => subscription.remove()
  }, [])

  const back = () => dispatch({ type: 'pop' })
  const route = current(stack)
  const mac = route.name === 'session' ? macs.find(m => m.conn === route.conn) : undefined
  let screen: ReactNode
  if (route.name === 'session' && mac) {
    screen = (
      <SessionScreen key={route.conn + route.sessionId} p={p} mac={mac} sessionId={route.sessionId} now={now}
        feed={feeds?.get(mac.label, route.sessionId) ?? emptyFeed} onBack={back}
        onClose={() => feeds?.drop(mac.label, route.sessionId)} />
    )
  } else if (route.name === 'debug' && debug) {
    screen = (
      <Screen p={p}>
        <Header p={p} title="Debug" onBack={back} />
        <ScrollView contentContainerStyle={{ flexGrow: 1 }}>{debug}</ScrollView>
      </Screen>
    )
  } else {
    screen = (
      <HomeScreen p={p} macs={macs} known={known} now={now}
        onOpen={(conn, sessionId) => dispatch({ type: 'push', route: { name: 'session', conn, sessionId } })}
        onDebug={debug ? () => dispatch({ type: 'push', route: { name: 'debug' } }) : null} />
    )
  }
  return (
    <>
      <StatusBar barStyle={scheme === 'dark' ? 'light-content' : 'dark-content'} />
      {screen}
    </>
  )
}

import { useEffect, useRef, useState } from 'react'
import { Button, Linking, Text, TextInput, View } from 'react-native'
import { CameraView, useCameraPermissions } from 'expo-camera'
import { linkGate, oneShot, pairingLinkFrom } from './pairing-link'
import { runSelfCheck } from './self-check'
import { ReconnectDebug } from './ReconnectDebug'
import { mountExclusive, newGate, type Reconnect } from './reconnect-core'
import { createLinkInbox } from './ui/link-inbox'
import { MainUi } from './ui/Root'

// Reconnect instances never overlap (a StrictMode remount included): the next one starts only after the
// previous one has finished disposing, so the native service is never stopped under a live instance.
const reconnectGate = newGate()

function PairingDebug({ ready, onPaired, incoming, onTaken }: {
  ready: boolean | null; onPaired: () => void
  /** A pairing link the app received (at any time, on any screen). Prefill only; Connect stays a tap. */
  incoming: string | null; onTaken: () => void
}) {
  const [code, setCode] = useState('')
  const [label, setLabel] = useState('')
  const [status, setStatus] = useState('')
  const [connecting, setConnecting] = useState(false)
  const [paired, setPaired] = useState(false)
  const locked = ready !== true || connecting || paired
  const [scanning, setScanning] = useState(false)
  const [permission, requestPermission] = useCameraPermissions()
  const takeScan = useRef(oneShot())
  const gate = useRef(linkGate())
  const stateRef = useRef({ ready, busy: connecting || paired })
  stateRef.current = { ready, busy: connecting || paired }
  const received = 'Pairing link received. Check the device label, then tap CONNECT.'
  // Prefill only; a link or scan never connects. Values are never logged.
  function show(link: string | null, message: string) {
    if (!link) return
    setCode(link)
    setStatus(message)
  }
  function prefill(value: string, message: string) {
    show(gate.current.offer(value, stateRef.current), message)
  }
  // Links are received by the app (see App), not here: this screen is not always mounted.
  useEffect(() => {
    if (incoming === null) return
    prefill(incoming, received)
    onTaken()
  }, [incoming])
  // A link held during launch recovery is shown once recovery has finished.
  useEffect(() => show(gate.current.release(stateRef.current), received), [ready])
  async function scan() {
    const granted = permission?.granted || (await requestPermission()).granted
    if (!granted) return setStatus('Camera permission denied. Paste the pairing code instead.')
    takeScan.current = oneShot()
    setScanning(true)
  }
  function scanned(data: string) {
    if (!pairingLinkFrom(data) || !takeScan.current()) return
    setScanning(false)
    prefill(data, 'QR scanned. Check the device label, then tap CONNECT.')
  }
  async function pair() {
    setCode('')
    setConnecting(true)
    setStatus('connecting')
    const registration = await import('./pairing-registration').catch(() => null)
    try {
      if (!registration) setStatus('Could not load pairing registration')
      else {
        const activated = (await registration.pairWithHost(code, label.trim(), setStatus)).outcome === 'activated'
        setPaired(activated)
        if (activated) onPaired()
      }
    } catch (error) {
      setStatus(error instanceof Error ? error.message : 'Could not complete pairing')
    } finally {
      setConnecting(false)
    }
  }
  return (
    <View style={{ width: '90%', gap: 4 }}>
      <Text accessibilityRole="header">Debug: host pairing</Text>
      {scanning ? (
        <>
          <CameraView style={{ height: 240 }} facing="back" barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
            onBarcodeScanned={({ data }) => scanned(data)} />
          <Button title="Cancel" onPress={() => setScanning(false)} />
        </>
      ) : (
        <Button title="Scan QR" disabled={locked} onPress={() => void scan()} />
      )}
      <TextInput
        accessibilityLabel="Paste pairing code"
        placeholder="Paste pairing code"
        value={code}
        onChangeText={setCode}
        editable={!locked}
        autoCapitalize="none"
        autoComplete="off"
        autoCorrect={false}
        secureTextEntry
      />
      <TextInput accessibilityLabel="Device label" placeholder="Device label" value={label}
        onChangeText={setLabel} editable={!locked} autoComplete="off" />
      <Button title="Connect" disabled={locked || !code.trim() || !label.trim()} onPress={() => void pair()} />
      <Text accessibilityLiveRegion="polite">{ready === null ? 'Checking pending keys…'
        : !ready ? 'Restart the app to clear pending pairing keys' : status}</Text>
    </View>
  )
}

export function App() {
  const [status, setStatus] = useState('Checking…')
  const [keystoreStatus, setKeystoreStatus] = useState('Checking…')
  const [pairingReady, setPairingReady] = useState<boolean | null>(null)
  const [reconnect, setReconnect] = useState<Reconnect | null>(null)
  const [hasMac, setHasMac] = useState(false)
  // Pairing links (cold start and while running) are received here, once, and handed to the pairing screen.
  const inbox = useRef(createLinkInbox())
  const [incoming, setIncoming] = useState(inbox.current.current())
  const readyRef = useRef<boolean | null>(null)
  readyRef.current = pairingReady
  useEffect(() => {
    const receive = (url: string) => { if (inbox.current.receive(url, readyRef.current)) setIncoming(inbox.current.current()) }
    void Linking.getInitialURL().then(url => url && receive(url), () => undefined)
    const sub = Linking.addEventListener('url', ({ url }) => receive(url))
    return () => sub.remove()
  }, [])
  // A link held while the pending pairing keys were being settled is handed over once they are.
  useEffect(() => { if (inbox.current.release(pairingReady)) setIncoming(inbox.current.current()) }, [pairingReady])
  // Once a Mac is paired the main UI takes over; until then the (dev) pairing screen below is all there is.
  useEffect(() => {
    if (!reconnect) return setHasMac(false)
    const update = () => setHasMac(reconnect.manager.rows().length > 0)
    update()
    return reconnect.manager.subscribe(update)
  }, [reconnect])
  // Reconnect (and the foreground service that keeps it alive while locked) runs in every build, once
  // the pending pairing keys are settled. It is loaded lazily so a native load failure cannot stop the app.
  useEffect(() => {
    if (pairingReady !== true) return
    const unmount = mountExclusive(
      reconnectGate,
      () => import('./reconnect-wiring').then(({ startReconnect }) => startReconnect(), () => {
        console.log('reconnect: could not start')
        return null
      }),
      setReconnect,
    )
    return () => { unmount(); setReconnect(null) }
  }, [pairingReady])
  useEffect(() => {
    void import('./pairing-registration')
      .then(({ recoverPairingAliases }) => recoverPairingAliases())
      .then(setPairingReady, () => setPairingReady(false))
    void runSelfCheck().then(setStatus)
    if (__DEV__) {
      void import('./keystore-self-check')
        .then(({ runKeystoreSelfCheck }) => runKeystoreSelfCheck())
        .then(setKeystoreStatus, () => {
          console.log('GentleKeystore self-check FAIL (ERR_FAILED)')
          setKeystoreStatus('FAIL (ERR_FAILED)')
        })
    }
  }, [])
  // The existing pairing view, until UI-2 replaces it: also in release builds (before the first Mac, and
  // from "Pair another Mac" on the home screen).
  const pairView = (
    <PairingDebug ready={pairingReady} onPaired={() => void reconnect?.manager.refresh()}
      incoming={incoming?.link ?? null} onTaken={() => { inbox.current.take(); setIncoming(null) }} />
  )
  const debugView = (
    <View style={{ flex: 1, justifyContent: 'center', alignItems: 'center', gap: 12 }}>
      <Text accessibilityRole="header">Gentle Mobile</Text>
      <Text accessibilityLiveRegion="polite">{status}</Text>
      {__DEV__ && (
        <View style={{ gap: 4 }}>
          <Text accessibilityRole="header">Debug: Android Keystore</Text>
          <Text accessibilityLiveRegion="polite">{keystoreStatus}</Text>
        </View>
      )}
      {(__DEV__ || !hasMac) && pairView}
      {__DEV__ && reconnect && <ReconnectDebug reconnect={reconnect} />}
    </View>
  )
  return reconnect && hasMac ? <MainUi reconnect={reconnect} debug={__DEV__ ? debugView : null} pair={pairView} linkSeq={incoming?.seq ?? null} /> : debugView
}

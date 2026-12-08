import { useEffect, useState } from 'react'
import { Button, Text, TextInput, View } from 'react-native'
import { runSelfCheck } from './self-check'

function PairingDebug({ ready }: { ready: boolean | null }) {
  const [code, setCode] = useState('')
  const [label, setLabel] = useState('')
  const [status, setStatus] = useState('')
  const [connecting, setConnecting] = useState(false)
  const [paired, setPaired] = useState(false)
  const locked = ready !== true || connecting || paired
  async function pair() {
    setCode('')
    setConnecting(true)
    setStatus('connecting')
    const registration = await import('./pairing-registration').catch(() => null)
    try {
      if (!registration) setStatus('Could not load pairing registration')
      else setPaired((await registration.pairWithHost(code, label.trim(), setStatus)).outcome === 'activated')
    } catch (error) {
      setStatus(error instanceof Error ? error.message : 'Could not complete pairing')
    } finally {
      setConnecting(false)
    }
  }
  return (
    <View style={{ width: '90%', gap: 4 }}>
      <Text accessibilityRole="header">Debug: host pairing</Text>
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
  return (
    <View style={{ flex: 1, justifyContent: 'center', alignItems: 'center', gap: 12 }}>
      <Text accessibilityRole="header">Gentle Mobile</Text>
      <Text accessibilityLiveRegion="polite">{status}</Text>
      {__DEV__ && (
        <View style={{ gap: 4 }}>
          <Text accessibilityRole="header">Debug: Android Keystore</Text>
          <Text accessibilityLiveRegion="polite">{keystoreStatus}</Text>
        </View>
      )}
      {__DEV__ && <PairingDebug ready={pairingReady} />}
    </View>
  )
}

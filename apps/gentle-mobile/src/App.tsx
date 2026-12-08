import { useEffect, useState } from 'react'
import { Button, Text, TextInput, View } from 'react-native'
import { runSelfCheck } from './self-check'

function PairingDebug() {
  const [code, setCode] = useState('')
  const [status, setStatus] = useState('')
  const connecting = status === 'connecting'
  async function pair() {
    setCode('')
    setStatus('connecting')
    const transport = await import('./pairing-transport').catch(() => null)
    if (!transport) {
      setStatus('Could not load pairing transport')
      return
    }
    try {
      const session = await transport.connectPairing(code)
      // This check stops at admission. Registration will own the session in A2.
      session.close()
      setStatus('admitted')
    } catch (error) {
      setStatus(error instanceof Error ? error.message : 'Could not establish secure pairing')
    }
  }
  return (
    <View style={{ width: '90%', gap: 4 }}>
      <Text accessibilityRole="header">Debug: pairing transport</Text>
      <TextInput
        accessibilityLabel="Paste pairing code"
        placeholder="Paste pairing code"
        value={code}
        onChangeText={setCode}
        editable={!connecting}
        autoCapitalize="none"
        autoComplete="off"
        autoCorrect={false}
        secureTextEntry
      />
      <Button title="Connect" disabled={connecting || !code.trim()} onPress={() => void pair()} />
      <Text accessibilityLiveRegion="polite">{status}</Text>
    </View>
  )
}

export function App() {
  const [status, setStatus] = useState('Checking…')
  const [keystoreStatus, setKeystoreStatus] = useState('Checking…')
  useEffect(() => {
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
      {__DEV__ && <PairingDebug />}
    </View>
  )
}

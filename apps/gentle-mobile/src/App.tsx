import { useEffect, useState } from 'react'
import { Text, View } from 'react-native'
import { runSelfCheck } from './self-check'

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
    </View>
  )
}

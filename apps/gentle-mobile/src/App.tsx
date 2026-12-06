import { useEffect, useState } from 'react'
import { Text, View } from 'react-native'
import { runSelfCheck } from './self-check'

export function App() {
  const [status, setStatus] = useState('Checking…')
  useEffect(() => {
    void runSelfCheck().then(setStatus)
  }, [])
  return (
    <View style={{ flex: 1, justifyContent: 'center', alignItems: 'center', gap: 12 }}>
      <Text accessibilityRole="header">Gentle Mobile</Text>
      <Text accessibilityLiveRegion="polite">{status}</Text>
    </View>
  )
}

import { useEffect, useState } from 'react'
import { useColorScheme } from 'react-native'
import { paletteFor, type Palette } from './theme'

/** The palette of the phone's current dark or light setting. */
export function useTheme(): Palette {
  return paletteFor(useColorScheme())
}

/** Render again whenever `subscribe`'s listener fires. */
export function useRerender(subscribe: ((listener: () => void) => () => void) | null): void {
  const [, setTick] = useState(0)
  useEffect(() => (subscribe ? subscribe(() => setTick(n => n + 1)) : undefined), [subscribe])
}

/** The clock, refreshed every `everyMs` while mounted (for "5 min ago"). */
export function useNow(everyMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), everyMs)
    return () => clearInterval(timer)
  }, [everyMs])
  return now
}

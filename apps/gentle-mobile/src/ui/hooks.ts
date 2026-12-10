import { useEffect, useState } from 'react'
import { Dimensions, useColorScheme, useWindowDimensions } from 'react-native'
import { bottomInset, paletteFor, type Palette } from './theme'

/** Padding that keeps bottom content clear of the Android navigation bar (see `bottomInset`). */
export function useBottomInset(): number {
  const { height } = useWindowDimensions()
  return bottomInset(Dimensions.get('screen').height, height)
}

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

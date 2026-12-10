// The Mix tokens of design/gentle-mobile-ui/03-mix.html (Dusk colours, Paper density). The theme follows
// the phone; there is no in-app switch. line and scrim carry alpha (#RRGGBBAA, as React Native reads it).

export type Palette = {
  bg: string; fg: string; muted: string; accent: string; on: string
  surf: string; surf2: string; tint: string; line: string
  warn: string; warnbg: string; ok: string; okbg: string
  info: string; infobg: string; err: string; errbg: string; scrim: string
}

export const light: Palette = {
  bg: '#fff8fb', fg: '#2a1523', muted: '#6a4f5d', accent: '#a62c75', on: '#ffffff',
  surf: '#f8eaf1', surf2: '#f0dae6', tint: '#f6e1ec', line: '#2a152326',
  warn: '#8a5a00', warnbg: '#fbeccd', ok: '#1d6a40', okbg: '#dff3e6',
  info: '#2a5a9a', infobg: '#dfeafa', err: '#b3203f', errbg: '#fbe0e5', scrim: '#00000066',
}

export const dark: Palette = {
  bg: '#060407', fg: '#f6eff3', muted: '#b19ba6', accent: '#f095c8', on: '#060407',
  surf: '#171018', surf2: '#241420', tint: '#2a1523', line: '#ffffff24',
  warn: '#f2b86d', warnbg: '#2a1d0c', ok: '#b4e7c7', okbg: '#10241a',
  info: '#a9c7ee', infobg: '#111d2b', err: '#ff718f', errbg: '#2b0f17', scrim: '#000000aa',
}

export const paletteFor = (scheme: string | null | undefined): Palette => (scheme === 'dark' ? dark : light)

export type Tone = 'ok' | 'info' | 'warn' | 'err' | 'idle' | 'accent'

export function toneColors(p: Palette, tone: Tone): { fg: string; bg: string } {
  switch (tone) {
    case 'ok': return { fg: p.ok, bg: p.okbg }
    case 'info': return { fg: p.info, bg: p.infobg }
    case 'warn': return { fg: p.warn, bg: p.warnbg }
    case 'err': return { fg: p.err, bg: p.errbg }
    case 'idle': return { fg: p.muted, bg: p.surf2 }
    case 'accent': return { fg: p.accent, bg: p.tint }
  }
}

/** Touch targets are at least this many dp. */
export const MIN_TARGET = 44
export const space = { xs: 4, sm: 8, md: 12, lg: 16, xl: 24 } as const
export const radius = { chip: 8, control: 14, sheet: 24 } as const
/** Bottom margin of a screen, and the clearance below content that is drawn under the navigation bar
 * (a 3-button bar is 48 dp tall, a gesture bar less). */
export const BASE_BOTTOM = 24
export const NAV_BAR_CLEARANCE = 48
/** A window this much shorter than the screen already stops above the navigation bar (a gesture bar is the
 * smallest, about 24 dp); a smaller difference is rounding or a status bar, and the bar is under the content. */
export const WINDOW_SHORTER_BY_BAR = 24
/** The bottom padding for a window of `windowHeight` on a screen of `screenHeight` (both dp). React Native
 * reports no navigation bar height. When the window is as tall as the screen the app is drawn edge to edge,
 * under the bar, so clear a 3-button bar; when the window already stops above it, nothing is under it. */
export const bottomInset = (screenHeight: number, windowHeight: number): number =>
  screenHeight - windowHeight >= WINDOW_SHORTER_BY_BAR ? BASE_BOTTOM : NAV_BAR_CLEARANCE
/** The rail beside a list row, as in the design. */
export const RAIL_WIDTH = 4

const channel = (hex: string, at: number) => {
  const v = parseInt(hex.slice(at, at + 2), 16) / 255
  return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
}
const luminance = (hex: string) => 0.2126 * channel(hex, 1) + 0.7152 * channel(hex, 3) + 0.0722 * channel(hex, 5)

/** WCAG contrast ratio of two #RRGGBB colours (1 to 21). */
export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100
}

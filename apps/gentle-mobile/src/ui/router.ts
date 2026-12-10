// A tiny stack router: no library. The Android back button pops (see Root).

export type Route =
  | { name: 'home' }
  | { name: 'bots' }
  | { name: 'session'; conn: string; sessionId: string }
  | { name: 'debug' }
  | { name: 'pair' }

export type Tab = 'home' | 'bots'
export type Action = { type: 'push'; route: Route } | { type: 'pop' } | { type: 'reset' } | { type: 'tab'; tab: Tab }

export const initial: Route[] = [{ name: 'home' }]

const same = (a: Route, b: Route) =>
  a.name === b.name && (a.name !== 'session' || (b.name === 'session' && a.conn === b.conn && a.sessionId === b.sessionId))

export const current = (stack: Route[]): Route => stack[stack.length - 1]
/** The top-level tab screens (Inbox, Bots): they show the tab bar and keep the session list fresh. */
export const isTabRoute = (route: Route): boolean => route.name === 'home' || route.name === 'bots'
export const canGoBack = (stack: Route[]) => stack.length > 1

export function reduce(stack: Route[], action: Action): Route[] {
  switch (action.type) {
    case 'push': return same(current(stack), action.route) ? stack : [...stack, action.route]
    case 'pop': return canGoBack(stack) ? stack.slice(0, -1) : stack
    case 'reset': return initial
    // Bots sits on top of Inbox, so back from Bots returns to Inbox; Inbox is the root.
    case 'tab': return action.tab === 'home' ? (stack.length === 1 && stack[0].name === 'home' ? stack : initial) : current(stack).name === 'bots' ? stack : [...initial, { name: 'bots' }]
  }
}

/** Routes of a Mac that is no longer paired are dropped. The same array when nothing is dropped. */
export function dropMissing(stack: Route[], conns: ReadonlySet<string>): Route[] {
  const kept = stack.filter(route => route.name !== 'session' || conns.has(route.conn))
  return kept.length === stack.length ? stack : kept
}

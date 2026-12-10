// One place decides what hardware back does. The app registers a single BackHandler listener (Root) that
// asks this stack first: a screen part that is on top of the screen (the approval sheet) pushes an
// interceptor while it is open, and the newest one that handles the press wins. Only when none does, back
// goes to the router. This does not depend on the order in which React Native calls its own listeners.

export type BackInterceptor = () => boolean

export type BackStack = {
  /** Register an interceptor (newest asked first); returns the function that removes it. */
  push(interceptor: BackInterceptor): () => void
  /** Ask the interceptors, newest first; true when one handled the press. */
  handle(): boolean
}

export function createBackStack(): BackStack {
  const stack: BackInterceptor[] = []
  return {
    push(interceptor) {
      stack.push(interceptor)
      return () => {
        const at = stack.lastIndexOf(interceptor)
        if (at >= 0) stack.splice(at, 1)
      }
    },
    handle() {
      for (let i = stack.length - 1; i >= 0; i--) if (stack[i]()) return true
      return false
    },
  }
}

/** The app's stack. */
export const backStack = createBackStack()

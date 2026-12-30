const marker = 'buildtrace-github-callback'
export const statePattern = /^[A-Za-z0-9_-]{43}$/

export function callbackMessage(search: string) {
  const params = new URLSearchParams(search)
  const states = params.getAll('state')
  const codes = params.getAll('code')
  if (states.length !== 1 || !statePattern.test(states[0]) || codes.length > 1
    || (codes.length === 1 && (codes[0].length < 1 || codes[0].length > 512 || params.has('error')))) return
  return { type: marker, state: states[0], code: codes[0] ?? null }
}

export function matchesCallback(event: MessageEvent, popup: Window, origin: string, state: string) {
  const data: unknown = event.data
  if (event.origin !== origin || event.source !== popup || !data || typeof data !== 'object'
    || !('type' in data) || data.type !== marker || !('state' in data) || data.state !== state
    || !('code' in data)) return
  if (data.code === null || (typeof data.code === 'string' && data.code.length > 0 && data.code.length <= 512)) {
    return { code: data.code }
  }
}

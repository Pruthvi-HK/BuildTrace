import { matchesCallback, statePattern } from './callback.ts'

const callbackPath = '/github/callback'

export function authorizationDestination(value: string, origin: string) {
  const url = new URL(value)
  const redirect = url.searchParams.getAll('redirect_uri')
  const states = url.searchParams.getAll('state')
  if (url.origin !== 'https://github.com' || url.pathname !== '/login/oauth/authorize'
    || url.username || url.password || url.hash || redirect.length !== 1
    || redirect[0] !== origin + callbackPath || states.length !== 1 || !statePattern.test(states[0])) {
    throw new Error('GitHub authorization is not configured for this BuildTrace address.')
  }
  return { url: url.href, state: states[0] }
}

function base64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

export async function authorize(
  start: (challenge: string, signal: AbortSignal) => Promise<string>,
  finish: (body: { state: string; verifier: string; code: string | null }, signal: AbortSignal) => Promise<void>,
  signal: AbortSignal,
) {
  const popup = window.open('about:blank', '_blank', 'popup,width=560,height=720')
  if (!popup) throw new Error('Allow pop-ups for BuildTrace and try again.')
  document.documentElement.dataset.githubAuthorization = 'active'
  try {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)))
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
    const { url, state } = authorizationDestination(await start(challenge, signal), location.origin)
    signal.throwIfAborted()
    const result = await new Promise<{ code: string | null }>((resolve, reject) => {
      const cleanup = () => {
        window.removeEventListener('message', receive)
        signal.removeEventListener('abort', abort)
        window.clearInterval(closed)
        window.clearTimeout(deadline)
      }
      const abort = () => { cleanup(); reject(signal.reason) }
      const receive = (event: MessageEvent) => {
        const reply = matchesCallback(event, popup, location.origin, state)
        if (reply) { cleanup(); resolve(reply) }
      }
      const closed = window.setInterval(() => {
        if (popup.closed) { cleanup(); resolve({ code: null }) }
      }, 500)
      const deadline = window.setTimeout(() => {
        cleanup()
        reject(new Error('GitHub authorization expired. Start again.'))
      }, 5 * 60_000)
      window.addEventListener('message', receive)
      signal.addEventListener('abort', abort, { once: true })
      try { popup.location.replace(url) }
      catch (error) { cleanup(); reject(error) }
    })
    signal.throwIfAborted()
    await finish({ state, verifier, code: result.code }, signal)
  } finally {
    delete document.documentElement.dataset.githubAuthorization
    popup.close()
  }
}

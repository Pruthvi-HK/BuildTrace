export type ApiErrorKind =
  | 'network' | 'unauthorized' | 'forbidden' | 'not-found'
  | 'conflict' | 'validation' | 'server' | 'invalid-response'

const messages: Record<ApiErrorKind, string> = {
  network: 'Could not connect. Check your connection and try again.',
  unauthorized: 'Your session has ended. Sign in again to continue.',
  forbidden: 'Your account cannot perform this action.',
  'not-found': 'This resource is unavailable or you no longer have access.',
  conflict: 'This action conflicts with the current state. Refresh and try again.',
  validation: 'Check the information you entered and try again.',
  server: 'BuildTrace could not complete the request. Try again later.',
  'invalid-response': 'BuildTrace received an unexpected response.',
}

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | undefined

  constructor(kind: ApiErrorKind, status?: number) {
    super(messages[kind])
    this.name = 'ApiError'
    this.kind = kind
    this.status = status
  }
}

type ApiPath = `/api/v1/${string}`
type Decoder<T> = (value: unknown) => T

function errorKind(status: number): ApiErrorKind {
  switch (status) {
    case 401: return 'unauthorized'
    case 403: return 'forbidden'
    case 404: return 'not-found'
    case 409: return 'conflict'
    case 422: return 'validation'
    default: return 'server'
  }
}

export function createApiClient(options: {
  request?: typeof fetch
  onSessionEnded?: () => void
} = {}) {
  const request = options.request ?? fetch.bind(globalThis)
  let token: string | undefined
  let session = new AbortController()

  function setToken(next?: string) {
    session.abort()
    session = new AbortController()
    token = next
  }

  async function get<T>(path: ApiPath, decode: Decoder<T>, signal?: AbortSignal): Promise<T> {
    const url = new URL(path, 'https://buildtrace.invalid')
    if (url.origin !== 'https://buildtrace.invalid' || !url.pathname.startsWith('/api/v1/')) {
      throw new ApiError('invalid-response')
    }
    const activeSession = session
    const requestSignal = signal ? AbortSignal.any([activeSession.signal, signal]) : activeSession.signal
    const headers = new Headers({ Accept: 'application/json' })
    if (token) headers.set('Authorization', `Bearer ${token}`)
    let response: Response
    try {
      response = await request(url.pathname + url.search, {
        headers, signal: requestSignal, redirect: 'error', cache: 'no-store', credentials: 'omit',
      })
    } catch {
      requestSignal.throwIfAborted()
      throw new ApiError('network')
    }
    requestSignal.throwIfAborted()
    if (!response.ok) {
      const kind = errorKind(response.status)
      if (kind === 'unauthorized') {
        setToken()
        options.onSessionEnded?.()
      }
      throw new ApiError(kind, response.status)
    }
    try {
      const payload: unknown = await response.json()
      requestSignal.throwIfAborted()
      return decode(payload)
    } catch {
      requestSignal.throwIfAborted()
      throw new ApiError('invalid-response', response.status)
    }
  }

  return { get, setToken, clearSession: () => setToken() }
}

export type ApiClient = ReturnType<typeof createApiClient>

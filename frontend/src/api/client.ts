/// <reference types="vite/client" />

export const externalApiOrigin: string | undefined = import.meta.env?.VITE_API_ORIGIN || undefined

export type ApiErrorKind =
  | 'network' | 'unauthorized' | 'forbidden' | 'not-found'
  | 'conflict' | 'validation' | 'server' | 'invalid-response' | 'invalid-input' | 'rate-limit' | 'unavailable'

const messages: Record<ApiErrorKind, string> = {
  'invalid-input': 'Check the information you entered and try again.',
  'rate-limit': 'Too many attempts. Wait before trying again.',
  unavailable: 'This account service is currently unavailable.',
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
  readonly code: string | undefined

  constructor(kind: ApiErrorKind, status?: number, code?: string) {
    super(messages[kind])
    this.name = 'ApiError'
    this.kind = kind
    this.status = status
    this.code = code
  }
}

type ApiPath = `/api/v1/${string}`
type Decoder<T> = (value: unknown) => T

function errorKind(status: number): ApiErrorKind {
  switch (status) {
    case 400: return 'invalid-input'
    case 429: return 'rate-limit'
    case 503: return 'unavailable'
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

  async function send<T>(path: ApiPath, decode: Decoder<T>, optionsForRequest: {
    method?: 'POST' | 'PATCH' | 'PUT' | 'DELETE'; body?: FormData | URLSearchParams | Record<string, unknown>
    signal?: AbortSignal; public?: boolean; expectedStatus?: number
    download?: (response: Response, signal: AbortSignal) => Promise<unknown>
  } = {}): Promise<T> {
    const { method, body, signal, public: isPublic } = optionsForRequest
    const url = new URL(path, 'https://buildtrace.invalid')
    if (url.origin !== 'https://buildtrace.invalid' || !url.pathname.startsWith('/api/v1/')) {
      throw new ApiError('invalid-response')
    }
    const activeSession = session
    const requestSignal = signal ? AbortSignal.any([activeSession.signal, signal]) : activeSession.signal
    const headers = new Headers({ Accept: optionsForRequest.download ? '*/*' : 'application/json' })
    if (token && !isPublic) headers.set('Authorization', `Bearer ${token}`)
    const encoded = body instanceof URLSearchParams || body instanceof FormData
    if (body && !encoded) headers.set('Content-Type', 'application/json')
    let response: Response
    try {
      response = await request((externalApiOrigin ?? '') + url.pathname + url.search, {
        method, body: encoded ? body : body && JSON.stringify(body),
        headers, signal: requestSignal, redirect: 'error', cache: 'no-store', credentials: 'omit',
      })
    } catch {
      requestSignal.throwIfAborted()
      throw new ApiError('network')
    }
    requestSignal.throwIfAborted()
    if (!response.ok) {
      const kind = errorKind(response.status)
      const code = [400, 401, 403, 409, 503].includes(response.status)
        ? await safeErrorCode(response)
        : undefined
      requestSignal.throwIfAborted()
      if (kind === 'unauthorized' && !isPublic && code !== 'current_password_invalid') {
        setToken()
        options.onSessionEnded?.()
      }
      throw new ApiError(kind, response.status, code)
    }
    if (optionsForRequest.expectedStatus && response.status !== optionsForRequest.expectedStatus) {
      throw new ApiError('invalid-response', response.status)
    }
    try {
      const payload: unknown = optionsForRequest.download ? await optionsForRequest.download(response, requestSignal) :
        response.status === 204 ? undefined : await response.json()
      requestSignal.throwIfAborted()
      return decode(payload)
    } catch {
      requestSignal.throwIfAborted()
      throw new ApiError('invalid-response', response.status)
    }
  }

  return {
    get: <T>(path: ApiPath, decode: Decoder<T>, signal?: AbortSignal) => send(path, decode, { signal }),
    send, setToken, clearSession: () => setToken(),
  }
}

export type ApiClient = ReturnType<typeof createApiClient>

async function safeErrorCode(response: Response): Promise<string | undefined> {
  try {
    const payload: unknown = await response.json()
    if (!payload || typeof payload !== 'object' || !('detail' in payload)) return
    const { detail } = payload
    if (typeof detail === 'string') {
      const recognized: Record<string, string> = {
        'Verified email is required': 'organization_verified_email',
        'Organization is limited to containment operations': 'organization_containment',
        'Transfer project leadership before offboarding this member': 'organization_leadership_conflict',
        'Reassign project tasks before offboarding this member': 'organization_assignment_conflict',
        'Archive active organization projects first': 'organization_archive_conflict',
        'Organization invitation delivery is unavailable': 'organization_delivery_unavailable',
        'Organization invitation rate limit exceeded': 'organization_invitation_rate',
        'Reassign all tasks before changing or removing this member': 'project_assignment_conflict',
        'All milestone tasks must be completed first': 'milestone_incomplete_tasks',
        'Invalid task status transition': 'task_status_transition',
        'Tasks cannot be assigned to archived milestones': 'task_archived_milestone',
        'Dependency would create a cycle': 'task_dependency_cycle',
        'Dependency already exists': 'task_dependency_duplicate',
        'Subtasks cannot have subtasks': 'task_subtask_depth',
        'Task start date cannot follow due date': 'task_schedule_range',
        'Evidence submission has already been reviewed': 'evidence_review_conflict',
        'Evidence submission is unavailable': 'evidence_upload_unavailable',
        'Evidence file is unavailable': 'evidence_file_unavailable',
      }
      return Object.hasOwn(recognized, detail) ? recognized[detail] : undefined
    }
    if (!detail || typeof detail !== 'object' || !('code' in detail)) return
    const codes = [
      'current_password_invalid', 'account_authorization_invalid', 'account_token_invalid',
      'account_responsibilities_unresolved', 'operator_governance_required', 'email_unavailable',
    ]
    return codes.find((code) => code === detail.code)
  } catch {
    return undefined
  }
}

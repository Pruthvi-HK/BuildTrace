import { ApiError } from '../api/client.ts'
import type { ApiClient } from '../api/client.ts'
import { workspaceApi } from '../api/contracts.ts'

export type Account = Awaited<ReturnType<ReturnType<typeof workspaceApi>['currentUser']>>
export type Recovery = 'recovery' | 'claim' | 'reactivation'
const paths = {
  recovery: ['recovery-requests', 'recovery-redemptions'],
  claim: ['email-claim-requests', 'email-claims'],
  reactivation: ['reactivation-requests', 'reactivations'],
} as const

function bearer(value: unknown): string {
  if (value && typeof value === 'object' && 'access_token' in value && 'token_type' in value &&
    value.token_type === 'bearer' && typeof value.access_token === 'string' && value.access_token.length > 0) {
    return value.access_token
  }
  throw new TypeError('Unexpected sign-in response')
}

export function accountApi(client: ApiClient) {
  const post = (path: `/api/v1/${string}`, body: Record<string, unknown>, expectedStatus: number,
    isPublic = false, signal?: AbortSignal) =>
    client.send(path, () => undefined, { method: 'POST', body, expectedStatus, public: isPublic, signal })
  return {
    me: workspaceApi(client).currentUser,
    portfolio: (signal?: AbortSignal) => client.send('/api/v1/auth/portfolio-session', bearer, {
      method: 'POST', public: true, signal,
    }),
    login: (email: string, password: string, signal?: AbortSignal) => client.send('/api/v1/auth/login', bearer, {
      method: 'POST', public: true, body: new URLSearchParams({ username: email, password }), signal,
    }),
    register: (email: string, password: string, signal?: AbortSignal) =>
      post('/api/v1/auth/register', { email, password }, 201, true, signal),
    request: (purpose: Recovery, email: string, signal?: AbortSignal) =>
      post(`/api/v1/auth/${paths[purpose][0]}`, { email }, 202, true, signal),
    redeem: (purpose: Recovery, token: string, new_password: string, signal?: AbortSignal) =>
      post(`/api/v1/auth/${paths[purpose][1]}`, { token, new_password }, 204, true, signal),
    changePassword: (current_password: string, new_password: string, signal?: AbortSignal) =>
      client.send('/api/v1/auth/password', () => undefined, {
        method: 'PATCH', body: { current_password, new_password }, expectedStatus: 204, signal,
      }),
    requestEmail: (new_email: string, current_password: string, signal?: AbortSignal) =>
      post('/api/v1/auth/email-change-requests', { new_email, current_password }, 202, false, signal),
    confirmEmail: (new_email: string, token: string, signal?: AbortSignal) =>
      post('/api/v1/auth/email-change-confirmations', { new_email, token }, 204, false, signal),
    lifecycle: (operation: 'deactivation' | 'anonymization', current_password: string, signal?: AbortSignal) =>
      post(`/api/v1/account/${operation}`, { current_password, confirmation: true }, 202, false, signal),
  }
}

export function accountMessage(error: unknown, operation?: 'login' | 'register' | 'request') {
  if (!(error instanceof ApiError)) return 'The request could not be completed. Try again.'
  if (operation === 'login' && error.status === 401) return 'Could not sign in with that email and password.'
  if (operation === 'register' && error.status === 503) return 'Account registration is currently unavailable.'
  if (error.code === 'current_password_invalid') return 'Check your current password and try again.'
  if (error.code === 'account_token_invalid') return 'This code could not be used. Request a new code.'
  if (error.code === 'account_responsibilities_unresolved') return 'Resolve your active leadership or assignment responsibilities before trying again.'
  if (error.code === 'operator_governance_required') return 'This account change requires authorized support.'
  if (error.code === 'email_unavailable') return 'That email address cannot be used.'
  return error.message
}

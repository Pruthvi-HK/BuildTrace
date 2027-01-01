import { projectReports } from '../reports/api.ts'
import { createApiClient } from '../api/client.ts'
import { organizationApi } from '../organizations/api.ts'
import { projectApi } from '../projects/api.ts'
import { notificationApi } from '../notifications/api.ts'
import { reportingApi } from '../dashboards/api.ts'
import { accountApi } from './api.ts'
import type { Account } from './api.ts'

export type Session = { state: 'signed-out' | 'authenticating' | 'expired' } |
  { state: 'authenticated'; account: Account }

export function createSession(publish: (snapshot: Session) => void, request?: typeof fetch) {
  let revision = 0
  const transport = createApiClient({ request, onSessionEnded: () => end('expired') })
  const api = accountApi(transport)

  function end(state: 'signed-out' | 'expired') {
    revision += 1
    transport.clearSession()
    publish({ state })
  }

  async function openSession(loadToken: () => Promise<string>, signal?: AbortSignal) {
    const attempt = ++revision
    transport.clearSession()
    publish({ state: 'authenticating' })
    try {
      const token = await loadToken()
      if (attempt !== revision) return false
      transport.setToken(token)
      const account = await api.me(signal)
      if (attempt !== revision) return false
      signal?.throwIfAborted()
      publish({ state: 'authenticated', account })
      return true
    } catch (error) {
      if (attempt !== revision) return false
      end('signed-out')
      throw error
    }
  }

  return { api, github: transport, notifications: notificationApi(transport), reporting: reportingApi(transport), reports: projectReports(transport), projects: projectApi(transport), organizations: organizationApi(transport),
    login: (email: string, password: string, signal?: AbortSignal) =>
      openSession(() => api.login(email, password, signal), signal),
    portfolio: (signal?: AbortSignal) => openSession(() => api.portfolio(signal), signal),
    logout: () => end('signed-out') }
}

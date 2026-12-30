import assert from 'node:assert/strict'
import test from 'node:test'
import { authorizationDestination } from '../src/github/authorization.ts'
import { callbackMessage, matchesCallback } from '../src/github/callback.ts'
import { githubApi } from '../src/github/api.ts'
import { createApiClient } from '../src/api/client.ts'
import { projectRoute } from '../src/projects/routes.ts'
import { requiresSession, resolveRoute } from '../src/account/routes.ts'

const origin = 'https://buildtrace.example'
const state = 'A'.repeat(43)
const url = `https://github.com/login/oauth/authorize?${new URLSearchParams({ redirect_uri: origin + '/github/callback', state })}`
const project = '00000000-0000-0000-0000-000000000001'
const connection = '00000000-0000-0000-0000-000000000002'

test('GitHub authorization binds exact redirect, origin, window and attempt', () => {
  assert.equal(authorizationDestination(url, origin).state, state)
  assert.throws(() => authorizationDestination(url.replace('github.com', 'github.com.evil.test'), origin))
  assert.throws(() => authorizationDestination(url, 'https://different.example'))
  const message = callbackMessage(`?state=${state}&code=fixture`)
  const source = {}
  assert.deepEqual(matchesCallback({ origin, source, data: message }, source, origin, state), { code: 'fixture' })
  assert.equal(matchesCallback({ origin, source: {}, data: message }, source, origin, state), undefined)
  assert.equal(matchesCallback({ origin: 'https://github.com', source, data: message }, source, origin, state), undefined)
  assert.equal(matchesCallback({ origin, source, data: message }, source, origin, 'B'.repeat(43)), undefined)
})

test('callback cancellation is explicit and ambiguous or oversized codes are rejected', () => {
  assert.equal(callbackMessage(`?state=${state}&error=access_denied`).code, null)
  assert.equal(callbackMessage(`?state=${state}&code=a&code=b`), undefined)
  assert.equal(callbackMessage(`?state=${state}&code=a&error=access_denied`), undefined)
  assert.equal(callbackMessage(`?state=${state}&code=${'x'.repeat(513)}`), undefined)
})

test('development and contributor paths require an authenticated session', () => {
  const path = `/projects/${project}/development`
  assert.equal(projectRoute(path), path)
  assert.ok(requiresSession(resolveRoute(path)))
  assert.ok(requiresSession(resolveRoute('/account/github')))
  assert.equal(resolveRoute('/github/callback'), undefined)
})

test('project-scoped GitHub requests use server pagination, omit cookies and retain safe navigation', async () => {
  const requests = []
  const transport = createApiClient({ request: async (path, options) => {
    requests.push([path, options])
    return Response.json({ next_after: 'issue:8', items: [{
      kind: 'issue', external_id: '7', description: 'Issue #7', provider_at: null,
      imported_at: '2026-12-30T00:00:00Z', snapshot_state: 'closed', provenance: 'state_snapshot',
      contributor_id: null, contributor_login: null, contributor_type: null, mapped_to_requester: false,
      url: 'https://github.com/workshop/project/issues/7', link: null,
    }] })
  } })
  transport.setToken('synthetic')
  const signal = new AbortController().signal
  const page = await githubApi(transport).activity(project, connection, { kind: 'issue', state: 'closed', after: 'issue:3' }, signal)
  assert.equal(page.items[0].state, 'closed')
  assert.equal(page.items[0].at, null)
  assert.equal(page.next, 'issue:8')
  assert.equal(requests[0][0], `/api/v1/projects/${project}/integrations/github/connections/${connection}/development?kind=issue&state=closed&after=issue%3A3`)
  assert.equal(requests[0][1].credentials, 'omit')
})

test('stale or unauthorized responses cannot expose GitHub metadata', async () => {
  let release
  const transport = createApiClient({ request: () => new Promise((resolve) => { release = resolve }) })
  const api = githubApi(transport)
  transport.setToken('old')
  const result = api.repository(project, connection, new AbortController().signal)
  transport.clearSession()
  release(Response.json({ id: 1, owner: 'old', full_name: 'old/private', visibility: 'private', default_branch: 'main' }))
  await assert.rejects(result, { name: 'AbortError' })
})

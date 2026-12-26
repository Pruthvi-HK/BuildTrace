import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ApiError, createApiClient } from '../src/api/client.ts'
import { decodeProject, roleLabel, workspaceApi } from '../src/api/contracts.ts'

const project = {
  id: 'project', name: 'Research', description: '', created_by_user_id: 'user',
  created_at: '2026-12-24T10:00:00Z', archived_at: null, organization_id: null,
  project_type: 'academic', department_id: null, team_id: null, current_membership_id: 'membership',
}

test('project decoder preserves tenant and explicit membership independently', () => {
  const independent = decodeProject(project)
  const linked = decodeProject({ ...project, organization_id: 'org', project_type: 'corporate' })
  assert.equal(independent.organizationId, null)
  assert.equal(linked.organizationId, 'org')
  assert.equal(linked.membershipId, 'membership')
  assert.equal(roleLabel(linked.type, 'faculty_mentor'), 'Supervisor')
  assert.equal(roleLabel(independent.type, 'faculty_mentor'), 'Faculty Mentor')
  assert.throws(() => decodeProject({ ...project, current_membership_id: null }))
  assert.throws(() => decodeProject({ ...project, project_type: 'unknown' }))
})

test('uses the actual project route and clears bearer state after unauthorized response', async () => {
  const requests = []
  let ended = 0
  const client = createApiClient({
    request: async (url, init) => {
      requests.push({ url, auth: init.headers.get('Authorization'), redirect: init.redirect })
      return requests.length === 1 ? new Response('', { status: 401 }) : Response.json([project])
    },
    onSessionEnded: () => { ended++ },
  })
  client.setToken('fixture-session')
  const api = workspaceApi(client)
  await assert.rejects(api.projects(), (error) => error instanceof ApiError && error.kind === 'unauthorized')
  assert.equal(ended, 1)
  assert.equal((await api.projects())[0].id, 'project')
  assert.deepEqual(requests, [
    { url: '/api/v1/projects', auth: 'Bearer fixture-session', redirect: 'error' },
    { url: '/api/v1/projects', auth: null, redirect: 'error' },
  ])
})

test('a response from an earlier session cannot overwrite a new session', async () => {
  let resolve
  const client = createApiClient({
    request: () => new Promise((done) => { resolve = done }),
  })
  const pending = workspaceApi(client).projects()
  client.clearSession()
  resolve(Response.json([project]))
  await assert.rejects(pending, { name: 'AbortError' })
})

test('caller cancellation, malformed results, and hidden resources remain distinguishable', async () => {
  const abort = new AbortController()
  const client = createApiClient({ request: async () => Response.json([{ id: false }]) })
  abort.abort()
  await assert.rejects(workspaceApi(client).projects(abort.signal), { name: 'AbortError' })
  await assert.rejects(workspaceApi(client).projects(), { kind: 'invalid-response' })
  const hidden = createApiClient({ request: async () => Response.json({ detail: 'private fixture' }, { status: 404 }) })
  await assert.rejects(workspaceApi(hidden).projects(), (error) =>
    error.kind === 'not-found' && !error.message.includes('private fixture'))
})

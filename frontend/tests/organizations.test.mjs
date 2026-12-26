import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { organizationApi } from '../src/organizations/api.ts'
import { organizationContext, workspaceRoute } from '../src/organizations/routes.ts'
import { requiresSession, resolveRoute } from '../src/account/routes.ts'
import { canManage, canManageMember, workspaceMessage } from '../src/organizations/state.ts'

const org = '6c09cd5a-cb9f-46c2-a1ff-312eaa07cb5a'
const other = '160c5623-7ed1-4c68-919b-1e1b35f19ad9'
const user = '17a9def8-bc21-4e54-b4d5-e81082bbef86'
const episode = { id: other, user_id: user, role: 'member', state: 'active', generation: 3,
  created_at: '2026-12-26T09:00:00Z', updated_at: '2026-12-26T09:00:00Z', offboarded_at: null }
const record = { id: org, name: 'Civic Design Consortium', organization_type: 'academic', state: 'active', current_role: 'owner' }

test('workspace paths are strict, private routes are protected, and public claims stay separate', () => {
  for (const invalid of ['//external.test', '/organizations/x/members', `/organizations/${org}/members/extra`, `/organizations/${org}/%2F`]) {
    assert.equal(workspaceRoute(invalid), undefined)
  }
  assert.deepEqual(organizationContext(`/organizations/${org}/history`), { id: org, section: 'history' })
  assert.equal(requiresSession(resolveRoute(`/organizations/${org}/history`)), true)
  assert.equal(requiresSession(resolveRoute('/accept-invitation')), true)
  assert.equal(requiresSession(resolveRoute('/claim-invitation')), false)
})

test('presentation distinguishes owner, administrator and member targets', () => {
  const workspace = { ...record, type: 'academic', role: 'admin' }
  assert.equal(canManage(workspace), true)
  assert.equal(canManageMember(workspace, { role: 'owner' }), false)
  assert.equal(canManageMember(workspace, { role: 'admin' }), false)
  assert.equal(canManageMember(workspace, { role: 'member' }), true)
  assert.equal(canManageMember({ ...workspace, role: 'member' }, { role: 'member' }), false)
})

test('a departed workspace read cannot resolve, and mismatched tenant responses are rejected', async () => {
  let deliver
  const api = organizationApi(createApiClient({ request: () => new Promise((resolve) => { deliver = resolve }) }))
  const stale = new AbortController()
  const first = api.detail(org, stale.signal)
  stale.abort()
  deliver(Response.json(record))
  await assert.rejects(first, { name: 'AbortError' })
  const second = api.detail(org, new AbortController().signal)
  deliver(Response.json({ ...record, id: other }))
  await assert.rejects(second, { kind: 'invalid-response' })
})

test('mutations use tenant paths and backend methods without guessing APIs', async () => {
  const requests = []
  const api = organizationApi(createApiClient({ request: async (path, request) => {
    requests.push([path, request.method, request.body && JSON.parse(request.body)])
    if (request.method === 'DELETE') return new Response(null, { status: 204 })
    if (path.endsWith('ownership-transfer')) return Response.json([episode])
    if (path.endsWith('/restore')) return Response.json({ event_id: user, state: 'active' })
    if (path.endsWith('/organizations')) return Response.json(record, { status: 201 })
    if (path.endsWith('/invitations')) return Response.json({ id: user, organization_id: org, role: 'member',
      state: 'pending', expires_at: '2026-12-29', raw_token: 'never-return-this' }, { status: 202 })
    return Response.json(episode, { status: request.method === 'PUT' ? 201 : 200 })
  } }))
  const signal = new AbortController().signal
  await api.create('Civic Design Consortium', 'academic', signal)
  await api.role(org, user, 'admin', signal)
  await api.transfer(org, user, signal)
  await api.associate(org, 'departments', other, user, true, signal)
  await api.associate(org, 'teams', other, user, false, signal)
  await api.transition(org, 'restore', 'security', signal)
  const receipt = await api.issue(org, 'fixture@example.test', signal)
  assert.deepEqual(receipt, { id: user, state: 'pending', expires: '2026-12-29' })
  assert.deepEqual(requests.map((request) => request[1]), ['POST', 'PATCH', 'POST', 'PUT', 'DELETE', 'POST', 'POST'])
  assert.deepEqual(requests[2][2], { target_user_id: user })
  assert.deepEqual(requests[5][2], { reason_code: 'security' })
  assert.deepEqual(requests[6][2], { email: 'fixture@example.test' })
})

test('invite claim is public, acceptance is authenticated, and recipient errors stay generic', async () => {
  const sent = []
  const client = createApiClient({ request: async (path, request) => {
    sent.push([path, request.headers.get('Authorization')])
    return Response.json(episode, { status: 201 })
  } })
  client.setToken('fixture')
  const api = organizationApi(client)
  const signal = new AbortController().signal
  await api.claim('code', 'fixture@example.test', 'replacement', signal)
  await api.accept('code', signal)
  assert.deepEqual(sent, [['/api/v1/organizations/invitations/claim', null], ['/api/v1/organizations/invitations/accept', 'Bearer fixture']])
  const denied = organizationApi(createApiClient({ request: async () => Response.json({ detail: 'Invitation recipient is unavailable' }, { status: 409 }) }))
  await assert.rejects(denied.accept('code', signal), (error) => !workspaceMessage(error, true).includes('recipient'))
})

test('known responsibility errors get actionable copy without rendering private backend detail', async () => {
  const signal = new AbortController().signal
  const respond = (detail) => organizationApi(createApiClient({ request: async () => Response.json({ detail }, { status: 409 }) }))
  await assert.rejects(respond('Transfer project leadership before offboarding this member').memberAction(org, user, 'offboard', signal),
    (error) => workspaceMessage(error).includes('Transfer'))
  await assert.rejects(respond('Private project name: fixture').memberAction(org, user, 'offboard', signal),
    (error) => !workspaceMessage(error).includes('fixture'))
})

import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { roleLabel } from '../src/api/contracts.ts'
import { resolveRoute, requiresSession } from '../src/account/routes.ts'
import { projectApi, projectsInScope } from '../src/projects/api.ts'

const ids = Array.from({ length: 6 }, (_, i) => '00000000-0000-4000-8000-00000000000' + (i + 1))
const [project, other, org, user, successor, membership] = ids
const joined = '2026-12-26T09:00:00Z'
const row = { id: project, name: 'Site survey', description: '', organization_id: null, project_type: 'academic',
  created_at: joined, archived_at: null, current_membership_id: membership, created_by_user_id: user, department_id: null, team_id: null }
const episode = { id: membership, project_id: project, user_id: user, joined_at: joined, role: 'leader' }
const signal = new AbortController().signal
function setup(handler) {
  const calls = []
  const client = createApiClient({ request: async (url, options) => {
    const request = { path: url, method: options.method ?? 'GET', body: options.body && JSON.parse(options.body) }
    calls.push(request)
    const [status, body] = await handler(request)
    return new Response(status === 204 ? null : JSON.stringify(body), { status })
  } })
  return { api: projectApi(client), calls }
}
test('project routes require a session and only accept scoped UUID paths', () => {
  for (const path of ['/projects', '/projects/independent', '/projects/organization/' + org, '/projects/new/' + org, '/projects/' + project + '/history']) {
    assert.equal(resolveRoute(path), path)
    assert.equal(requiresSession(resolveRoute(path)), true)
  }
  for (const path of ['//external/projects', '/projects/organization/xyz', '/projects/' + project + '/tasks/invalid', '/projects/new/' + org + '/extra']) {
    assert.equal(resolveRoute(path), undefined)
  }
})

test('register filters only the authorized list across independent and organization workspaces', async () => {
  const { api, calls } = setup(() => [200, [row, { ...row, id: other, organization_id: org, project_type: 'corporate', archived_at: joined }]])
  const rows = await api.list(signal)
  assert.deepEqual(projectsInScope(rows, null).map(item => item.id), [project])
  assert.deepEqual(projectsInScope(rows, org).map(item => item.archivedAt), [joined])
  assert.deepEqual(projectsInScope(rows, user), [])
  assert.equal(calls.length, 1)
  assert.equal(roleLabel(rows[0].type, 'leader'), 'Project Leader')
  assert.equal(roleLabel(rows[1].type, 'leader'), 'Project Manager')
})

test('creation, edit and archive use authoritative project responses', async () => {
  const { api, calls } = setup(request => {
    if (request.path.endsWith('/archive')) return [200, { ...row, archived_at: joined }]
    if (request.method === 'PATCH') return [200, { ...row, ...request.body }]
    return [201, { ...row, ...request.body }]
  })
  const input = { name: 'Survey', description: 'Field records' }
  assert.equal((await api.create({ ...input, organization_id: null, project_type: 'academic' }, signal)).type, 'academic')
  assert.equal((await api.create({ ...input, organization_id: org, project_type: 'corporate' }, signal)).organizationId, org)
  assert.deepEqual(await api.edit(project, input, signal).then(item => [item.name, item.description]), ['Survey', 'Field records'])
  assert.equal((await api.archive(project, signal)).archivedAt, joined)
  assert.deepEqual(calls.map(request => request.method), ['POST', 'POST', 'PATCH', 'POST'])
})

test('explicit member management preserves role identifiers and recorded episodes', async () => {
  const { api, calls } = setup(request => {
    if (request.method === 'DELETE') return [204]
    if (request.path.endsWith('/history')) return [200, [{ ...episode, left_at: joined }, { ...episode, id: other, left_at: null }]]
    if (request.path.endsWith('/leadership-transfer')) return [200, {
      current_leader: { ...episode, user_id: successor }, outgoing_leader: { ...episode, role: 'student' },
    }]
    return [request.method === 'POST' ? 201 : 200, { ...episode, user_id: successor, role: request.body.role }]
  })
  assert.equal((await api.add(project, successor, 'student', signal)).role, 'student')
  assert.equal((await api.change(project, successor, 'faculty_mentor', signal)).role, 'faculty_mentor')
  await api.remove(project, successor, signal)
  assert.deepEqual((await api.history(project, signal)).map(item => [item.id, item.left]), [[membership, joined], [other, null]])
  assert.equal((await api.transfer(project, successor, signal)).outgoing.role, 'student')
  assert.equal(calls.at(-1).body.successor_user_id, successor)
})

test('mismatched project resources and stale cancelled reads fail closed', async () => {
  let reply
  const { api } = setup(async request => {
    if (request.path.endsWith('/members')) return [200, [{ ...episode, project_id: other, email: 'sample@example.test' }]]
    return new Promise(resolve => { reply = resolve })
  })
  await assert.rejects(api.members(project, signal))
  const controller = new AbortController()
  const pending = api.detail(project, controller.signal)
  controller.abort()
  reply([200, row])
  await assert.rejects(pending, { name: 'AbortError' })
})

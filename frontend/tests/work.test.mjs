import test from 'node:test'
import assert from 'node:assert/strict'
import { createApiClient } from '../src/api/client.ts'
import { resolveRoute, requiresSession } from '../src/account/routes.ts'
import { workApi, statuses, transitions } from '../src/work/api.ts'

const id = (n) => 'bad00000-0000-4000-8000-' + String(n).padStart(12, '0')
const project = id(1)
const task = { id: id(2), project_id: project, milestone_id: id(3), title: 'Survey spillway', description: '',
  status: 'todo', priority: 'high', due_date: '2026-12-26', assignee_user_id: id(4),
  created_at: '2026-12-25T11:00:00Z', updated_at: '2026-12-25T11:00:00Z', completed_at: null }
const milestone = { id: id(3), project_id: project, name: 'Survey', description: '', status: 'planned', position: 2,
  target_date: null, created_at: task.created_at, updated_at: task.updated_at, archived_at: null }
const signal = new AbortController().signal
function setup(handler) {
  const calls = []
  const client = createApiClient({ request: async (path, opts) => {
    const req = { path, method: opts.method ?? 'GET', body: opts.body && JSON.parse(opts.body) }
    calls.push(req)
    const [status, payload] = await handler(req)
    return new Response(JSON.stringify(payload), { status })
  } })
  return { api: workApi(client), calls }
}

test('authorized project routes accept only valid milestone and task detail identities', () => {
  for (const path of [`/projects/${project}/tasks/${task.id}`, `/projects/${project}/milestones/${milestone.id}`]) {
    assert.equal(resolveRoute(path), path)
    assert.equal(requiresSession(resolveRoute(path)), true)
    assert.equal(resolveRoute(path + '/extra'), undefined)
  }
  assert.equal(resolveRoute(`/projects/${project}/tasks/fake`), undefined)
})

test('milestone mutations use creation, edit and archival contracts', async () => {
  const { api, calls } = setup(req => [
    req.method === 'POST' && !req.path.endsWith('archive') ? 201 : 200,
    req.method === 'GET' ? [milestone] : { ...milestone, ...req.body, archived_at: req.path.endsWith('/archive') ? task.created_at : null },
  ])
  const input = { name: milestone.name, description: '', position: 2, target_date: null }
  assert.equal((await api.milestones(project, signal))[0].position, 2)
  assert.equal((await api.saveMilestone(project, signal, input)).status, 'planned')
  assert.equal((await api.saveMilestone(project, signal, { ...input, status: 'in_progress' }, milestone.id)).status, 'in_progress')
  assert.equal((await api.archiveMilestone(project, milestone.id, signal)).archived, task.created_at)
  assert.deepEqual(calls.map(call => call.method), ['GET', 'POST', 'PATCH', 'POST'])
})

test('task page sends authoritative filters, sorting and offset and preserves civil dates', async () => {
  const { api, calls } = setup(() => [200, { items: [task], total: 31, offset: 24, limit: 24 }])
  const result = await api.tasks(project, { priority: 'high', milestone_id: milestone.id, due_before: '2026-12-26', sort_by: 'due_date' }, 24, signal)
  const query = new URL(calls[0].path, 'https://buildtrace.invalid').searchParams
  assert.equal(query.get('offset'), '24')
  assert.equal(query.get('limit'), '24')
  assert.equal(query.get('priority'), 'high')
  assert.equal(query.get('sort_by'), 'due_date')
  assert.equal(result.total, 31)
  assert.equal(result.items[0].due, '2026-12-26')
})

test('task status and assignment updates are distinct and conflicts propagate', async () => {
  const { api, calls } = setup(req => req.body.status === 'todo' ? [409, { detail: 'Invalid task status transition' }] : [200, { ...task, ...req.body }])
  assert.deepEqual(Object.keys(transitions), statuses)
  assert.deepEqual(transitions.completed, ['in_progress'])
  await api.updateTask(project, task.id, { status: 'blocked' }, signal)
  await api.updateTask(project, task.id, { assignee_user_id: id(5), milestone_id: null }, signal)
  await assert.rejects(api.updateTask(project, task.id, { status: 'todo' }, signal), { status: 409 })
  assert.deepEqual(calls[0].body, { status: 'blocked' })
  assert.deepEqual(calls[1].body, { assignee_user_id: id(5), milestone_id: null })
})

test('scope mismatches, revoked access, and cancelled old project responses fail closed', async () => {
  let complete
  const { api } = setup(req => {
    if (req.path.endsWith('/milestones')) return [403, {}]
    if (req.path.endsWith(task.id)) return [200, { ...task, project_id: id(5) }]
    return new Promise(resolve => { complete = resolve })
  })
  await assert.rejects(api.task(project, task.id, signal), { kind: 'invalid-response' })
  await assert.rejects(api.milestones(project, signal), { status: 403 })
  const abort = new AbortController()
  const active = api.tasks(project, {}, 0, abort.signal)
  abort.abort()
  complete([200, { items: [task], total: 1, offset: 0, limit: 24 }])
  await assert.rejects(active, { name: 'AbortError' })
})

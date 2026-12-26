import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { requiresSession, resolveRoute } from '../src/account/routes.ts'
import { collaborationApi, scheduleInput } from '../src/collaboration/api.ts'

const id = (n) => 'ab000000-0000-4000-8000-' + String(n).padStart(12, '0')
const [project, taskId, person, itemId, childId, templateId] = [1, 2, 3, 4, 5, 6].map(id)
const date = '2026-12-26T10:00:00Z'
const item = { id: itemId, label: 'Check calibration', position: 0, completed_at: date, completed_by_user_id: person }
const detail = { task_id: taskId, checklist: [item], checklist_completed: 1, subtasks: [], prerequisites: [], blocked: false,
  blocked_scope: 'visible_prerequisites', watching: false, collaborator_user_ids: [person], schedule: { start_date: '2026-12-26', due_date: null } }
const signal = new AbortController().signal
function setup(handler) {
  const calls = []
  const client = createApiClient({ request: async (path, opts) => {
    const request = { path, method: opts.method ?? 'GET', body: opts.body && JSON.parse(opts.body) }
    calls.push(request)
    const [status, payload] = await handler(request)
    return new Response(status === 204 ? null : JSON.stringify(payload), { status })
  } })
  return { calls, api: collaborationApi(client) }
}
test('collaboration reads bind task scope and verify true checklist totals', async () => {
  let response = detail
  const { api } = setup(() => [200, response])
  const read = await api.detail(project, taskId, signal)
  assert.equal(read.completed, 1)
  assert.equal(read.items[0].actor, person)
  assert.equal(read.schedule.start_date, '2026-12-26')
  response = { ...detail, task_id: childId }
  await assert.rejects(api.detail(project, taskId, signal), { kind: 'invalid-response' })
  response = { ...detail, checklist_completed: 2 }
  await assert.rejects(api.detail(project, taskId, signal), { kind: 'invalid-response' })
})
test('schedule validates civil date ordering and preserves explicit nulls', async () => {
  assert.throws(() => scheduleInput('2026-12-27', '2026-12-26'), { code: 'task_schedule_range' })
  const { api, calls } = setup(req => [200, req.body])
  assert.deepEqual(await api.schedule(project, taskId, scheduleInput('2026-12-26', null), signal), { start_date: '2026-12-26', due_date: null })
  assert.equal(calls[0].method, 'PATCH')
  assert.ok(calls[0].path.endsWith('/schedule'))
})
test('checklist reorder submits complete identities and edit retains recorded attribution', async () => {
  const { api, calls } = setup(req => req.path.endsWith('/reorder') ? [200, [item]] : [200, item])
  assert.deepEqual((await api.orderItems(project, taskId, [itemId], signal)).map(row => row.id), [itemId])
  const saved = await api.editItem(project, taskId, itemId, { completed: true }, signal)
  assert.equal(saved.completed, date)
  assert.equal(saved.actor, person)
  assert.deepEqual(calls[0].body, { item_ids: [itemId] })
})
test('prerequisite and participant paths remain directed, scoped and read checked', async () => {
  const { api, calls } = setup(req => req.path.endsWith(childId)
    ? [409, { detail: 'Dependency would create a cycle' }] : [204])
  await assert.rejects(api.dependency(project, taskId, childId, signal), { code: 'task_dependency_cycle' })
  await api.participant(project, taskId, person, true, signal)
  await api.watch(project, taskId, false, signal)
  assert.deepEqual(calls.map(req => [req.method, req.path.split('/').slice(-2)]), [
    ['POST', ['dependencies', childId]], ['POST', ['collaborators', person]], ['DELETE', [taskId, 'watch']],
  ])
})
test('subtask creation rejects a cross-project task response and detachment uses only the relationship endpoint', async () => {
  const { api, calls } = setup(req => req.method === 'POST' ? [201, { id: childId, project_id: person }] : [204])
  await assert.rejects(api.subtask(project, taskId, { title: 'Check', description: '', priority: 'medium', assignee_user_id: person,
    milestone_id: null, due_date: null }, signal), { kind: 'invalid-response' })
  await api.detach(project, taskId, 'subtasks', childId, signal)
  assert.match(calls[1].path, /\/subtasks\//)
})
test('comments send deduplicated explicit mentions and edit only the body', async () => {
  const comment = { id: itemId, author_user_id: person, body: 'Field record', created_at: date, edited_at: null, removed_at: null, mentioned_user_ids: [person] }
  const { api, calls } = setup(req => [req.method === 'POST' ? 201 : 200, comment])
  assert.deepEqual((await api.addComment(project, taskId, comment.body, [person, person], signal)).mentions, [person])
  await api.editComment(project, taskId, itemId, 'Updated', signal)
  assert.deepEqual(calls[0].body.mention_user_ids, [person])
  assert.deepEqual(calls[1].body, { body: 'Updated' })
})
test('project templates are protected and apply uses only current assignee and date', async () => {
  const path = `/projects/${project}/templates`
  assert.equal(resolveRoute(path), path)
  assert.equal(requiresSession(path), true)
  const created = { id: childId, project_id: project, title: 'Survey', description: '', status: 'todo', priority: 'medium',
    assignee_user_id: person, milestone_id: null, due_date: null, created_at: date, updated_at: date, completed_at: null }
  const { api, calls } = setup(() => [201, created])
  assert.equal((await api.applyTemplate(project, templateId, person, null, signal)).id, childId)
  assert.deepEqual(calls[0].body, { assignee_user_id: person, start_date: null })
})
test('cancelled collaboration response cannot publish after switching resources', async () => {
  let respond
  const { api } = setup(() => new Promise(resolve => { respond = resolve }))
  const abort = new AbortController()
  const pending = api.detail(project, taskId, abort.signal)
  abort.abort()
  respond([200, detail])
  await assert.rejects(pending, { name: 'AbortError' })
})

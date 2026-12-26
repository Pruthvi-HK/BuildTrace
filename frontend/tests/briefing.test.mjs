import test from 'node:test'
import assert from 'node:assert/strict'
import { createApiClient } from '../src/api/client.ts'
import { resolveRoute, requiresSession } from '../src/account/routes.ts'
import { projectApi } from '../src/projects/api.ts'
import { briefingWork, canAccessReviewQueue } from '../src/projects/briefing.ts'

const id = (n) => 'ab000000-0000-4000-8000-' + String(n).padStart(12, '0')
const [project, task, actor, event] = [1, 2, 3, 4].map(id)
const signal = new AbortController().signal
function setup(handler) {
  const requests = []
  const api = projectApi(createApiClient({ request: async (path) => {
    requests.push(new URL(path, 'https://buildtrace.invalid'))
    return new Response(JSON.stringify(await handler()), { status: 200 })
  } }))
  return { api, requests }
}
test('briefing uses accountable student scope and separates review visibility', () => {
  assert.deepEqual(briefingWork('student', actor).query, { assignee_user_id: actor, sort_by: 'due_date', sort_order: 'asc' })
  assert.equal(briefingWork('leader', actor).query.status, 'in_progress')
  assert.deepEqual(briefingWork('faculty_mentor', actor).query, {})
  assert.equal(canAccessReviewQueue('student'), false)
  assert.equal(canAccessReviewQueue('faculty_mentor'), true)
})
test('activity direct routes require session and scoped UUID identities', () => {
  const path = `/projects/${project}/activity/${task}`
  assert.equal(resolveRoute(path), path)
  assert.equal(requiresSession(path), true)
  assert.equal(resolveRoute(path + '/extra'), undefined)
  assert.equal(resolveRoute(`/projects/${project}/activity/invalid`), undefined)
})
test('overview uses bounded query pages and independent resource endpoints', async () => {
  const { api, requests } = setup(() => ({ items: [], total: 0, offset: 0, limit: 5 }))
  await api.work.tasks(project, briefingWork('leader', actor).query, 0, signal, 5)
  await api.evidence.queue(project, 0, signal, undefined, 3)
  assert.deepEqual(requests.map((r) => [r.pathname, r.searchParams.get('limit')]), [
    [`/api/v1/projects/${project}/tasks`, '5'], [`/api/v1/projects/${project}/review-queue`, '3'],
  ])
})
test('task activity keeps server order, recorded identities and pagination and rejects cross-task rows', async () => {
  const row = { id: event, task_id: task, actor_user_id: actor, event_type: 'status_changed',
    created_at: '2026-12-26T00:00:00Z', old_values: { status: 'todo' }, new_values: { status: 'in_progress' } }
  const page = { items: [row, { ...row, id: id(5) }], total: 26, offset: 24, limit: 24 }
  const { api, requests } = setup(() => page)
  const result = await api.work.activity(project, task, 24, signal)
  assert.equal(requests[0].searchParams.get('offset'), '24')
  assert.deepEqual(result.items.map((r) => r.id), [event, id(5)])
  assert.deepEqual(result.items[0].before, { status: 'todo' })
  assert.equal(result.items[0].actor, actor)
  row.task_id = id(12)
  await assert.rejects(api.work.activity(project, task, 24, signal), { kind: 'invalid-response' })
})

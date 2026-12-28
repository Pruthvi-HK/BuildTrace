import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { notificationApi, noticePath } from '../src/notifications/api.ts'
import { requiresSession, resolveRoute } from '../src/account/routes.ts'

const id = '11111111-1111-4111-8111-111111111111'
const project = '22222222-2222-4222-8222-222222222222'
const task = '33333333-3333-4333-8333-333333333333'
const timestamp = '2026-12-27T12:00:00.000123Z'
const row = { id, project_id: project, task_id: task, kind: 'task_assigned', project_type: 'corporate',
  title: 'Review drawings', project_name: 'Harbor review', occurred_at: timestamp, created_at: timestamp, read_at: null }

test('notification centre is a protected route and uses exact task destinations', async () => {
  assert.equal(requiresSession(resolveRoute('/notifications')), true)
  const transport = createApiClient({ request: async () => Response.json({ items: [row], more: false }) })
  const result = await notificationApi(transport).list(false, false, undefined, new AbortController().signal)
  assert.equal(noticePath(result.items[0]), `/projects/${project}/tasks/${task}`)
  assert.equal(result.items[0].read, null)
  assert.equal(result.items[0].mode, 'corporate')
})

test('notification pagination preserves both cursor fields and the filters', async () => {
  const transport = createApiClient({ request: async (path) => {
    const values = new URL(path, 'https://buildtrace.invalid').searchParams
    assert.equal(values.get('state'), 'unread')
    assert.equal(values.get('category'), 'task_assigned')
    assert.equal(values.get('before'), timestamp)
    assert.equal(values.get('before_id'), id)
    return Response.json({ items: [], more: false })
  } })
  await notificationApi(transport).list(true, true, { created: timestamp, id }, new AbortController().signal)
})

test('mark all uses the persisted boundary and surfaces a failed operation', async () => {
  const transport = createApiClient({ request: async (path, options) => {
    assert.equal(path, '/api/v1/notifications/read-all')
    assert.equal(options.method, 'POST')
    assert.deepEqual(JSON.parse(options.body), { created_at: timestamp, id })
    return Response.json({}, { status: 503 })
  } })
  await assert.rejects(notificationApi(transport).readAll({ created: timestamp, id }, new AbortController().signal),
    { kind: 'unavailable' })
})

test('late unread counts cannot update a signed-out session', async () => {
  let respond
  const transport = createApiClient({ request: () => new Promise((resolve) => { respond = resolve }) })
  transport.setToken('test-account')
  const pending = notificationApi(transport).count(new AbortController().signal)
  transport.clearSession()
  respond(Response.json({ unread: 5 }))
  await assert.rejects(pending, { name: 'AbortError' })
})

test('catalogue notifications resolve only their typed and authorized route shapes', async () => {
  const variants = [
    [{ kind: 'project_role_changed' }, `/projects/${project}/members`],
    [{ kind: 'organization_member_added', project_id: null, organization_id: project, project_type: null }, `/organizations/${project}/overview`],
    [{ kind: 'evidence_changes_requested', submission_id: task }, `/projects/${project}/submissions/${task}`],
    [{ kind: 'milestone_completed', milestone_id: task }, `/projects/${project}/milestones/${task}`],
    [{ kind: 'comment_mentioned' }, `/projects/${project}/tasks/${task}`],
  ]
  for (const [event, expected] of variants) {
    const transport = createApiClient({request: async () => Response.json({items: [{...row, ...event}], more: false})})
    const result = await notificationApi(transport).list(false, false, undefined, new AbortController().signal)
    assert.equal(noticePath(result.items[0]), expected)
  }
  const transport = createApiClient({request: async () => Response.json({
    items: [{...row, kind: 'evidence_approved', submission_id: '../../account'}], more: false,
  })})
  await assert.rejects(notificationApi(transport).list(false, false, undefined, new AbortController().signal),
    { kind: 'invalid-response' })
})

test('deadline notices retain civil dates and validate exact task and milestone destinations', async () => {
  const load = (event) => notificationApi(createApiClient({
    request: async () => Response.json({ items: [{ ...row, ...event }], more: false }),
  })).list(false, false, undefined, new AbortController().signal)
  const date = '2026-12-27'
  const [{ deadline, ...notice }] = (await load({ kind: 'task_due_soon', deadline_on: date })).items
  assert.equal(deadline, date)
  assert.equal(noticePath({ deadline, ...notice }), `/projects/${project}/tasks/${task}`)
  const milestone = (await load({ kind: 'milestone_escalated', task_id: null, milestone_id: task, deadline_on: date })).items[0]
  assert.equal(noticePath(milestone), `/projects/${project}/milestones/${task}`)
  await assert.rejects(load({ kind: 'task_overdue' }), { kind: 'invalid-response' })
  await assert.rejects(load({ kind: 'task_overdue', deadline_on: '2026-02-30' }), { kind: 'invalid-response' })
})

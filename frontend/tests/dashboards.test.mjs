import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeDashboard, reportingApi } from '../src/dashboards/api.ts'
import { dashboardRoute } from '../src/dashboards/routes.ts'
import { requiresSession, resolveRoute } from '../src/account/routes.ts'
import { createApiClient } from '../src/api/client.ts'

const project = 'bbbbbbbb-0000-4000-8000-000000000001'
const other = 'bbbbbbbb-0000-4000-8000-000000000002'
const route = `/dashboard/projects/${project}`
const metrics = { as_of: '2026-12-27', total: 0, todo: 0, in_progress: 0, blocked: 0, completed: 0, overdue: 0, upcoming: 0 }
const work = { metrics, active: 0, attention: [], pending_count: null, pending: [], feedback: [] }
const payload = { ...work, id: project, name: 'Corporate test', project_type: 'corporate', role: 'student',
  archived: true, milestone_count: null, milestones: [] }

test('all dashboard routes require an authenticated session', () => {
  for (const path of ['/dashboard', route, `/dashboard/organizations/${other}`]) {
    assert.equal(resolveRoute(path), path)
    assert.equal(requiresSession(resolveRoute(path)), true)
  }
  for (const path of [route + '/', '/dashboard/projects/wrong', route.replace('dashboard', 'other'), route.slice(1)]) {
    assert.equal(dashboardRoute(path), undefined)
  }
})

test('archived assignment reporting preserves zero counts and unavailable review totals', () => {
  const data = decodeDashboard(route, payload)
  assert.equal(data.scope, 'project')
  assert.equal(data.role, 'student')
  assert.equal(data.archived, true)
  assert.equal(data.completed, 0)
  assert.equal(data.pendingCount, null)
  assert.deepEqual(data.status.map((row) => row.count), [0, 0, 0, 0])
})

test('scoped reporting rejects mismatched routes and foreign project drill-down rows', () => {
  assert.throws(() => decodeDashboard(route, { ...payload, id: other }))
  assert.throws(() => decodeDashboard(route, { ...payload, pending: [{ id: project, project_id: other }] }))
  assert.throws(() => decodeDashboard(route, { ...payload, attention: Array(9).fill(null) }))
})

test('late dashboard data is rejected after account logout', async () => {
  let finish
  const transport = createApiClient({ request: () => new Promise((resolve) => { finish = resolve }) })
  transport.setToken('test-session')
  const pending = reportingApi(transport).get(route, new AbortController().signal)
  transport.clearSession()
  finish(Response.json(payload))
  await assert.rejects(pending, { name: 'AbortError' })
})

test('dashboard requests use bearer transport and invalidate the session on unauthorized responses', async () => {
  let ended = false
  const transport = createApiClient({
    request: async (path, options) => {
      assert.equal(path, `/api/v1/projects/${project}/dashboard`)
      assert.equal(options.headers.get('Authorization'), 'Bearer test-session')
      assert.equal(options.cache, 'no-store')
      return Response.json({}, { status: 401 })
    },
    onSessionEnded: () => { ended = true },
  })
  transport.setToken('test-session')
  await assert.rejects(reportingApi(transport).get(route, new AbortController().signal))
  assert.equal(ended, true)
})

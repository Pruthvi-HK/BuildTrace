import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { resolveRoute, requiresSession } from '../src/account/routes.ts'
import { projectReports } from '../src/reports/api.ts'

const project = '88888888-8888-4888-8888-000000000001'
test('report routes require a session and validate scope identifiers', () => {
  for (const path of [`/reports/${project}`, '/reports/personal', `/reports/organization/${project}`]) {
    assert.equal(resolveRoute(path), path)
    assert.equal(requiresSession(resolveRoute(path)), true)
  }
  assert.equal(resolveRoute('/reports/organization/not-an-id'), undefined)
})

test('preview and download send identical applied filters on authenticated report paths', async () => {
  const calls = []
  const transport = createApiClient({request: async (path, init) => {
    calls.push([path, JSON.parse(init.body), init.headers.get('Authorization')])
    return path.includes('/preview')
      ? Response.json({ title: 'Task register', project: 'Survey', columns: ['Task'], rows: [['Check field records']], more: false })
      : new Response('Task\r\nCheck field records\r\n')
  }})
  transport.setToken('synthetic-report-account')
  const reports = projectReports(transport)
  const signal = new AbortController().signal
  const filter = { priority: 'high', status: 'todo' }
  assert.deepEqual((await reports.preview(project, 'tasks', filter, 25, signal)).rows, [['Check field records']])
  assert.equal(await (await reports.download(project, 'tasks', filter, 'csv', signal)).text(),
    'Task\r\nCheck field records\r\n')
  assert.deepEqual(calls, [
    [`/api/v1/projects/${project}/reports/tasks/preview?offset=25`, filter, 'Bearer synthetic-report-account'],
    [`/api/v1/projects/${project}/reports/tasks/export/csv`, filter, 'Bearer synthetic-report-account'],
  ])
})

test('late reports cannot publish after report scope or account changes', async () => {
  const calls = []
  const transport = createApiClient({ request: () => new Promise((resolve) => calls.push(resolve)) })
  transport.setToken('synthetic-first-account')
  const reports = projectReports(transport)
  const oldScope = new AbortController()
  const old = reports.preview(project, 'tasks', {}, 0, oldScope.signal)
  const oldRejected = assert.rejects(old, { name: 'AbortError' })
  oldScope.abort()
  const pending = reports.preview('personal', 'progress', {}, 0, new AbortController().signal)
  const pendingRejected = assert.rejects(pending, { name: 'AbortError' })
  transport.clearSession()
  transport.setToken('synthetic-second-account')
  const current = reports.preview('personal', 'progress', {}, 0, new AbortController().signal)
  const response = (name) => Response.json({ title: 'Tasks', project: name, columns: ['Task'], rows: [], more: false })
  calls[2](response('Current workspace'))
  calls[0](response('Previous project'))
  calls[1](response('Previous account'))
  await Promise.all([oldRejected, pendingRejected])
  assert.equal((await current).project, 'Current workspace')
})

import test from 'node:test'
import assert from 'node:assert/strict'
import { resolveObjectURL } from 'node:buffer'
import { createApiClient } from '../src/api/client.ts'
import { resolveRoute, requiresSession } from '../src/account/routes.ts'
import { attachmentError, downloadName, evidenceApi, reviewInput, saveAttachment, submissionForm } from '../src/evidence/api.ts'

const id = (n) => 'ab000000-0000-4000-8000-' + String(n).padStart(12, '0')
const [project, task, evidence, author, attachmentId, reviewer] = [1, 2, 3, 4, 5, 6].map(id)
const date = '2026-12-26T10:00:00Z'
const file = { id: attachmentId, original_filename: 'notes.txt', byte_size: 3, scan_status: 'not_scanned' }
const row = { id: evidence, project_id: project, task_id: task, submitted_by_user_id: author, explanation: 'Field note',
  created_at: date, review_status: 'submitted', files: [file] }
const review = { id: id(7), submission_id: evidence, project_id: project, reviewer_user_id: reviewer,
  created_at: date, decision: 'rejected', review_status: 'rejected', feedback: 'Record the waterline.' }
const signal = new AbortController().signal
const json = (body, status = 200) => new Response(JSON.stringify(body), { status })

test('evidence detail and task-scoped review queue routes are protected', () => {
  for (const path of [`/projects/${project}/submissions/${evidence}`, `/projects/${project}/review-queue/${task}`]) {
    assert.equal(resolveRoute(path), path)
    assert.equal(requiresSession(path), true)
    assert.equal(resolveRoute(path + '/extra'), undefined)
  }
  assert.equal(resolveRoute(`/projects/${project}/submissions/example`), undefined)
})
test('multipart uses browser boundary and exact explanation and files fields', async () => {
  const client = createApiClient({ request: async (path, opts) => {
    assert.equal(path, `/api/v1/projects/${project}/tasks/${task}/submissions`)
    assert.equal(opts.headers.get('Authorization'), 'Bearer synthetic')
    assert.equal(opts.headers.has('Content-Type'), false)
    assert.deepEqual([...opts.body.keys()], ['explanation', 'files'])
    assert.equal(opts.body.get('explanation'), 'Field note')
    assert.equal(await opts.body.get('files').text(), 'abc')
    return json(row, 201)
  } })
  client.setToken('synthetic')
  const form = submissionForm(' Field note ', [new File(['abc'], 'notes.txt')])
  assert.equal((await evidenceApi(client).submit(project, task, form, signal)).files[0].scan, 'not_scanned')
  assert.ok(attachmentError([{ name: 'bad.html', size: 3 }]))
  assert.ok(attachmentError(Array.from({ length: 4 }, () => ({ name: 'large.pdf', size: 10 * 1024 * 1024 }))))
  assert.ok(attachmentError([{ name: 'empty.txt', size: 0 }]))
  assert.throws(() => submissionForm(' ', []), { kind: 'validation' })
})
test('evidence rejects a mismatched project, task or submission', async () => {
  let response = row
  const client = createApiClient({ request: async (_, opts) => json(response, opts.method === 'POST' ? 201 : 200) })
  const api = evidenceApi(client)
  response = { ...row, project_id: id(20) }
  await assert.rejects(api.detail(project, evidence, signal), { kind: 'invalid-response' })
  response = { ...row, id: id(20) }
  await assert.rejects(api.detail(project, evidence, signal), { kind: 'invalid-response' })
  response = { ...row, task_id: id(20) }
  await assert.rejects(api.submit(project, task, submissionForm('Field note', []), signal), { kind: 'invalid-response' })
})
test('reviews keep exact identities, require feedback and reject mismatched outcomes', async () => {
  let response = review
  const client = createApiClient({ request: async (_, opts) => {
    if (opts.method === 'POST') {
      assert.deepEqual(JSON.parse(opts.body), { decision: 'rejected', feedback: 'Record the waterline.' })
      return json(response, 201)
    }
    return json({ submission_id: evidence, items: [response] })
  } })
  const api = evidenceApi(client)
  assert.throws(() => reviewInput('changes_requested', ' '), { code: 'evidence_feedback_required' })
  assert.deepEqual(reviewInput('approved', ''), { decision: 'approved', feedback: null })
  assert.equal((await api.decide(project, evidence, reviewInput('rejected', review.feedback), signal)).id, review.id)
  assert.equal((await api.history(project, evidence, signal))[0].reviewer, reviewer)
  response = { ...review, submission_id: id(21) }
  await assert.rejects(api.history(project, evidence, signal), { kind: 'invalid-response' })
  await assert.rejects(api.decide(project, evidence, reviewInput('rejected', review.feedback), signal), { kind: 'invalid-response' })
})
test('download verifies attachment disposition, size and session before releasing bytes', async () => {
  let response = new Response('abc', { headers: { 'Content-Length': '3', 'Content-Disposition': "attachment; filename*=UTF-8''notes%20field.txt" } })
  const client = createApiClient({ request: async (path, opts) => {
    assert.equal(path, `/api/v1/projects/${project}/submissions/${evidence}/files/${attachmentId}/download`)
    assert.equal(opts.headers.get('Authorization'), 'Bearer synthetic')
    return response
  } })
  client.setToken('synthetic')
  const api = evidenceApi(client)
  const attachment = { id: attachmentId, bytes: 3, name: 'notes.txt', scan: 'not_scanned' }
  const result = await api.download(project, evidence, attachment, signal)
  assert.equal(result.name, 'notes field.txt')
  assert.equal(result.blob.type, 'application/octet-stream')
  assert.equal(await result.blob.text(), 'abc')
  response = new Response('ab', { headers: { 'Content-Length': '3', 'Content-Disposition': 'attachment' } })
  await assert.rejects(api.download(project, evidence, attachment, signal), { kind: 'invalid-response' })
  response = new Response('abc', { headers: { 'Content-Length': '3', 'Content-Disposition': 'inline' } })
  await assert.rejects(api.download(project, evidence, attachment, signal), { kind: 'invalid-response' })
  assert.equal(downloadName("attachment; filename*=UTF-8''..%2Fnotes.txt", 'notes.txt'), '_notes.txt')
})
test('a late authenticated evidence response is dropped after logout', async () => {
  let respond
  const client = createApiClient({ request: () => new Promise(resolve => { respond = resolve }) })
  client.setToken('synthetic')
  const pending = evidenceApi(client).detail(project, evidence, signal)
  client.clearSession()
  respond(json(row))
  await assert.rejects(pending, { name: 'AbortError' })
})

test('a concurrent review conflict is surfaced without repeating the write', async () => {
  let count = 0
  const client = createApiClient({ request: async () => {
    count += 1
    return json({ detail: 'Evidence submission has already been reviewed' }, 409)
  } })
  await assert.rejects(evidenceApi(client).decide(project, evidence, reviewInput('approved', ''), signal), {
    code: 'evidence_review_conflict', status: 409,
  })
  assert.equal(count, 1)
})
test('temporary attachment link is removed and its object URL is revoked', () => {
  const previous = { document: globalThis.document, window: globalThis.window }
  let release
  let clicked = false
  let removed = false
  const link = { click() { clicked = true }, remove() { removed = true } }
  globalThis.document = { createElement: () => link, body: { append: () => {} } }
  globalThis.window = { setTimeout(callback) { release = callback } }
  try {
    saveAttachment(new Blob(['abc']), 'notes.txt')
    assert.equal(link.download, 'notes.txt')
    assert.match(link.href, /^blob:/)
    assert.ok(clicked && removed)
    assert.ok(resolveObjectURL(link.href))
    release()
    assert.equal(resolveObjectURL(link.href), undefined)
  } finally {
    globalThis.document = previous.document
    globalThis.window = previous.window
  }
})

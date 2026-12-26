import { ApiError } from '../api/client.ts'
import type { ApiClient } from '../api/client.ts'
import { array, choice, id, nullable, number, record, string } from '../work/api.ts'

export const pageSize = 20
export const decisions = ['approved', 'changes_requested', 'rejected'] as const
export type Decision = typeof decisions[number]
export const reviewLabels = { submitted: 'Awaiting review', approved: 'Approved', changes_requested: 'Changes requested', rejected: 'Rejected' }
export const allowedExtensions = ['.pdf', '.png', '.jpg', '.jpeg', '.txt'] as const
const mib = 1024 * 1024
export const uploadLimits = { count: 5, file: 10 * mib, total: 30 * mib }
export function attachmentError(files: readonly Pick<File, 'name' | 'size'>[]) {
  if (files.length > uploadLimits.count) return 'Choose up to five attachments.'
  if (files.some((file) => !allowedExtensions.some((extension) => file.name.toLowerCase().endsWith(extension)))) {
    return 'Choose PDF, PNG, JPEG, or TXT files.'
  }
  if (files.some((file) => file.size === 0 || file.size > uploadLimits.file)) return 'Each attachment must be nonempty and at most 10 MiB.'
  if (files.reduce((sum, file) => sum + file.size, 0) > uploadLimits.total) return 'Attachments must total at most 30 MiB.'
}
export function submissionForm(explanation: string, files: readonly File[]) {
  const form = new FormData()
  const text = explanation.trim()
  const error = attachmentError(files)
  if (error || !text || text.length > 5000) throw new ApiError('validation')
  form.append('explanation', text)
  for (const file of files) form.append('files', file)
  return form
}
export function reviewInput(decision: Decision, feedback: string) {
  const text = feedback.trim()
  if (text.length > 5000 || (!text && decision !== 'approved')) throw new ApiError('validation', undefined, 'evidence_feedback_required')
  return { decision, feedback: text || null }
}
function file(value: unknown) {
  const row = record(value)
  return { id: id(row.id), name: string(row.original_filename), bytes: number(row.byte_size),
    scan: choice(row.scan_status, ['clean', 'not_scanned'] as const) }
}
export type Attachment = ReturnType<typeof file>
function scoped(value: unknown, project: string) {
  const row = record(value)
  if (id(row.project_id) !== id(project)) throw new TypeError('Evidence project mismatch')
  return row
}
function submission(value: unknown, project: string, taskId?: string, expected?: string) {
  const row = scoped(value, project)
  if ((taskId && id(row.task_id) !== id(taskId)) || (expected && id(row.id) !== id(expected))) throw new TypeError('Evidence mismatch')
  return { id: id(row.id), taskId: id(row.task_id), submitter: id(row.submitted_by_user_id), explanation: string(row.explanation),
    created: string(row.created_at), state: choice(row.review_status, ['submitted', ...decisions] as const), files: array(row.files, file) }
}
export type Submission = ReturnType<typeof submission>
function review(value: unknown, project: string, submissionId: string) {
  const row = scoped(value, project)
  if (id(row.submission_id) !== id(submissionId)) throw new TypeError('Review submission mismatch')
  return { id: id(row.id), reviewer: id(row.reviewer_user_id), decision: choice(row.decision, decisions),
    feedback: nullable(row.feedback, string), created: string(row.created_at) }
}
function page<T>(value: unknown, decode: (item: unknown) => T) {
  const row = record(value)
  return { items: array(row.items, decode), total: number(row.total), limit: number(row.limit), offset: number(row.offset) }
}
export function downloadName(disposition: string | null, fallback: string) {
  const extended = /(?:^|;)\s*filename\*=UTF-8''([^;]+)/i.exec(disposition ?? '')?.[1]
  const basic = /(?:^|;)\s*filename="([^"]*)"/i.exec(disposition ?? '')?.[1]
  let name = basic || fallback
  if (extended) {
    try { name = decodeURIComponent(extended) } catch { /* Use the server's fallback name. */ }
  }
  const safe = Array.from(name, (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127 ? '_' : char)
    .join('').replace(/[\\/:"<>|?*]/g, '_').trim().replace(/^[.]+|[. ]+$/g, '')
  return safe || 'attachment'
}
async function readAttachment(response: Response, signal: AbortSignal, attachment: Attachment) {
  const disposition = response.headers.get('Content-Disposition')
  if (!/^attachment(?:;|$)/i.test(disposition ?? '') || !response.body ||
      response.headers.get('Content-Length') !== String(attachment.bytes)) throw new TypeError('Unexpected file response')
  const reader = response.body.getReader()
  const chunks: ArrayBuffer[] = []
  let received = 0
  try {
    while (true) {
      signal.throwIfAborted()
      const { value, done } = await reader.read()
      if (done) break
      received += value.byteLength
      if (received > attachment.bytes) throw new TypeError('Unexpected attachment size')
      const copy = new Uint8Array(value.byteLength)
      copy.set(value)
      chunks.push(copy.buffer)
    }
    if (received !== attachment.bytes) throw new TypeError('Incomplete attachment')
    return { blob: new Blob(chunks, { type: 'application/octet-stream' }), name: downloadName(disposition, attachment.name) }
  } finally {
    void reader.cancel().catch(() => undefined)
    reader.releaseLock()
  }
}
export function saveAttachment(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  try {
    link.href = url
    link.download = name
    document.body.append(link)
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}
export function evidenceApi(client: ApiClient) {
  const project = (p: string) => `/api/v1/projects/${id(p)}` as const
  const task = (p: string, t: string) => `${project(p)}/tasks/${id(t)}/submissions` as const
  const entry = (p: string, item: string) => `${project(p)}/submissions/${id(item)}` as const
  const paging = (offset: number) => new URLSearchParams({ limit: String(pageSize), offset: String(offset) })
  return {
    list: (p: string, t: string, offset: number, signal: AbortSignal) =>
      client.get(`${task(p, t)}?${paging(offset)}`, (value) => page(value, (item) => submission(item, p, t)), signal),
    submit: (p: string, t: string, form: FormData, signal: AbortSignal) =>
      client.send(task(p, t), (value) => submission(value, p, t), { method: 'POST', expectedStatus: 201, body: form, signal }),
    detail: (p: string, item: string, signal: AbortSignal) =>
      client.get(entry(p, item), (value) => submission(value, p, undefined, item), signal),
    history: (p: string, item: string, signal: AbortSignal) =>
      client.get(`${entry(p, item)}/reviews`, (value) => {
        const row = record(value)
        if (id(row.submission_id) !== id(item)) throw new TypeError('Review history mismatch')
        return array(row.items, (r) => review(r, p, item))
      }, signal),
    decide: (p: string, item: string, body: ReturnType<typeof reviewInput>, signal: AbortSignal) =>
      client.send(`${entry(p, item)}/reviews`, (value) => {
        const result = review(value, p, item)
        if (record(value).review_status !== result.decision || result.decision !== body.decision) throw new TypeError('Review outcome mismatch')
        return result
      }, { method: 'POST', expectedStatus: 201, body, signal }),
    queue: (p: string, offset: number, signal: AbortSignal, taskId?: string, limit = pageSize) => {
      const params = paging(offset)
      params.set('limit', String(limit))
      if (taskId) params.set('task_id', id(taskId))
      return client.get(`${project(p)}/review-queue?${params}`, (value) => page(value, (item) => {
        const row = scoped(item, p)
        if (taskId && id(row.task_id) !== id(taskId)) throw new TypeError('Queue task mismatch')
        return { id: id(row.submission_id), taskId: id(row.task_id), taskTitle: string(row.task_title), submitter: id(row.submitted_by_user_id),
          explanation: string(row.explanation), created: string(row.submitted_at), files: array(row.files, file) }
      }), signal)
    },
    download: (p: string, item: string, attachment: Attachment, signal: AbortSignal) =>
      client.send(`${entry(p, item)}/files/${id(attachment.id)}/download`, (payload) => {
        const row = record(payload)
        if (!(row.blob instanceof Blob)) throw new TypeError('Invalid attachment result')
        return { blob: row.blob, name: string(row.name) }
      }, { signal, expectedStatus: 200, download: (response, activeSignal) => readAttachment(response, activeSignal, attachment) }),
  }
}

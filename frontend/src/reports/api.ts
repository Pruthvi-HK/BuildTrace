import type { ApiClient } from '../api/client.ts'
import { isId } from '../organizations/routes.ts'

export const catalogue = {
  progress: 'Project progress', milestones: 'Milestone progress', tasks: 'Task register',
  workload: 'Accountable workload', deadlines: 'Task deadlines', blocked: 'Blocked tasks',
  evidence: 'Evidence submissions', reviews: 'Review decisions', membership: 'Project membership',
  activity: 'Task activity',
}
export type Category = keyof typeof catalogue
export type Format = 'csv' | 'xlsx' | 'pdf'
export type ReportRoute = `/reports/${string}`
export function reportRoute(path: string): ReportRoute | undefined {
  const parts = path.split('/')
  if (path === '/reports/personal') return path
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'reports' &&
      parts[2] === 'organization' && isId(parts[3])) return `/reports/organization/${parts[3].toLowerCase()}`
  if (parts.length === 3 && parts[0] === '' && parts[1] === 'reports' && isId(parts[2])) {
    return `/reports/${parts[2].toLowerCase()}`
  }
}
function invalid(): never { throw new TypeError('Invalid report response') }
type Cell = string | number | null
type Preview = { title: string; project: string; more: boolean; columns: string[]; rows: Cell[][] }
function decode(value: unknown): Preview {
  if (!value || typeof value !== 'object') return invalid()
  const { title, project, columns, rows, more } = Object.fromEntries(Object.entries(value))
  if (typeof title !== 'string' || typeof project !== 'string' || typeof more !== 'boolean' ||
      !Array.isArray(columns) || !columns.every((cell) => typeof cell === 'string') ||
      !Array.isArray(rows) || rows.length > 25 || !rows.every((row) => Array.isArray(row) &&
        row.length === columns.length && row.every((cell) => cell === null ||
          typeof cell === 'string' || typeof cell === 'number'))) return invalid()
  return { title, project, more, columns, rows }
}
const byteLimit = 5 * 1024 * 1024
async function boundedDownload(response: Response, signal: AbortSignal) {
  const reader = response.body?.getReader()
  if (!reader) return invalid()
  const chunks: Uint8Array<ArrayBuffer>[] = []
  let bytes = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      signal.throwIfAborted()
      if (done) break
      bytes += value.length
      if (bytes > byteLimit) return invalid()
      chunks.push(new Uint8Array(value))
    }
    return new Blob(chunks, { type: 'application/octet-stream' })
  } finally {
    await reader.cancel().catch(() => undefined)
    reader.releaseLock()
  }
}
export function projectReports(client: ApiClient) {
  function base(project: string, category: Category) {
    if (project === 'personal') return '/api/v1/reports/personal' as const
    const organization = project.startsWith('organization/') ? project.slice(13) : ''
    if (isId(organization)) return `/api/v1/organizations/${organization}/reports` as const
    if (!isId(project) || !Object.hasOwn(catalogue, category)) return invalid()
    return `/api/v1/projects/${project}/reports/${category}` as const
  }
  return {
    preview(project: string, category: Category, filters: Record<string, unknown>, offset: number, signal: AbortSignal) {
      return client.send(`${base(project, category)}/preview?offset=${offset}`, decode,
        { method: 'POST', body: filters, signal })
    },
    download(project: string, category: Category, filters: Record<string, unknown>, format: Format, signal: AbortSignal) {
      return client.send(`${base(project, category)}/export/${format}`, (value) => value instanceof Blob ? value : invalid(),
        { method: 'POST', body: filters, signal, download: boundedDownload })
    },
  }
}

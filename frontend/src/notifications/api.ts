import type { ProjectType } from '../api/contracts.ts'
import type { ApiClient } from '../api/client.ts'
import { isId } from '../organizations/routes.ts'

const invalid = () => { throw new TypeError('Invalid notification response') }
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid()
  return Object.fromEntries(Object.entries(value))
}
function id(value: unknown) { return typeof value === 'string' && isId(value) ? value : invalid() }
function string(value: unknown) { return typeof value === 'string' ? value : invalid() }
function instant(value: unknown) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : invalid()
}

export const categories = {
  task_assigned: 'Task assignments',
  project_member_added: 'Project membership',
  project_role_changed: 'Project role changes',
  organization_member_added: 'Organization membership',
  organization_role_changed: 'Organization role changes',
  evidence_submitted: 'Evidence submissions',
  evidence_approved: 'Evidence approved',
  evidence_rejected: 'Evidence rejected',
  evidence_changes_requested: 'Evidence changes requested',
  comment_mentioned: 'Comment mentions',
  watched_task_status: 'Watched task updates',
  milestone_completed: 'Milestone completions',
  task_due_soon: 'Tasks due soon',
  task_overdue: 'Overdue tasks',
  task_escalated: 'Escalated tasks',
  milestone_due_soon: 'Milestones due soon',
  milestone_overdue: 'Overdue milestones',
  milestone_escalated: 'Escalated milestones',
}
export type Kind = keyof typeof categories
export function isNotificationKind(value: unknown): value is Kind {
  return typeof value === 'string' && Object.hasOwn(categories, value)
}

const optionalId = (value: unknown) => value == null ? null : id(value)

function decodeNotice(value: unknown) {
  const row = object(value)
  const kind = row.kind
  if (!isNotificationKind(kind)) return invalid()
  const mode = row.project_type
  if (mode !== null && mode !== 'academic' && mode !== 'corporate') return invalid()
  const projectMode: ProjectType | null = mode
  const scheduled = kind.endsWith('_due_soon') || kind.endsWith('_overdue') || kind.endsWith('_escalated')
  const deadline = row.deadline_on == null ? null : string(row.deadline_on)
  if (scheduled !== (deadline !== null)) return invalid()
  if (deadline !== null && (!/^\d{4}-\d{2}-\d{2}$/.test(deadline) ||
    !Number.isFinite(Date.parse(deadline)) ||
    new Date(deadline).toISOString().slice(0, 10) !== deadline)) return invalid()
  const notice = {
    deadline,
    id: id(row.id), project: optionalId(row.project_id), organization: optionalId(row.organization_id),
    task: optionalId(row.task_id), submission: optionalId(row.submission_id), milestone: optionalId(row.milestone_id),
    kind, title: string(row.title), projectName: string(row.project_name), mode: projectMode,
    occurred: instant(row.occurred_at), created: instant(row.created_at),
    read: row.read_at === null ? null : instant(row.read_at),
  }
  noticePath(notice)
  return notice
}
export type Notice = ReturnType<typeof decodeNotice>
export type Cursor = { created: string; id: string }
export function noticePath(row: Notice) {
  switch (row.kind) {
    case 'organization_member_added':
    case 'organization_role_changed':
      return row.organization && !row.project ? `/organizations/${row.organization}/overview` as const : invalid()
    case 'project_member_added':
    case 'project_role_changed':
      return row.project ? `/projects/${row.project}/members` as const : invalid()
    case 'evidence_submitted':
    case 'evidence_approved':
    case 'evidence_rejected':
    case 'evidence_changes_requested':
      return row.project && row.submission ? `/projects/${row.project}/submissions/${row.submission}` as const : invalid()
    case 'milestone_due_soon':
    case 'milestone_overdue':
    case 'milestone_escalated':
    case 'milestone_completed':
      return row.project && row.milestone ? `/projects/${row.project}/milestones/${row.milestone}` as const : invalid()
    default:
      return row.project && row.task ? `/projects/${row.project}/tasks/${row.task}` as const : invalid()
  }
}

export function notificationApi(transport: ApiClient) {
  return {
    list(unread: boolean, category: Kind | boolean, before: Cursor | undefined, signal: AbortSignal) {
      const params = new URLSearchParams({ state: unread ? 'unread' : 'all' })
      if (category) params.set('category', category === true ? 'task_assigned' : category)
      if (before) {
        params.set('before', before.created)
        params.set('before_id', before.id)
      }
      return transport.get(`/api/v1/notifications?${params}`, (value) => {
        const data = object(value)
        if (!Array.isArray(data.items) || data.items.length > 20 || typeof data.more !== 'boolean') return invalid()
        return { items: data.items.map(decodeNotice), more: data.more }
      }, signal)
    },
    count(signal: AbortSignal) {
      return transport.get('/api/v1/notifications/unread-count', (value) => {
        const { unread } = object(value)
        return typeof unread === 'number' && Number.isSafeInteger(unread) && unread >= 0 ? unread : invalid()
      }, signal)
    },
    read(row: Notice, signal: AbortSignal) {
      return transport.send(`/api/v1/notifications/${id(row.id)}/read`, () => undefined, { method: 'POST', expectedStatus: 204, signal })
    },
    readAll(boundary: Cursor, signal: AbortSignal) {
      return transport.send('/api/v1/notifications/read-all', () => undefined, {
        method: 'POST', expectedStatus: 204, body: { created_at: boundary.created, id: boundary.id }, signal,
      })
    },
  }
}
export type NotificationApi = ReturnType<typeof notificationApi>

import type { ApiClient } from '../api/client.ts'
import { isId } from '../organizations/routes.ts'
import type { DashboardRoute } from './routes.ts'

export const statuses = ['todo', 'in_progress', 'blocked', 'completed'] as const
type Status = typeof statuses[number]
const invalid = () => { throw new TypeError('Invalid dashboard response') }

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid()
  return Object.fromEntries(Object.entries(value))
}

function string(value: unknown) { return typeof value === 'string' ? value : invalid() }
function id(value: unknown) {
  const result = string(value)
  return isId(result) ? result : invalid()
}
function day(value: unknown) {
  const result = string(value)
  return /^\d{4}-\d{2}-\d{2}$/.test(result) ? result : invalid()
}
function count(value: unknown) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
}
function flag(value: unknown) { return typeof value === 'boolean' ? value : invalid() }
function oneOf<T extends string>(value: unknown, choices: readonly T[]) {
  return choices.find((choice) => choice === value) ?? invalid()
}
function rows<T>(value: unknown, read: (value: unknown) => T): T[] {
  return Array.isArray(value) && value.length <= 8 ? value.map(read) : invalid()
}

function work(data: Record<string, unknown>, projectId?: string) {
  const m = record(data.metrics)
  const parent = (value: unknown) => {
    const project = id(value)
    return projectId && project !== projectId ? invalid() : project
  }
  const review = (value: unknown) => {
    const row = record(value)
    return { id: id(row.id), project: parent(row.project_id), title: string(row.task_title),
      decision: row.decision === null ? null : oneOf(row.decision, ['approved', 'changes_requested', 'rejected'] as const) }
  }
  return {
    asOf: day(m.as_of), total: count(m.total), active: count(data.active),
    status: statuses.map((status: Status) => ({ status, count: count(m[status]) })),
    completed: count(m.completed), overdue: count(m.overdue), upcoming: count(m.upcoming),
    attention: rows(data.attention, (value) => {
      const row = record(value)
      return { id: id(row.id), project: parent(row.project_id), title: string(row.title),
        status: oneOf(row.status, statuses), due: row.due_date === null ? null : day(row.due_date),
        prerequisites: flag(row.incomplete_prerequisites) }
    }),
    pendingCount: data.pending_count === null ? null : count(data.pending_count),
    pending: rows(data.pending, review), feedback: rows(data.feedback, review),
  }
}
export type Work = ReturnType<typeof work>

export function decodeDashboard(route: DashboardRoute, value: unknown) {
  const data = record(value)
  if (route === '/dashboard') return { scope: 'personal' as const, projects: count(data.project_count), ...work(data) }
  const expected = route.split('/')[3]
  const scopeId = id(data.id)
  if (scopeId !== expected) return invalid()
  const name = string(data.name)
  if (route.startsWith('/dashboard/organizations/')) {
    return { scope: 'organization' as const, id: scopeId, name,
      role: oneOf(data.role, ['owner', 'admin', 'member'] as const),
      state: oneOf(data.state, ['active', 'suspended', 'archived'] as const),
      active: count(data.active_members), suspended: count(data.suspended_members),
      departments: count(data.active_departments), teams: count(data.active_teams) }
  }
  return { scope: 'project' as const, id: scopeId, name,
    projectType: oneOf(data.project_type, ['academic', 'corporate'] as const),
    role: oneOf(data.role, ['leader', 'faculty_mentor', 'student'] as const),
    archived: flag(data.archived), ...work(data, scopeId),
    milestoneCount: data.milestone_count === null ? null : count(data.milestone_count),
    milestones: rows(data.milestones, (value) => {
      const row = record(value)
      return { id: id(row.id), name: string(row.name), total: count(row.total), completed: count(row.completed),
        due: row.target_date === null ? null : day(row.target_date),
        status: oneOf(row.status, ['planned', 'in_progress', 'completed'] as const) }
    }),
  }
}
export function reportingApi(transport: ApiClient) {
  return { get(route: DashboardRoute, signal: AbortSignal) {
    const path = route === '/dashboard' ? '/api/v1/dashboard/personal' :
      `/api/v1/${route.slice('/dashboard/'.length)}/dashboard` as const
    return transport.get(path, (value) => decodeDashboard(route, value), signal)
  } }
}
export type ReportingApi = ReturnType<typeof reportingApi>

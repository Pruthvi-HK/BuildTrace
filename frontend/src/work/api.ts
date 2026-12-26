import type { ApiClient } from '../api/client.ts'
import { isId } from '../organizations/routes.ts'

export const statuses = ['todo', 'in_progress', 'blocked', 'completed'] as const
export const milestones = ['planned', 'in_progress', 'completed'] as const
export const priorities = ['low', 'medium', 'high'] as const
export const sortFields = ['created_at', 'status', 'priority', 'assignee', 'milestone', 'due_date'] as const
export const statusLabel = { todo: 'To do', in_progress: 'In progress', blocked: 'Blocked', completed: 'Completed', planned: 'Planned' }
export type Status = typeof statuses[number]
export type MilestoneStatus = typeof milestones[number]
export type Priority = typeof priorities[number]
export const transitions: Record<Status, readonly Status[]> = {
  todo: ['in_progress', 'blocked', 'completed'],
  in_progress: ['blocked', 'completed'],
  blocked: ['in_progress', 'completed'],
  completed: ['in_progress'],
}

export function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Invalid record')
  return Object.fromEntries(Object.entries(value))
}
export function string(value: unknown) {
  if (typeof value !== 'string') throw new TypeError('Invalid string')
  return value
}
export function id(value: unknown) {
  const key = string(value)
  if (!isId(key)) throw new TypeError('Invalid identifier')
  return key.toLowerCase()
}
export function number(value: unknown) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new TypeError('Invalid number')
  return value
}
export function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  const selected = choices.find((item) => item === value)
  if (!selected) throw new TypeError('Invalid choice')
  return selected
}
export function nullable<T>(value: unknown, decode: (value: unknown) => T) {
  return value === null ? null : decode(value)
}
export function array<T>(value: unknown, decode: (value: unknown) => T) {
  if (!Array.isArray(value)) throw new TypeError('Invalid list')
  return value.map(decode)
}
function page<T>(value: unknown, decode: (value: unknown) => T) {
  const row = record(value)
  return { items: array(row.items, decode), total: number(row.total), limit: number(row.limit), offset: number(row.offset) }
}
function scoped(value: unknown, project: string, expected?: string) {
  const row = record(value)
  if (id(row.project_id) !== id(project) || (expected && id(row.id) !== id(expected))) throw new TypeError('Resource scope mismatch')
  return row
}
export function task(value: unknown, project: string, expected?: string) {
  const row = scoped(value, project, expected)
  return { id: id(row.id), title: string(row.title), description: string(row.description), status: choice(row.status, statuses),
    priority: choice(row.priority, priorities), assignee: id(row.assignee_user_id), milestone: nullable(row.milestone_id, id),
    due: nullable(row.due_date, string), created: string(row.created_at), updated: string(row.updated_at),
    completed: nullable(row.completed_at, string) }
}
function milestone(value: unknown, project: string, expected?: string) {
  const row = scoped(value, project, expected)
  return { id: id(row.id), name: string(row.name), description: string(row.description), target: nullable(row.target_date, string),
    position: number(row.position), status: choice(row.status, milestones), archived: nullable(row.archived_at, string),
    updated: string(row.updated_at), created: string(row.created_at) }
}

export type Task = ReturnType<typeof task>
export type Milestone = ReturnType<typeof milestone>
export type TaskInput = { title: string; description: string; priority: Priority; assignee_user_id: string; milestone_id: string | null; due_date: string | null }
export type MilestoneInput = { name: string; description: string; target_date: string | null; position: number }
export type TaskQuery = Partial<Record<'status' | 'priority' | 'assignee_user_id' | 'milestone_id' | 'due_before' | 'due_after' | 'sort_by' | 'sort_order', string>>
export const pageSize = 24

export function workApi(client: ApiClient) {
  const root = (p: string) => `/api/v1/projects/${id(p)}` as const
  const taskPath = (p: string, t: string) => `${root(p)}/tasks/${id(t)}` as const
  const milestonePath = (p: string, m: string) => `${root(p)}/milestones/${id(m)}` as const
  return {
    milestones: (p: string, signal: AbortSignal) => client.get(`${root(p)}/milestones`, (v) => array(v, (r) => milestone(r, p)), signal),
    milestone: (p: string, m: string, signal: AbortSignal) => client.get(milestonePath(p, m), (v) => milestone(v, p, m), signal),
    saveMilestone: (p: string, signal: AbortSignal, body: MilestoneInput & { status?: MilestoneStatus }, m?: string) =>
      client.send(m ? milestonePath(p, m) : `${root(p)}/milestones`, (v) => milestone(v, p, m),
        { method: m ? 'PATCH' : 'POST', body, signal, expectedStatus: m ? 200 : 201 }),
    archiveMilestone: (p: string, m: string, signal: AbortSignal) => client.send(`${milestonePath(p, m)}/archive`,
      (v) => milestone(v, p, m), { method: 'POST', signal, expectedStatus: 200 }),
    tasks: (p: string, query: TaskQuery, offset: number, signal: AbortSignal, limit = pageSize) => client.get(
      `${root(p)}/tasks?${new URLSearchParams({ ...query, offset: String(offset), limit: String(limit) })}`,
      (v) => page(v, (r) => task(r, p)), signal),
    task: (p: string, t: string, signal: AbortSignal) => client.get(taskPath(p, t), (v) => task(v, p, t), signal),
    createTask: (p: string, body: TaskInput, signal: AbortSignal) => client.send(`${root(p)}/tasks`, (v) => task(v, p),
      { method: 'POST', body, signal, expectedStatus: 201 }),
    updateTask: (p: string, t: string, body: Partial<TaskInput> & { status?: Status }, signal: AbortSignal) =>
      client.send(taskPath(p, t), (v) => task(v, p, t), { method: 'PATCH', body, signal, expectedStatus: 200 }),
    activity: (p: string, t: string, offset: number, signal: AbortSignal) => client.get(
      `${taskPath(p, t)}/activity?offset=${offset}&limit=${pageSize}`, (v) => page(v, (value) => {
        const row = record(value)
        if (id(row.task_id) !== id(t)) throw new TypeError('Activity scope mismatch')
        return { id: id(row.id), actor: id(row.actor_user_id), event: string(row.event_type), created: string(row.created_at),
          before: record(row.old_values), after: record(row.new_values) }
      }), signal),
  }
}

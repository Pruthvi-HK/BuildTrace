import { ApiError } from '../api/client.ts'
import type { ApiClient } from '../api/client.ts'
import { array, choice, id, nullable, number, priorities, record, statuses, string, task } from '../work/api.ts'
import type { Priority, TaskInput } from '../work/api.ts'

export const collaborationPageSize = 20
export type TemplateTask = { title: string; description: string; priority: Priority; checklist: string[] }
export type Blueprint = TemplateTask & { name: string; subtasks: TemplateTask[]; duration_days: number | null }

function boolean(value: unknown) {
  if (typeof value !== 'boolean') throw new TypeError('Invalid collaboration flag')
  return value
}
export function scheduleInput(start: string | null, due: string | null) {
  if (start && due && start > due) throw new ApiError('validation', undefined, 'task_schedule_range')
  return { start_date: start, due_date: due }
}
function schedule(value: unknown) {
  const row = record(value)
  return scheduleInput(nullable(row.start_date, string), nullable(row.due_date, string))
}
function checklist(value: unknown) {
  const row = record(value)
  return { id: id(row.id), label: string(row.label), position: number(row.position),
    completed: nullable(row.completed_at, string), actor: nullable(row.completed_by_user_id, id) }
}
function relation(value: unknown) {
  const row = record(value)
  return { id: id(row.id), taskId: id(row.task_id), title: string(row.title), status: choice(row.status, statuses), position: number(row.position) }
}
function collaboration(value: unknown, taskId: string) {
  const row = record(value)
  if (id(row.task_id) !== id(taskId) || row.blocked_scope !== 'visible_prerequisites') throw new TypeError('Invalid collaboration scope')
  const items = array(row.checklist, checklist)
  const completed = number(row.checklist_completed)
  if (completed !== items.filter((item) => item.completed !== null).length) throw new TypeError('Invalid checklist count')
  return { items, completed, subtasks: array(row.subtasks, relation), prerequisites: array(row.prerequisites, relation),
    blocked: boolean(row.blocked), watching: boolean(row.watching), collaborators: array(row.collaborator_user_ids, id),
    schedule: schedule(row.schedule) }
}
function comment(value: unknown, expected?: string) {
  const row = record(value)
  const result = { id: id(row.id), author: id(row.author_user_id), body: nullable(row.body, string), created: string(row.created_at),
    edited: nullable(row.edited_at, string), removed: nullable(row.removed_at, string), mentions: array(row.mentioned_user_ids, id) }
  if ((expected && result.id !== id(expected)) || (result.removed && (result.body !== null || result.mentions.length))) {
    throw new TypeError('Invalid comment response')
  }
  return result
}
function blueprintTask(value: unknown): TemplateTask {
  const row = record(value)
  return { title: string(row.title), description: string(row.description), priority: choice(row.priority, priorities),
    checklist: array(row.checklist, string) }
}
function template(value: unknown): Blueprint & { id: string } {
  const row = record(value)
  return { ...blueprintTask(row), id: id(row.id), name: string(row.name), subtasks: array(row.subtasks, blueprintTask),
    duration_days: nullable(row.duration_days, number) }
}

export type Collaboration = ReturnType<typeof collaboration>
export type Template = ReturnType<typeof template>
export type RelatedTask = ReturnType<typeof relation>
export function collaborationApi(client: ApiClient) {
  const project = (p: string) => `/api/v1/projects/${id(p)}` as const
  const taskPath = (p: string, t: string) => `${project(p)}/tasks/${id(t)}` as const
  const library = (p: string) => `${project(p)}/task-templates` as const
  const query = (offset: number) => `?limit=${collaborationPageSize}&offset=${offset}`
  const send = <T>(path: `/api/v1/${string}`, method: 'POST' | 'PATCH' | 'DELETE', expectedStatus: number,
    decode: (value: unknown) => T, signal: AbortSignal, body?: Record<string, unknown>) =>
    client.send(path, decode, { method, expectedStatus, body, signal })
  const empty = () => undefined
  return {
    detail: (p: string, t: string, signal: AbortSignal) => client.get(`${taskPath(p, t)}/collaboration`, (v) => collaboration(v, t), signal),
    schedule: (p: string, t: string, body: ReturnType<typeof scheduleInput>, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/schedule`, 'PATCH', 200, schedule, signal, body),
    subtask: (p: string, t: string, body: TaskInput, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/subtasks`, 'POST', 201, (v) => task(v, p), signal, body),
    dependency: (p: string, t: string, target: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/dependencies/${id(target)}`, 'POST', 201, (v) => {
        const row = relation(v)
        if (row.taskId !== id(target)) throw new TypeError('Invalid prerequisite')
        return row
      }, signal),
    detach: (p: string, t: string, kind: 'subtasks' | 'dependencies', target: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/${kind}/${id(target)}`, 'DELETE', 204, empty, signal),
    addItem: (p: string, t: string, label: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/checklist`, 'POST', 201, checklist, signal, { label }),
    editItem: (p: string, t: string, item: string, body: { label?: string; completed?: boolean }, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/checklist/${id(item)}`, 'PATCH', 200, (v) => {
        const row = checklist(v)
        if (row.id !== id(item)) throw new TypeError('Invalid checklist item')
        return row
      }, signal, body),
    removeItem: (p: string, t: string, item: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/checklist/${id(item)}`, 'DELETE', 204, empty, signal),
    orderItems: (p: string, t: string, item_ids: string[], signal: AbortSignal) =>
      send(`${taskPath(p, t)}/checklist/reorder`, 'POST', 200, (v) => array(v, checklist), signal, { item_ids }),
    participant: (p: string, t: string, user: string, add: boolean, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/collaborators/${id(user)}`, add ? 'POST' : 'DELETE', 204, empty, signal),
    watch: (p: string, t: string, add: boolean, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/watch`, add ? 'POST' : 'DELETE', 204, empty, signal),
    comments: (p: string, t: string, offset: number, signal: AbortSignal) =>
      client.get(`${taskPath(p, t)}/comments${query(offset)}`, (v) => array(v, (row) => comment(row)), signal),
    addComment: (p: string, t: string, body: string, mentionIds: string[], signal: AbortSignal) =>
      send(`${taskPath(p, t)}/comments`, 'POST', 201, (v) => comment(v), signal, { body, mention_user_ids: [...new Set(mentionIds.map(id))] }),
    editComment: (p: string, t: string, c: string, body: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/comments/${id(c)}`, 'PATCH', 200, (v) => comment(v, c), signal, { body }),
    removeComment: (p: string, t: string, c: string, signal: AbortSignal) =>
      send(`${taskPath(p, t)}/comments/${id(c)}`, 'DELETE', 204, empty, signal),
    templates: (p: string, offset: number, signal: AbortSignal) =>
      client.get(`${library(p)}${query(offset)}`, (v) => array(v, template), signal),
    createTemplate: (p: string, body: Blueprint, signal: AbortSignal) =>
      send(library(p), 'POST', 201, template, signal, body),
    archiveTemplate: (p: string, templateId: string, signal: AbortSignal) =>
      send(`${library(p)}/${id(templateId)}`, 'DELETE', 204, empty, signal),
    applyTemplate: (p: string, templateId: string, assignee_user_id: string, start_date: string | null, signal: AbortSignal) =>
      send(`${library(p)}/${id(templateId)}/apply`, 'POST', 201, (v) => task(v, p), signal, { assignee_user_id, start_date }),
  }
}

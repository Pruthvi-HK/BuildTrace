import { workApi } from '../work/api.ts'
import { collaborationApi } from '../collaboration/api.ts'
import { evidenceApi } from '../evidence/api.ts'
import type { ApiClient } from '../api/client.ts'
import { decodeProject } from '../api/contracts.ts'
import type { Project, ProjectRole, ProjectType } from '../api/contracts.ts'
import { isId } from '../organizations/routes.ts'

export type MemberRole = Exclude<ProjectRole, 'leader'>
export type ProjectInput = { name: string; description: string }
export type CreateProject = ProjectInput & { organization_id: string | null; project_type: ProjectType; department_id?: string | null; team_id?: string | null }
export type Episode = { id: string; userId: string; role: ProjectRole; joined: string }
export type ProjectMember = Episode & { email: string }
export type HistoryEpisode = Episode & { left: string | null }

function id(value: unknown): string {
  if (typeof value !== 'string' || !isId(value)) throw new TypeError('Invalid identifier')
  return value.toLowerCase()
}
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected object')
  return Object.fromEntries(Object.entries(value))
}
function timestamp(value: unknown) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) throw new TypeError('Invalid timestamp')
  return value
}
function project(value: unknown, expected?: string) {
  const item = decodeProject(value)
  if (expected && id(item.id) !== id(expected)) throw new TypeError('Project mismatch')
  timestamp(item.createdAt)
  if (item.archivedAt) timestamp(item.archivedAt)
  return { ...item, id: id(item.id), organizationId: item.organizationId === null ? null : id(item.organizationId), membershipId: id(item.membershipId) }
}
function episode(value: unknown, expected: string): Episode {
  const row = record(value)
  if (id(row.project_id) !== expected) throw new TypeError('Project mismatch')
  const role = row.role
  if (role !== 'leader' && role !== 'student' && role !== 'faculty_mentor') throw new TypeError('Invalid role')
  return { id: id(row.membership_id ?? row.id), userId: id(row.user_id), role, joined: timestamp(row.joined_at) }
}
function list<T>(value: unknown, decode: (item: unknown) => T) {
  if (!Array.isArray(value)) throw new TypeError('Expected list')
  return value.map(decode)
}
export function projectsInScope(rows: Project[], scope: string | null | undefined) {
  return scope === undefined ? rows : rows.filter((row) => row.organizationId === scope)
}
export function projectApi(client: ApiClient) {
  const root = '/api/v1/projects'
  const detail = (value: string) => `/api/v1/projects/${id(value)}` as const
  const send = <T>(path: `/api/v1/${string}`, method: 'POST' | 'PATCH' | 'DELETE', expectedStatus: number,
    decode: (value: unknown) => T, signal: AbortSignal, body?: object) =>
    client.send(path, decode, { method, expectedStatus, signal, body: body && Object.fromEntries(Object.entries(body)) })
  return {
    work: workApi(client),
    collaboration: collaborationApi(client),
    evidence: evidenceApi(client),
    list: (signal: AbortSignal) => client.get(root, (value) => list(value, (row) => project(row)), signal),
    organization: (orgId: string, signal: AbortSignal) => client.get(`/api/v1/organizations/${id(orgId)}`, (value) => {
      const row = record(value)
      if (id(row.id) !== id(orgId) || typeof row.name !== 'string' ||
        (row.state !== 'active' && row.state !== 'suspended' && row.state !== 'archived')) throw new TypeError('Invalid organization scope')
      return { name: row.name, state: row.state }
    }, signal),
    detail: (target: string, signal: AbortSignal) => client.get(detail(target), (value) => project(value, target), signal),
    create: (input: CreateProject, signal: AbortSignal) => send(root, 'POST', 201, (value) => {
      const row = project(value)
      if (row.organizationId !== input.organization_id || row.type !== input.project_type ||
        row.departmentId !== (input.department_id ?? null) || row.teamId !== (input.team_id ?? null)) {
        throw new TypeError('Created project scope mismatch')
      }
      return row
    }, signal, input),
    edit: (target: string, input: ProjectInput, signal: AbortSignal) =>
      send(detail(target), 'PATCH', 200, (value) => project(value, target), signal, input),
    archive: (target: string, signal: AbortSignal) =>
      send(`${detail(target)}/archive`, 'POST', 200, (value) => project(value, target), signal),
    members: (target: string, signal: AbortSignal) => client.get(`${detail(target)}/members`, (value) => list(value, (item): ProjectMember => {
      const email = record(item).email
      if (typeof email !== 'string') throw new TypeError('Invalid email')
      return { ...episode(item, id(target)), email }
    }), signal),
    history: (target: string, signal: AbortSignal) => client.get(`${detail(target)}/memberships/history`, (value) => list(value, (item): HistoryEpisode => {
      const left = record(item).left_at
      return { ...episode(item, id(target)), left: left === null ? null : timestamp(left) }
    }), signal),
    add: (target: string, user: string, role: MemberRole, signal: AbortSignal) =>
      send(`${detail(target)}/memberships`, 'POST', 201, (value) => episode(value, id(target)), signal, { user_id: id(user), role }),
    change: (target: string, user: string, role: MemberRole, signal: AbortSignal) =>
      send(`${detail(target)}/members/${id(user)}/role`, 'PATCH', 200, (value) => episode(value, id(target)), signal, { role }),
    remove: (target: string, user: string, signal: AbortSignal) =>
      send(`${detail(target)}/members/${id(user)}`, 'DELETE', 204, () => undefined, signal),
    transfer: (target: string, user: string, signal: AbortSignal) =>
      send(`${detail(target)}/leadership-transfer`, 'POST', 200, (value) => {
        const row = record(value)
        const next = episode(row.current_leader, id(target))
        const outgoing = episode(row.outgoing_leader, id(target))
        if (next.userId !== id(user) || next.role !== 'leader' || outgoing.role !== 'student') throw new TypeError('Invalid transfer')
        return { next, outgoing }
      }, signal, { successor_user_id: id(user) }),
  }
}
export type ProjectApi = ReturnType<typeof projectApi>

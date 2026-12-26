import type { ApiClient } from './client.ts'

export type ProjectType = 'academic' | 'corporate'
export type ProjectRole = 'leader' | 'faculty_mentor' | 'student'
export type OrganizationRole = 'owner' | 'admin' | 'member'
export type OrganizationState = 'active' | 'suspended' | 'archived'

export type Project = {
  id: string
  name: string
  description: string
  createdByUserId: string
  createdAt: string
  organizationId: string | null
  archivedAt: string | null
  type: ProjectType
  departmentId: string | null
  teamId: string | null
  membershipId: string
}

export type Organization = {
  id: string
  name: string
  type: ProjectType
  state: OrganizationState
  role: OrganizationRole | null
}

const roles = {
  academic: { leader: 'Project Leader', faculty_mentor: 'Faculty Mentor', student: 'Student' },
  corporate: { leader: 'Project Manager', faculty_mentor: 'Supervisor', student: 'Employee' },
} satisfies Record<ProjectType, Record<ProjectRole, string>>

export function roleLabel(type: ProjectType, role: ProjectRole) {
  return roles[type][role]
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected an object')
  return Object.fromEntries(Object.entries(value))
}

function string(value: unknown): string {
  if (typeof value !== 'string') throw new TypeError('Expected a string')
  return value
}

function nullableString(value: unknown) {
  return value === null ? null : string(value)
}

function oneOf<const T extends string>(value: unknown, permitted: readonly T[]): T {
  const result = permitted.find((item) => item === value)
  if (result === undefined) throw new TypeError('Unexpected variant')
  return result
}

export function decodeProject(value: unknown): Project {
  const item = record(value)
  return {
    id: string(item.id), name: string(item.name), description: string(item.description),
    createdByUserId: string(item.created_by_user_id), createdAt: string(item.created_at),
    organizationId: nullableString(item.organization_id), archivedAt: nullableString(item.archived_at),
    type: oneOf(item.project_type, ['academic', 'corporate']),
    departmentId: nullableString(item.department_id), teamId: nullableString(item.team_id),
    membershipId: string(item.current_membership_id),
  }
}

export function decodeOrganization(value: unknown): Organization {
  const item = record(value)
  return {
    id: string(item.id), name: string(item.name),
    type: oneOf(item.organization_type, ['academic', 'corporate']),
    state: oneOf(item.state, ['active', 'suspended', 'archived']),
    role: item.current_role === null ? null : oneOf(item.current_role, ['owner', 'admin', 'member']),
  }
}

function list<T>(decode: (value: unknown) => T) {
  return (value: unknown): T[] => {
    if (!Array.isArray(value)) throw new TypeError('Expected an array')
    return value.map(decode)
  }
}

export function workspaceApi(client: ApiClient) {
  return {
    currentUser: (signal?: AbortSignal) => client.get('/api/v1/auth/me', (value) => {
      const item = record(value)
      return { id: string(item.id), email: string(item.email), createdAt: string(item.created_at) }
    }, signal),
    projects: (signal?: AbortSignal) => client.get('/api/v1/projects', list(decodeProject), signal),
    organizations: (signal?: AbortSignal) =>
      client.get('/api/v1/organizations', list(decodeOrganization), signal),
  }
}

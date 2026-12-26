import type { ApiClient } from '../api/client.ts'
import { decodeOrganization } from '../api/contracts.ts'
import type { OrganizationRole, ProjectType } from '../api/contracts.ts'
import { isId } from './routes.ts'

export type DivisionKind = 'departments' | 'teams'
export type Member = { id: string; userId: string; role: OrganizationRole; state: 'active' | 'suspended' | 'offboarded'; generation: number; created: string; updated: string; ended: string | null }
export type Division = { id: string; name: string; state: 'active' | 'archived'; departmentId: string | null }
export type Invitation = { id: string; state: 'pending' | 'accepted' | 'cancelled' | 'expired'; expires: string }
export type Reason = 'member_request' | 'policy' | 'security' | 'organization_closure'
export type MemberAction = 'suspend' | 'restore' | 'offboard'

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected a record')
  return Object.fromEntries(Object.entries(value))
}
function text(value: unknown) {
  if (typeof value !== 'string') throw new TypeError('Expected text')
  return value
}
function date(value: unknown) {
  const result = text(value)
  if (!Number.isFinite(Date.parse(result))) throw new TypeError('Invalid date')
  return result
}
function uuid(value: unknown) {
  const id = text(value)
  if (!isId(id)) throw new TypeError('Invalid identifier')
  return id.toLowerCase()
}
function variant<const T extends string>(value: unknown, options: readonly T[]) {
  const item = options.find((option) => option === value)
  if (!item) throw new TypeError('Unexpected variant')
  return item
}
function list<T>(decode: (value: unknown) => T) {
  return (value: unknown) => {
    if (!Array.isArray(value)) throw new TypeError('Expected a list')
    return value.map(decode)
  }
}
function member(value: unknown): Member {
  const row = object(value)
  if (typeof row.generation !== 'number' || !Number.isSafeInteger(row.generation)) throw new TypeError('Invalid generation')
  return { id: uuid(row.id), userId: uuid(row.user_id), role: variant(row.role, ['owner', 'admin', 'member']),
    state: variant(row.state, ['active', 'suspended', 'offboarded']), generation: row.generation,
    created: date(row.created_at), updated: date(row.updated_at), ended: row.offboarded_at === null ? null : date(row.offboarded_at) }
}
function scopedOrganization(id: string) {
  return (value: unknown) => {
    const row = decodeOrganization(value)
    if (uuid(row.id) !== uuid(id)) throw new TypeError('Organization mismatch')
    return row
  }
}
function organization(value: unknown) {
  const row = decodeOrganization(value)
  return { ...row, id: uuid(row.id) }
}
function division(id: string, kind: DivisionKind) {
  return (value: unknown): Division => {
    const row = object(value)
    if (uuid(row.organization_id) !== uuid(id)) throw new TypeError('Organization mismatch')
    return { id: uuid(row.id), name: text(row.name), state: variant(row.state, ['active', 'archived']),
      departmentId: kind === 'departments' || row.department_id === null ? null : uuid(row.department_id) }
  }
}
function invitation(id: string) {
  return (value: unknown): Invitation => {
    const row = object(value)
    if (uuid(row.organization_id) !== uuid(id) || row.role !== 'member') throw new TypeError('Invitation scope mismatch')
    return { id: uuid(row.id), state: variant(row.state, ['pending', 'accepted', 'cancelled', 'expired']), expires: date(row.expires_at) }
  }
}

export function organizationApi(client: ApiClient) {
  const root = '/api/v1/organizations'
  const org = (id: string) => `/api/v1/organizations/${uuid(id)}` as const
  const mutate = <T>(path: `/api/v1/${string}`, decode: (value: unknown) => T, method: 'POST' | 'PATCH' | 'PUT' | 'DELETE',
    expectedStatus: number, signal: AbortSignal, body?: Record<string, unknown>, isPublic = false) =>
    client.send(path, decode, { method, expectedStatus, signal, body, public: isPublic })
  return {
    list: (signal: AbortSignal) => client.get(root, list(organization), signal),
    detail: (id: string, signal: AbortSignal) => client.get(org(id), scopedOrganization(id), signal),
    create: (name: string, organization_type: ProjectType, signal: AbortSignal) =>
      mutate(root, organization, 'POST', 201, signal, { name, organization_type }),
    rename: (id: string, name: string, signal: AbortSignal) =>
      mutate(org(id), scopedOrganization(id), 'PATCH', 200, signal, { name }),
    suspend: (id: string, signal: AbortSignal) =>
      mutate(`${org(id)}/lifecycle`, scopedOrganization(id), 'POST', 200, signal, { state: 'suspended' }),
    transition: (id: string, action: 'restore' | 'archive', reason_code: Reason, signal: AbortSignal) =>
      mutate(`${org(id)}/${action}`, (value) => uuid(object(value).event_id), 'POST', 200, signal, { reason_code }),
    members: (id: string, signal: AbortSignal, history = false) =>
      client.get(`${org(id)}/members${history ? '/history' : ''}`, list(member), signal),
    role: (id: string, user: string, role: Exclude<OrganizationRole, 'owner'>, signal: AbortSignal) =>
      mutate(`${org(id)}/members/${uuid(user)}/role`, member, 'PATCH', 200, signal, { role }),
    memberAction: (id: string, user: string, action: MemberAction, signal: AbortSignal) =>
      mutate(`${org(id)}/members/${uuid(user)}/${action}`, member, 'POST', 200, signal),
    transfer: (id: string, target: string, signal: AbortSignal) =>
      mutate(`${org(id)}/ownership-transfer`, list(member), 'POST', 200, signal, { target_user_id: uuid(target) }),
    divisions: (id: string, kind: DivisionKind, signal: AbortSignal) =>
      client.get(`${org(id)}/${kind}`, list(division(id, kind)), signal),
    saveDivision: (id: string, kind: DivisionKind, name: string, department: string | null, signal: AbortSignal, target?: string) =>
      mutate(`${org(id)}/${kind}${target ? '/' + uuid(target) : ''}`, division(id, kind), target ? 'PATCH' : 'POST',
        target ? 200 : 201, signal, kind === 'teams' ? { name, department_id: department ? uuid(department) : null } : { name }),
    archiveDivision: (id: string, kind: DivisionKind, target: string, signal: AbortSignal) =>
      mutate(`${org(id)}/${kind}/${uuid(target)}/archive`, () => undefined, 'POST', 204, signal),
    divisionMembers: (id: string, kind: DivisionKind, target: string, signal: AbortSignal) =>
      client.get(`${org(id)}/${kind}/${uuid(target)}/members`, list(member), signal),
    associate: (id: string, kind: DivisionKind, target: string, user: string, add: boolean, signal: AbortSignal) =>
      mutate(`${org(id)}/${kind}/${uuid(target)}/members/${uuid(user)}`, add ? member : () => undefined, add ? 'PUT' : 'DELETE', add ? 201 : 204, signal),
    issue: (id: string, email: string, signal: AbortSignal) =>
      mutate(`${org(id)}/invitations`, invitation(id), 'POST', 202, signal, { email }),
    cancel: (id: string, receipt: string, signal: AbortSignal) =>
      mutate(`${org(id)}/invitations/${uuid(receipt)}/cancel`, invitation(id), 'POST', 200, signal),
    accept: (token: string, signal: AbortSignal) =>
      mutate(`${root}/invitations/accept`, member, 'POST', 201, signal, { token }),
    claim: (token: string, email: string, new_password: string, signal: AbortSignal) =>
      mutate(`${root}/invitations/claim`, member, 'POST', 201, signal, { token, email, new_password }, true),
  }
}
export type OrganizationApi = ReturnType<typeof organizationApi>

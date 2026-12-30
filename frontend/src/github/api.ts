import type { ApiClient } from '../api/client.ts'
import { isId } from '../organizations/routes.ts'

function obj(value: unknown) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected object')
  return Object.fromEntries(Object.entries(value)) as Record<string, unknown>
}
function str(value: unknown) {
  if (typeof value !== 'string') throw new TypeError('Expected text')
  return value
}
function id(value: unknown) {
  const text = str(value)
  if (!isId(text)) throw new TypeError('Expected identifier')
  return text
}
function number(value: unknown) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) throw new TypeError('Expected numeric identifier')
  return value
}
function nullable<T>(value: unknown, decode: (item: unknown) => T) {
  return value === null ? null : decode(value)
}
function list<T>(value: unknown, decode: (item: unknown) => T): T[] {
  if (!Array.isArray(value) || value.length > 100) throw new TypeError('Expected bounded list')
  return value.map(decode)
}
function choice<const T extends string>(value: unknown, options: readonly T[]) {
  const result = options.find((option) => option === value)
  if (!result) throw new TypeError('Unexpected state')
  return result
}
function page<T, U>(value: unknown, decode: (item: unknown) => T, cursor: (item: unknown) => U) {
  const item = obj(value)
  return { items: list(item.items, decode), next: nullable(item.next_after, cursor) }
}
export const kinds = ['commit', 'pull_request', 'issue', 'review'] as const
const connection = (value: unknown) => {
  const item = obj(value)
  return { id: id(item.id), state: choice(item.state, ['connected', 'revoked', 'disconnected']), authorized: str(item.authorized_at), ended: nullable(item.ended_at, str) }
}
const repository = (value: unknown) => {
  const item = obj(value)
  return { id: number(item.id), owner: str(item.owner), name: str(item.full_name), visibility: choice(item.visibility, ['public', 'private', 'internal']), branch: str(item.default_branch) }
}
const link = (value: unknown, task?: string) => {
  const item = obj(value)
  if (task && id(item.task_id) !== task) throw new TypeError('Wrong task')
  return { id: id(item.id), created: str(item.created_at), by: id(item.created_by), removed: nullable(item.removed_at, str), removedBy: nullable(item.removed_by, id), availability: choice(item.availability, ['requires_verification', 'disconnected', 'revoked']) }
}
const identity = (value: unknown) => {
  const item = obj(value)
  return { id: id(item.id), provider: number(item.provider_id), login: item.login == null ? null : str(item.login), verified: str(item.verified_at), status: choice(item.status, ['verified', 'stale', 'revoked']) }
}
const sync = (value: unknown, expected?: string) => {
  const item = obj(value)
  const job = id(item.id)
  if (expected && job !== expected) throw new TypeError('Wrong job')
  return { id: job, state: choice(item.state, ['pending', 'running', 'completed', 'limited', 'failed', 'cancelled']), requested: str(item.requested_at), due: str(item.due_at), finished: nullable(item.finished_at, str) }
}
const resource = (value: unknown) => {
  const item = obj(value)
  const url = new URL(str(item.url))
  if (url.origin !== 'https://github.com' || url.username || url.password || url.search ||
      !/^\/[\w.-]+\/[\w.-]+\/(?:commit\/[0-9a-f]{40}|(?:pull|issues)\/[0-9]+)$/.test(url.pathname) ||
      (url.hash && !/^#pullrequestreview-[0-9]+$/.test(url.hash))) throw new TypeError('Unexpected GitHub destination')
  return {
    kind: choice(item.kind, kinds), external: str(item.external_id), description: str(item.description),
    at: nullable(item.provider_at, str), imported: str(item.imported_at),
    state: nullable(item.snapshot_state, str), provenance: choice(item.provenance, ['historical_api', 'state_snapshot', 'webhook']),
    actor: nullable(item.contributor_login, str), actorId: nullable(item.contributor_id, number),
    actorType: nullable(item.contributor_type, str), mine: item.mapped_to_requester === true,
    url: url.href, link: nullable(item.link, link),
  }
}
const project = (p: string) => `/api/v1/projects/${id(p)}/integrations/github` as const
const conn = (p: string, c: string) => `${project(p)}/connections/${id(c)}` as const
const taskPath = (p: string, t: string) => `/api/v1/projects/${id(p)}/tasks/${id(t)}/github-links` as const
const identityPath = '/api/v1/account/integrations/github/identity'
type Callback = { state: string; verifier: string; code: string | null }
const authorization = (v: unknown) => str(obj(v).authorization_url)

export function githubApi(client: ApiClient) {
  return {
    capability: (p: string, signal: AbortSignal, after?: string) => client.get(`${project(p)}?${new URLSearchParams(after ? { after } : {})}`, (v) => {
      const data = obj(v)
      return { state: choice(data.capability, ['available', 'unavailable', 'disabled']), items: list(data.connections, connection), next: nullable(data.next_cursor, id) }
    }, signal),
    connectStart: (p: string, body: Record<string, unknown>, signal: AbortSignal) =>
      client.send(`${project(p)}/authorization`, authorization, { method: 'POST', body, signal }),
    connectFinish: (p: string, body: Callback, signal: AbortSignal) =>
      client.send(`${project(p)}/authorization/callback`, (v) => {
        const item = obj(v)
        if (item.status === 'cancelled') return { mode: 'cancelled' } as const
        if ('repositories' in item) return { mode: 'discovery', items: list(item.repositories, repository), next: nullable(item.next_page, number), limited: item.limit_reached === true } as const
        return { mode: 'connected', connection: connection(v) } as const
      }, { method: 'POST', body, signal }),
    repository: (p: string, c: string, signal: AbortSignal) => client.get(`${conn(p,c)}/repository`, repository, signal),
    disconnect: (p: string, c: string, signal: AbortSignal) => client.send(`${conn(p,c)}/disconnect`, connection, { method: 'POST', signal }),
    requestSync: (p: string, c: string, signal: AbortSignal) => client.send(`${conn(p,c)}/synchronizations`, sync, { method: 'POST', signal, expectedStatus: 202 }),
    sync: (p: string, c: string, job: string, signal: AbortSignal) => client.get(`${conn(p,c)}/synchronizations/${id(job)}`, (v) => sync(v, job), signal),
    activity: (p: string, c: string, query: Record<string, string>, signal: AbortSignal) =>
      client.get(`${conn(p,c)}/development?${new URLSearchParams(query)}`, (v) => page(v, resource, str), signal),
    observations: (p: string, c: string, query: Record<string, string>, signal: AbortSignal) =>
      client.get(`${conn(p,c)}/webhook-observations?${new URLSearchParams(query)}`, (v) => page(v, (raw) => {
        const item = obj(raw)
        const details = obj(item.observation)
        return { id: id(item.id), event: str(item.event), at: str(item.received_at), action: nullable(details.action, str), ref: typeof details.ref === 'string' ? details.ref : null, actor: details.actor_id === null ? null : number(details.actor_id) }
      }, id), signal),
    links: (p: string, t: string, signal: AbortSignal, after?: string) =>
      client.get(`${taskPath(p,t)}?${new URLSearchParams(after ? { after } : {})}`, (v) => page(v, (row) => link(row, t), id), signal),
    addLink: (p: string, t: string, c: string, row: ReturnType<typeof resource>, signal: AbortSignal) =>
      client.send(taskPath(p,t), (v) => link(v,t), { method: 'POST', body: { connection_id: id(c), kind: row.kind, external_id: row.external }, signal }),
    removeLink: (p: string, t: string, linkId: string, signal: AbortSignal) =>
      client.send(`${taskPath(p,t)}/${id(linkId)}`, () => undefined, { method: 'DELETE', signal, expectedStatus: 204 }),
    identity: (signal: AbortSignal) => client.get(identityPath, (v) => nullable(v, identity), signal),
    identityStart: (challenge: string, signal: AbortSignal) => client.send(`${identityPath}/authorization`, authorization, { method: 'POST', body: { challenge }, signal }),
    identityFinish: (body: Callback, signal: AbortSignal) => client.send(`${identityPath}/authorization/callback`,
      (v) => obj(v).status === 'cancelled' ? null : identity(v), { method: 'POST', body, signal }),
    unlink: (signal: AbortSignal) => client.send(identityPath, () => undefined, { method: 'DELETE', signal, expectedStatus: 204 }),
  }
}

export type GithubApi = ReturnType<typeof githubApi>
export type Resource = ReturnType<typeof resource>
export type Repository = ReturnType<typeof repository>
export type Sync = ReturnType<typeof sync>

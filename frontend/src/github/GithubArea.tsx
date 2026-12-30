import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ApiError } from '../api/client'
import type { ApiClient } from '../api/client'
import { useWorkspaceRead } from '../organizations/state'
import { Button, Skeleton } from '../ui/Primitives'
import { authorize } from './authorization'
import { githubApi, kinds } from './api'
import type { GithubApi, Repository, Resource, Sync } from './api'
import './github.css'

const kindText = { commit: 'Commit', pull_request: 'Pull request', issue: 'Issue', review: 'Review' }
const provenanceText = { historical_api: 'Historical import', state_snapshot: 'State snapshot', webhook: 'Webhook observation' }
const date = (value: string) => new Date(value).toLocaleString()
const message = (error: unknown) => error instanceof Error ? error.message : 'Try again in a moment.'
const accessLost = (error: unknown) => error instanceof ApiError && [401, 403, 404].includes(error.status ?? 0)

function useOperation(onError?: (error: unknown) => void) {
  const active = useRef<AbortController | null>(null)
  const [pending, setPending] = useState(false)
  const [notice, setNotice] = useState('')
  useEffect(() => () => active.current?.abort(), [])
  const run = async (action: (signal: AbortSignal) => Promise<void>) => {
    if (active.current) return
    const controller = new AbortController()
    active.current = controller
    setPending(true)
    setNotice('')
    try { await action(controller.signal) }
    catch (error) {
      if (!controller.signal.aborted) {
        onError?.(error)
        setNotice(message(error))
      }
    }
    finally {
      active.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }
  return { pending, notice, setNotice, run }
}

function LoadError({ error, retry }: { error: unknown; retry: () => void }) {
  const restricted = error instanceof ApiError && [403, 404].includes(error.status ?? 0)
  return <div className="gh-notice">
    <p role="status">{restricted ? 'Repository details are unavailable to your current account.' : message(error)}</p>
    <Button variant="quiet" onClick={retry}>Try again</Button>
  </div>
}

function Confirm({ label, explanation, action, disabled }: {
  label: string; explanation: string; action: () => void; disabled?: boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  return <>
    <button ref={trigger} className="gh-quiet" disabled={disabled} onClick={() => dialog.current?.showModal()}>{label}</button>
    <dialog ref={dialog} aria-label={label} onClose={() => trigger.current?.focus()} className="gh-dialog">
      <h3>{label}</h3><p>{explanation}</p>
      <div className="inline">
        <Button onClick={() => dialog.current?.close()}>Cancel</Button>
        <Button onClick={() => { dialog.current?.close(); action() }}>{label}</Button>
      </div>
    </dialog>
  </>
}

function Discover({ api, project, refresh }: { api: GithubApi; project: string; refresh: () => void }) {
  const [installation, setInstallation] = useState('')
  const [found, setFound] = useState<{ installation: number; page: number; items: Repository[]; next: number | null; limited: boolean }>()
  const [selected, setSelected] = useState<number>()
  const [consent, setConsent] = useState(false)
  const op = useOperation((error) => { if (accessLost(error)) { setFound(undefined); setSelected(undefined); setConsent(false) } })
  const begin = (installationId: number, page: number, repository?: number) => {
    if (!Number.isSafeInteger(installationId) || installationId < 1) return
    if (repository === undefined) { setFound(undefined); setSelected(undefined); setConsent(false) }
    void op.run((signal) => authorize(
      (challenge, s) => api.connectStart(project, {
        installation_id: installationId, page, challenge,
        ...(repository === undefined ? {} : { selected_repository_id: repository, approve_project_sharing: true }),
      }, s),
      async (body, s) => {
        const outcome = await api.connectFinish(project, body, s)
        s.throwIfAborted()
        if (outcome.mode === 'discovery') setFound({ installation: installationId, page, ...outcome })
        if (outcome.mode === 'cancelled') op.setNotice('GitHub authorization was cancelled.')
        if (outcome.mode === 'connected') { setFound(undefined); setConsent(false); refresh(); op.setNotice('Repository connected.') }
      }, signal,
    ))
  }
  return <details className="gh-fold"><summary>Connect a repository</summary>
    <form className="gh-controls" onSubmit={(event) => { event.preventDefault(); begin(Number(installation), 1) }}>
      <label>GitHub App installation ID<input required inputMode="numeric" pattern="[1-9][0-9]*" maxLength={16} value={installation}
        onChange={(event) => { setInstallation(event.target.value); setFound(undefined) }} disabled={op.pending} /></label>
      <Button type="submit" disabled={op.pending}>Discover repositories</Button>
    </form>
    <p className="gh-muted">Use the installation ID from your GitHub App setup. Each discovery page and connection requires GitHub authorization.</p>
    {found && <fieldset disabled={op.pending} className="gh-selection"><legend>Repositories you can administer</legend>
      {!found.items.length && <p>No eligible repositories on this page.</p>}
      {found.items.map((row) => <label key={row.id}><input type="radio" name="repository" checked={selected === row.id}
        onChange={() => { setSelected(row.id); setConsent(false) }} /> <span>{row.name}<small>{row.visibility} · {row.branch}</small></span></label>)}
      {selected !== undefined && <><label><input type="checkbox" checked={consent} onChange={(event) => setConsent(event.target.checked)} />
        <span>I authorize this repository connection for this BuildTrace project. Private details remain restricted to the current consent actor.</span></label>
        <Button disabled={!consent || op.pending} onClick={() => begin(found.installation, found.page, selected)}>Authorize connection</Button></>}
      {found.next !== null && <Button variant="quiet" onClick={() => begin(found.installation, found.next!)}>Next discovery page</Button>}
      {found.limited && <p>Discovery reached its page limit.</p>}
    </fieldset>}
    <p role="status">{op.pending ? 'Waiting for GitHub authorization…' : op.notice}</p>
  </details>
}

function Resources({ api, project, connection, task, choose }: {
  api: GithubApi; project: string; connection: string; task?: string; choose?: (item: Resource) => void
}) {
  const [query, setQuery] = useState<Record<string, string>>({})
  const [cursor, next] = useState<string>()
  const [revision, retry] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.activity(project, connection, {
    ...query, ...(task ? { linked_task_id: task } : {}), ...(cursor ? { after: cursor } : {}),
  }, signal), [api, project, connection, task, query, cursor])
  const read = useWorkspaceRead(load, revision)
  return <>
    <form className="gh-controls" onSubmit={(event) => {
      event.preventDefault()
      const fields = new FormData(event.currentTarget)
      const filters: Record<string, string> = {}
      for (const [key, value] of fields) if (typeof value === 'string' && value) {
        filters[key] = key === 'since' || key === 'until' ? new Date(value).toISOString() : value
      }
      next(undefined)
      setQuery(filters)
    }}>
      <label>Resource type<select name="kind"><option value="">All resources</option>{kinds.map((kind) => <option key={kind} value={kind}>{kindText[kind]}</option>)}</select></label>
      <label>Source<select name="provenance"><option value="">All sources</option>{Object.entries(provenanceText).map(([key, value]) => <option key={key} value={key}>{value}</option>)}</select></label>
      <label>Snapshot state<select name="state"><option value="">Any state</option><option value="open">Open</option><option value="closed">Closed</option></select></label>
      <label>Contributor ID<input name="contributor_id" inputMode="numeric" pattern="[1-9][0-9]*" maxLength={16} /></label>
      <label>From (UTC)<input name="since" type="date" /></label><label>Before (UTC)<input name="until" type="date" /></label>
      <label className="gh-check"><input name="mapped_to_me" type="checkbox" value="true" /> My verified identity</label>
      <Button type="submit">Apply filters</Button>
    </form>
    {read.state === 'loading' && <Skeleton label="Loading development records" />}
    {read.state === 'error' && <LoadError error={read.error} retry={() => retry((value) => value + 1)} />}
    {read.state === 'ready' && <>
      {!read.data.items.length && <p className="gh-empty">No imported records match these filters.</p>}
      {read.data.items.length > 0 && <p className="gh-muted">{read.data.items.length} distinct resources on this page</p>}
      <ul className="gh-register" aria-label="Development records">{read.data.items.map((row) => <li key={row.kind + ':' + row.external}>
        <div><a href={row.url} target="_blank" rel="noreferrer">{row.description}</a>
          <span>{row.actor ?? (row.actorId ? `GitHub account ${row.actorId}` : 'Unidentified contributor')}{row.actorType === 'Bot' ? ' (bot)' : ''}{row.mine ? ' (your verified identity)' : ''}</span></div>
        <div><span>{provenanceText[row.provenance]}</span><small>{row.at ? date(row.at) : 'Provider time unavailable'}{row.state ? ` · ${row.state} snapshot` : ''}</small></div>
        {choose && <Button variant="quiet" onClick={() => choose(row)}>Select</Button>}
      </li>)}</ul>
      <div className="inline">{cursor && <Button variant="quiet" onClick={() => next(undefined)}>First page</Button>}
        {read.data.next && <Button onClick={() => next(read.data.next ?? undefined)}>Next page</Button>}</div>
    </>}
  </>
}

function Observations({ api, project, connection }: { api: GithubApi; project: string; connection: string }) {
  const [branch, setBranch] = useState('')
  const [after, next] = useState<string>()
  const [revision, retry] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.observations(project, connection, {
    ...(branch ? { branch } : {}), ...(after ? { after } : {}),
  }, signal), [api, project, connection, branch, after])
  const read = useWorkspaceRead(load, revision)
  return <>
    <form className="gh-controls" onSubmit={(event) => {
      event.preventDefault()
      next(undefined)
      setBranch(String(new FormData(event.currentTarget).get('branch') ?? '').trim())
    }}><label>Push branch<input name="branch" maxLength={240} placeholder="main" /></label><Button type="submit">Apply branch filter</Button></form>
    {read.state === 'loading' && <Skeleton label="Loading observed GitHub events" />}
    {read.state === 'error' && <LoadError error={read.error} retry={() => retry((value) => value + 1)} />}
    {read.state === 'ready' && <>
      {!read.data.items.length && <p className="gh-empty">No observed events match this view.</p>}
      <ul className="gh-register">{read.data.items.map((item) => <li key={item.id}>
        <div><strong>{item.event.replaceAll('_', ' ')} {item.action}</strong>{item.ref && <span>{item.ref}</span>}</div>
        <div><span>Webhook observation</span><small>Received {date(item.at)}{item.actor ? ` ? GitHub account ${item.actor}` : ''}</small></div>
      </li>)}</ul>
      {after && <Button variant="quiet" onClick={() => next(undefined)}>First page</Button>}
      {read.data.next && <Button onClick={() => next(read.data.next ?? undefined)}>Next page</Button>}
    </>}
  </>
}

const statusText = { pending: 'Pending or waiting to retry', running: 'Processing', completed: 'Completed', limited: 'Stopped at the history limit', failed: 'Failed', cancelled: 'Cancelled' }

function RepositoryPane({ api, project, connection, writable, refresh }: {
  api: GithubApi; project: string; connection: string; writable: boolean; refresh: () => void
}) {
  const [revision, reload] = useState(0)
  const [job, setJob] = useState<Sync>()
  const [view, setView] = useState<'resources' | 'events'>('resources')
  const op = useOperation((error) => {
    if (accessLost(error)) {
      setJob(undefined)
      reload((value) => value + 1)
    }
  })
  const load = useCallback((signal: AbortSignal) => api.repository(project, connection, signal), [api, project, connection])
  const read = useWorkspaceRead(load, revision)
  const updateJob = () => job && void op.run(async (signal) => setJob(await api.sync(project, connection, job.id, signal)))
  return <section className="gh-pane" aria-label="Selected repository">
    {read.state === 'loading' && <Skeleton label="Checking repository access" />}
    {read.state === 'error' && <LoadError error={read.error} retry={() => reload((value) => value + 1)} />}
    {read.state === 'ready' && <>
      <header className="gh-repository"><div><h3>{read.data.name}</h3><p>{read.data.visibility} repository · Default branch {read.data.branch}</p></div>
        <Button variant="quiet" onClick={() => reload((value) => value + 1)}>Refresh repository</Button></header>
      {writable && <div className="inline"><Button disabled={op.pending} onClick={() => void op.run(async (signal) => setJob(await api.requestSync(project, connection, signal)))}>Request synchronization</Button>
        <Confirm label="Disconnect repository" disabled={op.pending} explanation="Imported records and linked task history are retained. Repository details become unavailable in BuildTrace. The GitHub repository is unaffected."
          action={() => void op.run(async (signal) => { await api.disconnect(project, connection, signal); refresh() })} /></div>}
      {job && <p className="gh-notice" role="status">{statusText[job.state]}. {job.finished ? `Finished ${date(job.finished)}.` : `Requested ${date(job.requested)}.`} <Button variant="quiet" disabled={op.pending} onClick={updateJob}>Refresh status</Button></p>}
      <details className="gh-fold"><summary>Synchronization coverage</summary><p>Historical jobs import commits reachable from the observed default-branch tip and pull request, issue and review snapshots. The limit is 500 page steps of up to 25 records. Push observations retain up to 64 listed commits.</p></details>
      <div className="gh-switch" aria-label="Activity view">
        <button type="button" aria-pressed={view === 'resources'} onClick={() => setView('resources')}>Imported resources</button>
        <button type="button" aria-pressed={view === 'events'} onClick={() => setView('events')}>Observed events</button>
      </div>
      {view === 'resources' ? <Resources api={api} project={project} connection={connection} /> : <Observations api={api} project={project} connection={connection} />}
    </>}
    <p role="status">{op.pending ? 'Working…' : op.notice}</p>
  </section>
}

export function DevelopmentArea({ api: transport, project, leader, writable }: { api: ApiClient; project: string; leader: boolean; writable: boolean }) {
  const api = useMemo(() => githubApi(transport), [transport])
  const [revision, reload] = useState(0)
  const [cursor, page] = useState<string>()
  const [selected, select] = useState<string>()
  const [notice, setNotice] = useState('')
  const refresh = () => reload((value) => value + 1)
  const load = useCallback((signal: AbortSignal) => leader ? api.capability(project, signal, cursor) : Promise.resolve(null), [api, project, leader, cursor])
  const read = useWorkspaceRead(load, revision)
  return <section className="org-section gh-area">
    <header className="gh-title"><h2>Development</h2><p>Repository activity and its connection to project work.</p></header>
    {notice && <p role="status">{notice}</p>}
    {!leader ? <p className="gh-empty">Repository information is restricted. Open a task to see its permitted link history.</p> : <>
      {read.state === 'loading' && <Skeleton label="Checking GitHub integration" />}
      {read.state === 'error' && <LoadError error={read.error} retry={refresh} />}
      {read.state === 'ready' && read.data && <>
        {read.data.state === 'disabled' && <p className="gh-empty">GitHub integration is disabled.</p>}
        {read.data.state === 'unavailable' && <p className="gh-empty">GitHub is unavailable. Ask your BuildTrace administrator to check the integration.</p>}
          <div className="gh-layout">
          <section className="gh-connections"><h3>Repository connections</h3>
            {!read.data.items.length && <p>No repository connections recorded.</p>}
            <ul>{read.data.items.map((row) => <li key={row.id}>
              <button className="gh-connection" aria-pressed={selected === row.id} disabled={row.state !== 'connected' || read.data?.state !== 'available' || !writable} onClick={() => select(row.id)}>
                <strong>{row.state === 'connected' ? 'Connected repository' : row.state === 'revoked' ? 'Revoked repository' : 'Disconnected repository'}</strong>
                <small>Authorized {date(row.authorized)}</small>
                {row.ended && <small>Ended {date(row.ended)}</small>}
              </button>
            </li>)}</ul>
            {read.data.state === 'available' && writable && <Discover api={api} project={project} refresh={() => { setNotice('Repository connected.'); refresh() }} />}
            {cursor && <Button variant="quiet" onClick={() => { select(undefined); page(undefined) }}>First page</Button>}
            {read.data.next && <Button variant="quiet" onClick={() => { select(undefined); page(read.data?.next ?? undefined) }}>Next connections</Button>}
          </section>
          {read.data.state === 'available' && writable && read.data.items.some((row) => row.id === selected && row.state === 'connected') && selected ?
            <RepositoryPane key={selected} api={api} project={project} connection={selected} writable={writable} refresh={refresh} /> :
            <p className="gh-empty">{writable ? 'Select a connected repository to check access and view its activity.' : 'Local connection history is available. Repository details are withheld on archived projects.'}</p>}
        </div>
      </>}
    </>}
  </section>
}

export function GithubIdentity({ api: transport }: { api: ApiClient }) {
  const api = useMemo(() => githubApi(transport), [transport])
  const [revision, reload] = useState(0)
  const op = useOperation()
  const load = useCallback((signal: AbortSignal) => api.identity(signal), [api])
  const read = useWorkspaceRead(load, revision)
  return <section className="account-section gh-area"><h2>GitHub identity</h2>
    <p>Verify ownership of your GitHub account. This grants no additional project permissions.</p>
    {read.state === 'loading' && <Skeleton label="Loading GitHub identity" />}
    {read.state === 'error' && <LoadError error={read.error} retry={() => reload((value) => value + 1)} />}
    {read.state === 'ready' && <>
      <p>{read.data ? `${read.data.login ?? `GitHub account ${read.data.provider}`} · ${read.data.status} · Verified ${date(read.data.verified)}` : 'No GitHub identity linked.'}</p>
      {read.data?.status !== 'verified' && <Button disabled={op.pending} onClick={() => void op.run((signal) => authorize(
        api.identityStart, async (body, s) => {
          const result = await api.identityFinish(body, s)
          s.throwIfAborted()
          if (result) reload((value) => value + 1)
          op.setNotice(result ? 'GitHub identity verified.' : 'GitHub authorization was cancelled.')
        }, signal,
      ))}>Verify GitHub identity</Button>}
      {read.data && <Confirm label="Unlink GitHub identity" explanation="Your verified mapping will end. Historical attribution is retained."
        disabled={op.pending} action={() => void op.run(async (signal) => { await api.unlink(signal); reload((value) => value + 1) })} />}
    </>}
    <p role="status">{op.pending ? 'Waiting for GitHub…' : op.notice}</p>
  </section>
}

export function TaskGithub({ api: transport, project, task, writable, names }: {
  api: ApiClient; project: string; task: string; writable: boolean; names: ReadonlyMap<string, string>
}) {
  const api = useMemo(() => githubApi(transport), [transport])
  const [revision, reload] = useState(0)
  const [cursor, page] = useState<string>()
  const [manage, setManage] = useState(false)
  const [connection, select] = useState('')
  const [candidate, pick] = useState<Resource>()
  const [browse, setBrowse] = useState(false)
  const op = useOperation()
  const history = useWorkspaceRead(useCallback((signal) => api.links(project, task, signal, cursor), [api, project, task, cursor]), revision)
  const available = useWorkspaceRead(useCallback((signal) => manage && writable ? api.capability(project, signal) : Promise.resolve(null), [api, project, manage, writable]), revision)
  return <div className="gh-area">
    <p className="gh-muted">GitHub records support task context. Task status and evidence decisions are managed separately.</p>
    {history.state === 'loading' && <Skeleton label="Loading task link history" />}
    {history.state === 'error' && <LoadError error={history.error} retry={() => reload((value) => value + 1)} />}
    {history.state === 'ready' && <>
      {!history.data.items.length && <p>No GitHub links recorded.</p>}
      <ul className="gh-register">{history.data.items.map((row) => <li key={row.id}>
        <div><strong>{row.removed ? 'Removed link' : 'Recorded link'}</strong><span>{row.availability.replaceAll('_', ' ')}</span></div>
        <div><span>Linked by {names.get(row.by) ?? 'Project member'} on {date(row.created)}</span>
          {row.removed && <small>Removed by {names.get(row.removedBy ?? '') ?? 'Project member'} on {date(row.removed)}</small>}</div>
        {writable && !row.removed && <Confirm label="Remove task link" explanation="The link will be removed from active task activity. Attributed history is retained."
          disabled={op.pending} action={() => void op.run(async (signal) => { await api.removeLink(project, task, row.id, signal); reload((value) => value + 1) })} />}
      </li>)}</ul>
      {cursor && <Button variant="quiet" onClick={() => page(undefined)}>First links</Button>}
      {history.data.next && <Button variant="quiet" onClick={() => page(history.data.next ?? undefined)}>Next links</Button>}
    </>}
    {writable ? <Button variant="quiet" onClick={() => setManage((value) => !value)}>{manage ? 'Close repository tools' : 'Open repository tools'}</Button> :
      <p className="gh-muted">Repository details are restricted to the current consent actor.</p>}
    {manage && available.state === 'loading' && <Skeleton label="Loading connection options" />}
    {manage && available.state === 'error' && <LoadError error={available.error} retry={() => reload((value) => value + 1)} />}
    {manage && available.state === 'ready' && available.data && (available.data.state === 'available' ? <>
      <label className="gh-field">Repository connection<select value={connection} onChange={(event) => { select(event.target.value); pick(undefined); setBrowse(false) }}>
        <option value="">Select a connection</option>{available.data.items.filter((row) => row.state === 'connected').map((row) =>
          <option key={row.id} value={row.id}>Connection from {date(row.authorized)}</option>)}</select></label>
      {connection && available.data.items.some((row) => row.id === connection && row.state === 'connected') && <>
        <div className="inline"><Button variant="quiet" onClick={() => { pick(undefined); setBrowse(false) }}>View linked records</Button>
          <Button variant="quiet" onClick={() => { pick(undefined); setBrowse(true) }}>Find resources to link</Button></div>
        <Resources key={connection + ':' + browse + ':' + revision} api={api} project={project} connection={connection}
          task={browse ? undefined : task} choose={browse ? pick : undefined} />
        {candidate && <p>{candidate.description} <Button disabled={op.pending} onClick={() => void op.run(async (signal) => {
          try { await api.addLink(project, task, connection, candidate, signal) }
          finally { if (!signal.aborted) { pick(undefined); reload((value) => value + 1) } }
        })}>Link to task</Button></p>}
      </>}
    </> : <p>{available.data.state === 'disabled' ? 'GitHub integration is disabled.' : 'GitHub integration is unavailable.'}</p>)}
    <p role="status">{op.pending ? 'Working…' : op.notice}</p>
  </div>
}

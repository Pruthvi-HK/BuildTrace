import { useDeployment } from '../api/deployment-context'
import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError } from '../api/client'
import type { ProjectApi } from '../projects/api'
import { saveAttachment } from '../evidence/api'
import { ReadError } from '../organizations/controls'
import { useWorkspaceRead } from '../organizations/state'
import { Button, Skeleton } from '../ui/Primitives'
import { catalogue } from './api'
import type { Category, Format, projectReports } from './api'
import './reports.css'

const dated = ['tasks', 'deadlines', 'evidence', 'reviews', 'membership', 'activity']
export function ReportArea({ project, api, projects }: {
  project: string; api: ReturnType<typeof projectReports>; projects: ProjectApi
}) {
  const deployment = useDeployment()
  const evidence = deployment?.evidence ?? true
  const formats: Format[] = deployment?.profile === 'demonstration' ? ['csv', 'xlsx'] : ['csv', 'xlsx', 'pdf']
  const [category, select] = useState<Category>('progress')
  const [filters, apply] = useState<Record<string, unknown>>({})
  const [offset, page] = useState(0)
  const [revision, refresh] = useState(0)
  const [message, announce] = useState('')
  const [error, fail] = useState('')
  const [busy, setBusy] = useState(false)
  const controller = useRef<AbortController | null>(null)
  const load = useCallback((signal: AbortSignal) => api.preview(project, category, filters, offset, signal),
    [api, project, category, filters, offset])
  const report = useWorkspaceRead(load, revision)
  const projectScope = project !== 'personal' && !project.startsWith('organization/')
  const taskFilters = ['tasks', 'deadlines', 'workload', 'blocked'].includes(category)
  const choices = useCallback(async (signal: AbortSignal) => taskFilters
    ? Promise.all([projects.members(project, signal), projects.work.milestones(project, signal)])
    : null, [projects, project, taskFilters])
  const options = useWorkspaceRead(choices, revision)
  useEffect(() => () => controller.current?.abort(), [])
  async function download(format: Format) {
    if (controller.current) return
    const request = new AbortController()
    controller.current = request
    setBusy(true)
    announce('')
    fail('')
    try {
      const file = await api.download(project, category, filters, format, request.signal)
      request.signal.throwIfAborted()
      const name = projectScope ? category : project === 'personal' ? 'personal-work' : 'organization-directory'
      saveAttachment(file, `buildtrace-${name}.${format}`)
      announce('Report download started.')
    } catch (cause) {
      if (!request.signal.aborted) fail(cause instanceof ApiError && cause.status === 413
        ? 'This export exceeds the report limit. Narrow the filters.'
        : 'The report could not be downloaded. Check your access and try again.')
    } finally {
      if (!request.signal.aborted) setBusy(false)
      controller.current = null
    }
  }
  return <article className="report-sheet">
    <header>
      <h1>{projectScope ? 'Project reports' : project === 'personal' ? 'Personal report' : 'Organization report'}</h1>
      {report.state === 'ready' && <p>{report.data.project}</p>}
    </header>
    {projectScope && <label className="field">Report<select value={category} disabled={busy} onChange={(event) => {
      const next = event.target.value
      if (Object.hasOwn(catalogue, next)) {
        select(next as Category); page(0); apply({}); announce(''); fail('')
      }
    }}>{Object.entries(catalogue).filter(([name]) => evidence || !['evidence', 'reviews'].includes(name)).map(([name, label]) => <option key={name} value={name}>{label}</option>)}</select></label>}
    {category !== 'progress' && <form key={category} className="report-filters" onSubmit={(event) => {
      event.preventDefault()
      if (busy) return
      const values = Object.fromEntries([...new FormData(event.currentTarget)].filter(([, value]) => value !== ''))
      apply(values); page(0); announce(''); fail('')
    }}>
      {dated.includes(category) && <>
        <label className="field">From UTC date<input type="date" name="start" /></label>
        <label className="field">Through UTC date<input type="date" name="end" /></label>
      </>}
      {taskFilters && options.state === 'ready' && options.data && <>
        <label className="field">Milestone<select name="milestone"><option value="">Any milestone</option>
          {options.data[1].map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
        <label className="field">Accountable assignee<select name="assignee"><option value="">Any assignee</option>
          {options.data[0].filter((item) => item.role !== 'faculty_mentor').map((item) =>
            <option key={item.id} value={item.userId}>{item.email}</option>)}
        </select></label>
      </>}
      {taskFilters && options.state === 'error' && <p role="status">Milestone and assignee filters are unavailable.</p>}
      {['tasks', 'deadlines', 'workload'].includes(category) && <label className="field">Task status<select name="status">
        <option value="">Any status</option><option value="todo">To do</option><option value="in_progress">In progress</option>
        <option value="blocked">Blocked</option><option value="completed">Completed</option>
      </select></label>}
      {['tasks', 'workload', 'deadlines', 'blocked'].includes(category) && <label className="field">Priority<select name="priority">
        <option value="">Any priority</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
      </select></label>}
      {category === 'deadlines' && <label className="field">Deadline state<select name="deadline">
        <option value="">Any dated task</option><option value="upcoming">Upcoming</option><option value="overdue">Overdue</option><option value="undated">Undated</option>
      </select></label>}
      {(category === 'reviews' || category === 'evidence') && <label className="field">Review state<select name="review">
        <option value="">Any state</option><option value="pending">Pending</option><option value="approved">Approved</option>
        <option value="changes_requested">Changes requested</option><option value="rejected">Rejected</option>
      </select></label>}
      {category === 'milestones' && <label className="field">Archive state<select name="archived">
        <option value="">All milestones</option><option value="false">Active</option><option value="true">Archived</option>
      </select></label>}
      <Button disabled={busy} type="submit">Apply filters</Button>
    </form>}
    {report.state === 'loading' && <Skeleton label="Loading report preview" />}
    {report.state === 'error' && <ReadError error={report.error} retry={() => refresh(revision + 1)} />}
    {report.state === 'ready' && <section aria-labelledby="report-title">
      <div className="report-heading"><h2 id="report-title">{report.data.title}</h2>
        <div className="report-actions">{formats.map((format) =>
          <Button key={format} disabled={busy} onClick={() => void download(format)}>Download {format.toUpperCase()}</Button>)}</div>
      </div>
      <p>The preview shows 25 records per page. Downloads include all matching records up to 500.</p>
      {busy && <p role="status">Generating report…</p>}
      {message && <p role="status">{message}</p>}
      {error && <p role="alert">{error}</p>}
      {report.data.rows.length ? <div className={category === 'progress' ? 'report-table report-summary' : 'report-table'} tabIndex={0} role="region" aria-label="Report preview">
        <table>
          <thead><tr>{report.data.columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
          <tbody>{report.data.rows.map((row, index) => <tr key={offset + index}>{row.map((cell, column) =>
            <td key={column}>{cell ?? '—'}</td>)}</tr>)}</tbody>
        </table>
      </div> : <p>No records match this report.</p>}
      {(offset > 0 || report.data.more) && <nav aria-label="Preview pages" className="report-actions">
        <Button onClick={() => page(offset - 25)} disabled={offset === 0 || busy}>Previous</Button>
        <Button onClick={() => page(offset + 25)} disabled={!report.data.more || busy}>Next</Button>
      </nav>}
    </section>}
  </article>
}

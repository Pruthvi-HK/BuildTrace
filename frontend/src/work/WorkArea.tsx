import { useDeployment } from '../api/deployment-context'
import type { ApiClient } from '../api/client'
import { lazy, Suspense, useCallback, useState } from 'react'
import type { ReactNode } from 'react'
import { CollaborationPanel, TemplateRegister } from '../collaboration/CollaborationArea'
import type { collaborationApi } from '../collaboration/api'
import { TaskEvidence } from '../evidence/EvidenceArea'
import type { evidenceApi } from '../evidence/api'
import type { Field } from '../account/AccountForm'
import { ApiError } from '../api/client'
import { roleLabel } from '../api/contracts'
import type { Project } from '../api/contracts'
import { OperationDialog, ReadError, RecordCell, Register } from '../organizations/controls'
import type { Operation } from '../organizations/controls'
import { fieldValue, useWorkspaceRead } from '../organizations/state'
import type { ProjectMember } from '../projects/api'
import { projectPath } from '../projects/routes'
import type { ProjectRoute } from '../projects/routes'
import { Button, Skeleton } from '../ui/Primitives'
import { choice, milestones, pageSize, priorities, sortFields, statuses, statusLabel, transitions } from './api'
import type { Milestone, Task, TaskInput, TaskQuery, workApi } from './api'
import './work.css'

const TaskGithub = lazy(() => import('../github/GithubArea').then(({ TaskGithub }) => ({ default: TaskGithub })))

type Context = {
  github: ApiClient;
  evidence: ReturnType<typeof evidenceApi>;
  collaboration: ReturnType<typeof collaborationApi>;
  api: ReturnType<typeof workApi>; project: Project; members: ProjectMember[]; self: ProjectMember; writable: boolean;
  link: (path: ProjectRoute, label: string) => ReactNode; navigate: (path: ProjectRoute) => void
}
type View = Context & { resource?: string; version: number; open: (operation: Operation) => void; refresh: () => void }
const titleCase = (value: string) => value.charAt(0).toUpperCase() + value.slice(1)
const itemPath = (p: string, kind: 'tasks' | 'milestones', id: string): ProjectRoute => `/projects/${p}/${kind}/${id}`
const date = (value: string | null) => value || 'No date'
const timestamp = (value: string) => new Date(value).toLocaleString()
const options = (values: readonly string[], label: (value: string) => string = titleCase) =>
  values.map((value) => ({ value, label: label(value) }))
const description = (initial?: string): Field => ({ name: 'description', label: 'Description (optional)', type: 'textarea', max: 5000, initial })
const dateField = (name: string, label: string, initial?: string | null): Field =>
  ({ name, label, type: 'date', optional: true, initial: initial ?? '' })
const statusOptions = options(statuses, (value) => statusLabel[choice(value, statuses)])
const milestoneOptions = options(milestones, (value) => statusLabel[choice(value, milestones)])
const priorityOptions = options(priorities)
const assigneeName = (members: ProjectMember[], id: string) => members.find((m) => m.userId === id)?.email ?? 'Account unavailable'
function required(data: FormData, key: string) {
  const value = fieldValue(data, key)
  if (!value) throw new TypeError('Required field')
  return value
}
function Pages({ offset, total, change }: { offset: number; total: number; change: (next: number) => void }) {
  if (!offset && total <= pageSize) return null
  return <nav aria-label="Result pages" className="inline work-pages">
    <Button disabled={!offset} onClick={() => change(Math.max(0, offset - pageSize))}>Previous</Button>
    <span role="status">{offset < total ? `${offset + 1}–${Math.min(total, offset + pageSize)} of ${total}` : `No results on this page · ${total} total`}</span>
    <Button disabled={offset + pageSize >= total} onClick={() => change(offset + pageSize)}>Next</Button>
  </nav>
}
function milestoneEditor(view: View, current?: Milestone) {
  const { api, project, open, navigate } = view
  open({
    title: current ? 'Save milestone' : 'Create milestone',
    fields: [{ name: 'name', label: 'Milestone name', type: 'text', max: 160, initial: current?.name },
      description(current?.description), dateField('target', 'Target date (optional)', current?.target),
      { name: 'position', label: 'Position', type: 'number', min: 0, max: 2147483647, initial: String(current?.position ?? 0) },
      ...(current ? [{ name: 'status', label: 'Status', type: 'select' as const, options: milestoneOptions, initial: current.status }] : [])],
    run: async (data, signal) => {
      const item = await api.saveMilestone(project.id, signal, {
        name: required(data, 'name'), description: String(data.get('description') ?? ''),
        target_date: fieldValue(data, 'target') || null, position: Number(required(data, 'position')),
        ...(current ? { status: choice(data.get('status'), milestones) } : {}),
      }, current?.id)
      if (!current) { signal.throwIfAborted(); navigate(itemPath(project.id, 'milestones', item.id)) }
    },
  })
}
function MilestoneView(view: View) {
  const { api, project, resource, link, version, refresh } = view
  const [filter, setFilter] = useState('active')
  const list = useCallback((signal: AbortSignal) => api.milestones(project.id, signal), [api, project.id])
  const detail = useCallback((signal: AbortSignal) => api.milestone(project.id, resource ?? '', signal), [api, project.id, resource])
  const rows = useWorkspaceRead(resource ? nullList : list, version)
  const item = useWorkspaceRead(resource ? detail : nullMilestone, version)
  const manage = view.writable && view.self.role === 'leader'
  if (resource) {
    if (item.state === 'loading') return <Skeleton label="Loading milestone" />
    if (item.state === 'error') return <ReadError error={item.error} retry={refresh} />
    const m = item.data
    if (!m) return null
    return <section className="org-section">
      {link(projectPath(project.id, 'milestones'), 'Back to milestones')}
      <h2>{m.name}</h2>
      <p>{statusLabel[m.status]}{m.archived ? ' · Archived' : ''}</p>
      <p className="project-description">{m.description || 'No description has been added.'}</p>
      <dl className="project-facts">
        <div><dt>Position</dt><dd>{m.position}</dd></div>
        <div><dt>Target date</dt><dd>{date(m.target)}</dd></div>
        <div><dt>Updated</dt><dd>{timestamp(m.updated)}</dd></div>
        {m.archived && <div><dt>Archived</dt><dd>{timestamp(m.archived)}</dd></div>}
      </dl>
      {manage && !m.archived && <div className="inline">
        <Button onClick={() => milestoneEditor(view, m)}>Edit milestone</Button>
        <Button onClick={() => view.open({
          title: 'Archive milestone', subject: m.name, dangerous: true,
          description: 'Existing tasks stay associated and their history is retained. The milestone cannot be edited or selected for new associations.',
          run: async (_, signal) => { await api.archiveMilestone(project.id, m.id, signal) },
        })}>Archive milestone</Button>
      </div>}
    </section>
  }
  const shown = rows.state === 'ready' ? rows.data.filter((m) => filter === 'all' ||
    (filter === 'active' && !m.archived) || (filter === 'archived' && m.archived) || (!m.archived && m.status === filter)) : []
  return <section className="org-section">
    <div className="org-section-heading"><h2>Milestones</h2>{manage && <Button variant="primary" onClick={() => milestoneEditor(view)}>Create milestone</Button>}</div>
    <div className="inline work-toolbar"><label className="field">Show milestones<select value={filter} onChange={(e) => setFilter(e.target.value)}>
      <option value="all">All milestones</option><option value="active">Active milestones</option><option value="archived">Archived milestones</option>
      {milestoneOptions.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select></label><Button onClick={refresh}>Refresh milestones</Button></div>
    {rows.state === 'loading' && <Skeleton label="Loading milestones" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={refresh} />}
    {rows.state === 'ready' && (shown.length ? <Register label="Milestone register" headings={['Milestone', 'Position', 'Status', 'Target date']}>
      {shown.map((m) => <tr role="row" key={m.id}>
        <th role="rowheader" scope="row">{link(itemPath(project.id, 'milestones', m.id), m.name)}</th>
        <RecordCell label="Position">{m.position}</RecordCell>
        <RecordCell label="Status">{statusLabel[m.status]}{m.archived ? ' · Archived' : ''}</RecordCell>
        <RecordCell label="Target date">{date(m.target)}</RecordCell>
      </tr>)}
    </Register> : <p>{rows.data.length ? 'No milestones match this filter.' : 'No milestones have been created.'}</p>)}
  </section>
}
const nullList = () => Promise.resolve([] as Milestone[])
const nullMilestone = () => Promise.resolve(null)
function taskEditor(view: View, milestoneRows: Milestone[], current?: Task) {
  const { api, project, members, open, navigate } = view
  const active = members.filter((m) => m.role !== 'faculty_mentor')
  const groups = milestoneRows.filter((m) => m.id === current?.milestone || (!m.archived && (m.status !== 'completed' || current?.status === 'completed')))
  open({
    title: current ? 'Save task' : 'Create task',
    fields: [{ name: 'title', label: 'Task title', type: 'text', max: 200, initial: current?.title }, description(current?.description),
      { name: 'priority', label: 'Priority', type: 'select', initial: current?.priority ?? 'medium', options: priorityOptions },
      { name: 'assignee', label: 'Accountable assignee', type: 'select', initial: current?.assignee ?? '',
        options: [{ value: current && !active.some((m) => m.userId === current.assignee) ? current.assignee : '',
          label: current ? 'Current assignee unavailable' : 'Select an assignee' },
        ...active.map((m) => ({ value: m.userId, label: `${m.email} · ${roleLabel(project.type, m.role)}` }))] },
      { name: 'milestone', label: 'Milestone', type: 'select', initial: current?.milestone ?? '',
        options: [{ value: '', label: 'No milestone' }, ...groups.map((m) => ({ value: m.id, label: m.name }))] },
      dateField('due', 'Due date (optional)', current?.due)],
    run: async (data, signal) => {
      const body: TaskInput = { title: required(data, 'title'), description: String(data.get('description') ?? ''),
        priority: choice(data.get('priority'), priorities), assignee_user_id: required(data, 'assignee'),
        milestone_id: fieldValue(data, 'milestone') || null, due_date: fieldValue(data, 'due') || null }
      if (current) {
        const changes = {
          ...(body.title !== current.title && { title: body.title }), ...(body.description !== current.description && { description: body.description }),
          ...(body.priority !== current.priority && { priority: body.priority }), ...(body.assignee_user_id !== current.assignee && { assignee_user_id: body.assignee_user_id }),
          ...(body.milestone_id !== current.milestone && { milestone_id: body.milestone_id }), ...(body.due_date !== current.due && { due_date: body.due_date }),
        }
        if (Object.keys(changes).length) await api.updateTask(project.id, current.id, changes, signal)
      } else {
        const item = await api.createTask(project.id, body, signal)
        signal.throwIfAborted()
        navigate(itemPath(project.id, 'tasks', item.id))
      }
    },
  })
}
function StatusAction({ view, task }: { view: View; task: Task }) {
  if (!view.writable || !(view.self.role === 'leader' || (view.self.role === 'student' && task.assignee === view.self.userId))) return null
  return <Button variant="quiet" onClick={() => view.open({
    title: 'Change status', subject: task.title, description: `Current status: ${statusLabel[task.status]}`,
    fields: [{ name: 'status', label: 'New status', type: 'select', options: options(transitions[task.status], (v) => statusLabel[choice(v, statuses)]) }],
    run: async (data, signal) => { await view.api.updateTask(view.project.id, task.id, { status: choice(data.get('status'), transitions[task.status]) }, signal) },
  })}>Change status</Button>
}
function Due({ task }: { task: Task }) {
  if (!task.due) return <>No deadline</>
  const now = new Date()
  const today = [now.getFullYear(), String(now.getMonth() + 1).padStart(2, '0'), String(now.getDate()).padStart(2, '0')].join('-')
  return <span><time dateTime={task.due}>{task.due}</time>{task.status !== 'completed' && (task.due < today ? ' · Overdue' : task.due === today ? ' · Due today' : '')}</span>
}
function TaskView(view: View) {
  const { api, project, self, members, resource, version, refresh, link } = view
  const [mode, setMode] = useState<'register' | 'board'>('register')
  const [query, setQuery] = useState<TaskQuery>({})
  const [offset, setOffset] = useState(0)
  const [rangeError, setRangeError] = useState(false)
  const load = useCallback((signal: AbortSignal) => api.tasks(project.id, query, offset, signal), [api, project.id, query, offset])
  const loadMilestones = useCallback((signal: AbortSignal) => api.milestones(project.id, signal), [api, project.id])
  const related = useWorkspaceRead(loadMilestones, version)
  const rows = useWorkspaceRead(resource ? nullPage : load, version)
  const groups = related.state === 'ready' ? related.data : []
  const group = (t: Task) => t.milestone ? groups.find((m) => m.id === t.milestone)?.name ?? 'Milestone unavailable' : 'No milestone'
  if (resource) return <TaskDetail view={view} resource={resource} groups={groups} relatedReady={related.state === 'ready'} />
  return <section className="org-section">
    <div className="org-section-heading"><h2>Tasks</h2>
      {view.writable && self.role === 'leader' && <Button variant="primary" disabled={related.state !== 'ready'} onClick={() => taskEditor(view, groups)}>Create task</Button>}
    </div>
    <div className="inline" role="group" aria-label="Task view">
      <Button aria-pressed={mode === 'register'} onClick={() => setMode('register')}>Register</Button>
      <Button aria-pressed={mode === 'board'} onClick={() => setMode('board')}>Board</Button>
      <Button variant="quiet" onClick={refresh}>Refresh tasks</Button>
    </div>
    {related.state === 'error' && <ReadError error={related.error} retry={refresh} />}
    <details className="work-filter-panel"><summary>Filters and sorting{Object.keys(query).length > 0 ? ' · Applied' : ''}</summary>
    <form className="work-filters" onSubmit={(event) => {
      event.preventDefault()
      const data = new FormData(event.currentTarget)
      const before = fieldValue(data, 'due_before')
      const after = fieldValue(data, 'due_after')
      if (before && after && after > before) { setRangeError(true); return }
      setRangeError(false)
      setQuery(Object.fromEntries([...data].filter(([, val]) => typeof val === 'string' && val !== '')))
      setOffset(0)
    }}>
      <Filter name="status" label="Status" values={statusOptions} />
      <Filter name="priority" label="Priority" values={priorityOptions} />
      {self.role !== 'student' && <Filter name="assignee_user_id" label="Assignee" values={members.map((m) => ({ value: m.userId, label: m.email }))} />}
      <Filter name="milestone_id" label="Milestone" values={groups.map((m) => ({ value: m.id, label: m.name }))} />
      <label className="field">Due on or after<input name="due_after" type="date" /></label>
      <label className="field">Due on or before<input name="due_before" type="date" /></label>
      <Filter name="sort_by" label="Sort by" values={sortFields.map((value) => ({ value, label: value === 'created_at' ? 'Created' : value === 'due_date' ? 'Due date' : titleCase(value) }))} selected="created_at" />
      <Filter name="sort_order" label="Order" selected="desc" values={[{ value: 'desc', label: 'Descending' }, { value: 'asc', label: 'Ascending' }]} />
      <Button type="submit">Apply filters</Button>
    </form>
    {rangeError && <p role="alert">Choose an end date on or after the start date.</p>}</details>
    {rows.state === 'loading' && <Skeleton label="Loading tasks" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={refresh} />}
    {rows.state === 'ready' && <>
      {!rows.data.items.length && <p>{Object.keys(query).length ? 'No tasks match this page or filter.' : 'No tasks are available.'}</p>}
      {mode === 'register' && rows.data.items.length > 0 && <Register label="Task register" headings={['Task', 'Status', 'Priority', 'Assignee', 'Milestone', 'Due']}>
        {rows.data.items.map((t) => <tr role="row" key={t.id}>
          <th role="rowheader" scope="row">{link(itemPath(project.id, 'tasks', t.id), t.title)}</th>
          <RecordCell label="Status">{statusLabel[t.status]}</RecordCell>
          <RecordCell label="Priority">{titleCase(t.priority)}</RecordCell>
          <RecordCell label="Assignee">{assigneeName(members, t.assignee)}</RecordCell>
          <RecordCell label="Milestone">{group(t)}</RecordCell><RecordCell label="Due"><Due task={t} /></RecordCell>
        </tr>)}
      </Register>}
      {mode === 'board' && <><p className="org-meta">Showing the current results page by status.</p><div className="work-board">
        {statuses.map((status) => {
          const lane = rows.data.items.filter((t) => t.status === status)
          return <section className="work-lane" key={status}><h3>{statusLabel[status]} <span>({lane.length} on page)</span></h3>
            {lane.length ? <ul>{lane.map((t) => <li key={t.id}>
              {link(itemPath(project.id, 'tasks', t.id), t.title)}
              <p>{titleCase(t.priority)} priority · <Due task={t} /></p>
              <p>{assigneeName(members, t.assignee)}</p><p>{group(t)}</p><StatusAction view={view} task={t} />
            </li>)}</ul> : <p>No tasks in this lane.</p>}
          </section>
        })}
      </div></>}
      <Pages total={rows.data.total} offset={offset} change={setOffset} />
    </>}
  </section>
}
const nullPage = () => Promise.resolve({ items: [] as Task[], total: 0, limit: pageSize, offset: 0 })
function Filter({ name, label, values, selected }: {
  name: string; label: string; values: { value: string; label: string }[]; selected?: string
}) {
  return <label className="field">{label}<select name={name} defaultValue={selected ?? ''}>
    {!selected && <option value="">Any</option>}{values.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
  </select></label>
}
function TaskDetail({ view, resource, groups, relatedReady }: { view: View; resource: string; groups: Milestone[]; relatedReady: boolean }) {
  const { api, project, link, version, refresh, members } = view
  const load = useCallback((signal: AbortSignal) => api.task(project.id, resource, signal), [api, project.id, resource])
  const item = useWorkspaceRead(load, version)
  const deployment = useDeployment()
  const [showGithub, setShowGithub] = useState(false)
  const task = item.state === 'ready' ? item.data : undefined
  const scopedCollaboration = item.state === 'error' && item.error instanceof ApiError && item.error.status === 404
  return <>
    {item.state === 'loading' && <Skeleton label="Loading task" />}
    {item.state === 'error' && !scopedCollaboration && <ReadError error={item.error} retry={refresh} />}
    {task && <section className="org-section">
      {link(projectPath(project.id, 'tasks'), 'Back to tasks')}
      <h2>{task.title}</h2><p className="project-description">{task.description || 'No description has been added.'}</p>
      <dl className="project-facts task-facts">
        <div><dt>Status</dt><dd>{statusLabel[task.status]}</dd></div><div><dt>Priority</dt><dd>{titleCase(task.priority)}</dd></div>
        <div><dt>Assignee</dt><dd>{assigneeName(members, task.assignee)}</dd></div>
        <div><dt>Milestone</dt><dd>{task.milestone ? groups.find((m) => m.id === task.milestone)?.name ?? 'Milestone unavailable' : 'No milestone'}</dd></div>
        <div><dt>Due date</dt><dd><Due task={task} /></dd></div>
      </dl>
      <div className="inline"><StatusAction view={view} task={task} />
        {view.writable && view.self.role === 'leader' && <Button disabled={!relatedReady} onClick={() => taskEditor(view, groups, task)}>Edit task</Button>}
      </div>
      {(!view.writable || view.self.role === 'faculty_mentor') && <p>Task details are read-only for your current access.</p>}
      <details className="task-dates"><summary>Recorded dates</summary>
        <dl className="project-facts">
          <div><dt>Created</dt><dd>{timestamp(task.created)}</dd></div><div><dt>Updated</dt><dd>{timestamp(task.updated)}</dd></div>
          {task.completed && <div><dt>Completed</dt><dd>{timestamp(task.completed)}</dd></div>}
        </dl>
      </details>
    </section>}
    {(deployment?.evidence ?? true) && (task || scopedCollaboration) && <TaskEvidence ctx={{ ...view, api: view.evidence, projectId: project.id }} taskId={resource} assignee={task?.assignee} />}
    {deployment?.evidence === false && <p className="org-meta">Evidence and reviews are unavailable in this demonstration.</p>}
    <CollaborationPanel view={view} taskId={resource} task={task} groups={groups} fallback={scopedCollaboration} />
    {task && (deployment?.github ?? true) && <details className="org-section" onToggle={(event) => setShowGithub(event.currentTarget.open)}>
      <summary>GitHub links</summary>
      {showGithub && <Suspense fallback={<Skeleton label="Loading GitHub links" />}>
        <TaskGithub key={task.id + ':' + view.self.id} api={view.github} project={project.id} task={task.id}
          writable={view.writable && view.self.role === 'leader'} names={new Map(members.map((member) => [member.userId, member.email]))} />
      </Suspense>}
    </details>}
    {task && <TaskActivity api={api} projectId={project.id} taskId={task.id} members={members} version={version} refresh={refresh}
      related={link(`/projects/${project.id}/activity/${task.id}`, 'Open task activity')} />}
  </>
}
export function TaskActivity({ api, projectId, taskId, version, refresh, members, related }: {
  api: Context['api']; projectId: string; taskId: string; version: number; refresh: () => void;
  members: ProjectMember[]; related?: ReactNode
}) {
  const [offset, setOffset] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.activity(projectId, taskId, offset, signal), [api, projectId, taskId, offset])
  const rows = useWorkspaceRead(load, version)
  const labels: Record<string, string> = { created: 'Task created', updated: 'Task details changed', status_changed: 'Status changed',
    assignee_changed: 'Assignee changed', milestone_changed: 'Milestone changed' }
  const collaborationLabels: Record<string, string> = {
    checklist_created: 'Checklist item added', checklist_removed: 'Checklist item removed', checklist_edited: 'Checklist item edited',
    checklist_completed: 'Checklist item completed', checklist_reopened: 'Checklist item reopened', checklist_reordered: 'Checklist reordered',
    schedule_changed: 'Schedule changed', dependency_added: 'Prerequisite added', dependency_removed: 'Prerequisite removed',
    subtask_added: 'Subtask created', subtask_removed: 'Subtask detached', collaborator_added: 'Collaborator added',
    collaborator_removed: 'Collaborator removed', watcher_added: 'Watching started', watcher_removed: 'Watching ended',
    comment_created: 'Comment posted', comment_edited: 'Comment edited', comment_removed: 'Comment removed', template_applied: 'Created from template',
  }
  function values(data: Record<string, unknown>) {
    return Object.entries(data).map(([key, value]) => {
      const display = key.endsWith('user_id') && typeof value === 'string' ? members.find((m) => m.userId === value)?.email ?? value :
        typeof value === 'string' ? (key.endsWith('status') ? value.replaceAll('_', ' ') : value) :
          value === null ? 'None' : typeof value === 'number' ? String(value) : 'Recorded value'
      return <div key={key}><dt>{titleCase(key.replaceAll('_', ' '))}</dt><dd>{display}</dd></div>
    })
  }
  return <section className="org-section project-trace"><h2>Task history</h2>
    {rows.state === 'loading' && <Skeleton label="Loading task history" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={refresh} />}
    {rows.state === 'ready' && <>
      {related}
      {rows.data.items.length ? <ol>{rows.data.items.map((event) => <li key={event.id}>
        <strong>{typeof event.after.collaboration_action === 'string'
          ? collaborationLabels[event.after.collaboration_action] ?? 'Collaboration activity' : labels[event.event] ?? 'Task activity'}</strong>
        <span>{members.find((m) => m.userId === event.actor)?.email ?? event.actor}</span>
        <time dateTime={event.created}>{timestamp(event.created)}</time>
        <details><summary>Recorded values</summary>
          {Object.keys(event.before).length > 0 && <div>Before<dl className="project-facts">{values(event.before)}</dl></div>}
          {Object.keys(event.after).length > 0 && <div>After<dl className="project-facts">{values(event.after)}</dl></div>}
        </details>
      </li>)}</ol> : <p>No activity is recorded on this page.</p>}
      <Pages total={rows.data.total} offset={offset} change={setOffset} />
    </>}
  </section>
}
export function WorkArea(props: Context & { section: 'tasks' | 'milestones' | 'templates'; resource?: string }) {
  const [version, setVersion] = useState(0)
  const [operation, setOperation] = useState<Operation>()
  const [notice, setNotice] = useState('')
  const refresh = () => setVersion((value) => value + 1)
  function open(action: Operation) {
    setNotice('')
    setOperation({ ...action, run: async (data, signal) => {
      try {
        await action.run(data, signal)
        signal.throwIfAborted()
      } catch (error) {
        if (signal.aborted || !(error instanceof ApiError) || (error.status !== 403 && error.status !== 404)) throw error
        refresh()
        throw error
      }
      setOperation(undefined)
      setNotice('Changes saved.')
      refresh()
    } })
  }
  const view = { ...props, version, refresh, open }
  return <>
    {notice && <p role="status" className="org-notice">{notice}</p>}
    {props.section === 'tasks' && <TaskView {...view} />}
    {props.section === 'milestones' && <MilestoneView {...view} />}
    {props.section === 'templates' && (view.self.role === 'leader'
      ? <TemplateRegister view={view} /> : <p>Task templates are unavailable for your current access.</p>)}
    {operation && <OperationDialog operation={operation} close={() => setOperation(undefined)} />}
  </>
}

import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import type { Field } from '../account/AccountForm'
import { roleLabel } from '../api/contracts'
import type { Project } from '../api/contracts'
import { ReadError } from '../organizations/controls'
import type { Operation } from '../organizations/controls'
import { fieldValue, useWorkspaceRead, workspaceMessage } from '../organizations/state'
import type { ProjectMember } from '../projects/api'
import type { ProjectRoute } from '../projects/routes'
import { Button, Skeleton } from '../ui/Primitives'
import { choice, pageSize, priorities, statusLabel } from '../work/api'
import type { Milestone, Task, workApi } from '../work/api'
import { collaborationPageSize, scheduleInput } from './api'
import type { Blueprint, Collaboration, RelatedTask, Template, TemplateTask, collaborationApi } from './api'
import './collaboration.css'

type Context = {
  collaboration: ReturnType<typeof collaborationApi>; api: ReturnType<typeof workApi>; project: Project;
  members: ProjectMember[]; self: ProjectMember; writable: boolean; version: number; refresh: () => void;
  open: (action: Operation) => void; link: (path: ProjectRoute, label: string) => ReactNode;
  navigate: (path: ProjectRoute) => void;
}
type TaskContext = { view: Context; taskId: string; task?: Task; groups: Milestone[] }
type Loaded = TaskContext & { data: Collaboration }

const taskPath = (project: string, task: string): ProjectRoute => `/projects/${project}/tasks/${task}`
const options = priorities.map((value) => ({ value, label: value[0].toUpperCase() + value.slice(1) }))
const when = (date: string) => new Date(date).toLocaleString()
const dateField = (name: string, label: string, initial?: string | null): Field =>
  ({ name, label, type: 'date', optional: true, initial: initial ?? '' })
const note = (name: string, label: string, max: number, initial?: string | null): Field =>
  ({ name, label, type: 'textarea', max, initial: initial ?? '' })
function value(data: FormData, key: string) {
  const text = fieldValue(data, key)
  if (!text) throw new TypeError('Required value')
  return text
}
function person(view: Context, id: string) {
  return view.members.find((member) => member.userId === id)?.email ?? id
}
function members(view: Context, filter: (member: ProjectMember) => boolean) {
  return view.members.filter(filter).map((member) =>
    ({ value: member.userId, label: `${member.email} · ${roleLabel(view.project.type, member.role)}` }))
}
const assignees = (view: Context) => members(view, (member) => member.role !== 'faculty_mentor')
const leader = (view: Context) => view.writable && view.self.role === 'leader'

function Pagination({ offset, count, size, change, last = 10000 }: {
  offset: number; count: number; size: number; change: (value: number) => void; last?: number
}) {
  if (!offset && count < size) return null
  return <nav className="inline collab-pages" aria-label="Result pages">
    <Button disabled={!offset} onClick={() => change(Math.max(0, offset - size))}>Previous</Button>
    <span>{count ? `${offset + 1}–${offset + count}` : 'No records on this page'}</span>
    <Button disabled={count < size || offset + size > last} onClick={() => change(offset + size)}>Next</Button>
  </nav>
}
function Checklist({ view, taskId, data }: Loaded) {
  const { collaboration: api, project, writable, self, refresh, open } = view
  const p = project.id
  const canEdit = writable && self.role !== 'faculty_mentor'
  const active = useRef<AbortController | null>(null)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState('')
  useLayoutEffect(() => () => active.current?.abort(), [])
  async function change(run: (signal: AbortSignal) => Promise<unknown>) {
    if (active.current) return
    const controller = new AbortController()
    active.current = controller
    setWorking(true)
    setError('')
    try {
      await run(controller.signal)
      controller.signal.throwIfAborted()
      refresh()
    } catch (failure) {
      if (!controller.signal.aborted) setError(workspaceMessage(failure))
    } finally {
      active.current = null
      if (!controller.signal.aborted) setWorking(false)
    }
  }
  const edit = (current?: Collaboration['items'][number]) => open({
    title: current ? 'Edit checklist item' : 'Add checklist item',
    fields: [{ name: 'label', type: 'text', label: 'Checklist item', max: 240, initial: current?.label }],
    run: async (form, signal) => {
      if (current) await api.editItem(p, taskId, current.id, { label: value(form, 'label') }, signal)
      else await api.addItem(p, taskId, value(form, 'label'), signal)
    },
  })
  return <section className="collab-group">
    <div className="org-section-heading"><h3>Checklist</h3>
      {canEdit && data.items.length < 100 && <Button disabled={working} onClick={() => edit()}>Add checklist item</Button>}
    </div>
    {data.items.length ? <>
      <div className="collab-progress"><progress aria-label="Checklist items completed" value={data.completed} max={data.items.length} />
        <span>{data.completed} of {data.items.length} complete</span></div>
      <ul className="collab-records">{data.items.map((item, index) => <li key={item.id}>
        <div>
          <label className="check-field"><input type="checkbox" checked={item.completed !== null} disabled={working || !canEdit}
            onChange={(event) => { const completed = event.currentTarget.checked; void change((signal) => api.editItem(p, taskId, item.id, { completed }, signal)) }} />{item.label}</label>
          {item.completed && <small>{item.actor && `${person(view, item.actor)} · `}{when(item.completed)}</small>}
        </div>
        {canEdit && <details className="org-actions"><summary aria-label={`Manage checklist item ${item.label}`}>Manage</summary>
          <Button variant="quiet" disabled={working} onClick={() => edit(item)}>Edit item</Button>
          {[[-1, 'Move up'], [1, 'Move down']].map(([delta, label]) => {
            const target = index + Number(delta)
            return <Button key={label} variant="quiet" disabled={working || target < 0 || target >= data.items.length}
              onClick={() => {
                const ids = data.items.map(({ id }) => id)
                const moved = ids[index]
                ids[index] = ids[target]
                ids[target] = moved
                void change((signal) => api.orderItems(p, taskId, ids, signal))
              }}>{label}</Button>
          })}
          <Button variant="quiet" disabled={working} onClick={() => open({ title: 'Remove checklist item', subject: item.label, dangerous: true,
            run: async (_, signal) => { await api.removeItem(p, taskId, item.id, signal) },
          })}>Remove item</Button>
        </details>}
      </li>)}</ul>
    </> : <p>No checklist items yet.</p>}
    {error && <p className="account-error" role="alert">{error}</p>}
  </section>
}
function RelatedRows({ context, rows, kind }: { context: Loaded; rows: RelatedTask[]; kind: 'subtasks' | 'dependencies' }) {
  const { view, taskId } = context
  const subtask = kind === 'subtasks'
  return rows.length ? <ul className="collab-records">{rows.map((row) => <li key={row.id}>
    <div>{view.link(taskPath(view.project.id, row.taskId), row.title)} <small>{statusLabel[row.status]}</small></div>
    {leader(view) && <Button variant="quiet" onClick={() => view.open({
      title: subtask ? 'Detach subtask' : 'Remove prerequisite', subject: row.title, dangerous: true,
      description: subtask ? 'The task and its records remain in the project.' : 'Both tasks and their records remain in the project.',
      run: async (_, signal) => { await view.collaboration.detach(view.project.id, taskId, kind, row.taskId, signal) },
    })}>{subtask ? 'Detach' : 'Remove'}</Button>}
  </li>)}</ul> : <p>{subtask ? 'No visible subtasks.' : 'No visible prerequisites.'}</p>
}
function PrerequisitePicker({ context }: { context: Loaded }) {
  const [offset, setOffset] = useState(0)
  const { view, taskId, data } = context
  const load = useCallback((signal: AbortSignal) => view.api.tasks(view.project.id, {}, offset, signal), [view.api, view.project.id, offset])
  const rows = useWorkspaceRead(load, view.version)
  return <div>
    {rows.state === 'loading' && <Skeleton label="Loading candidate tasks" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={view.refresh} />}
    {rows.state === 'ready' && <>
      <ul className="collab-records">{rows.data.items.filter((item) => item.id !== taskId &&
        !data.prerequisites.some((row) => row.taskId === item.id)).map((item) => <li key={item.id}>{item.title}
        <Button variant="quiet" aria-label={`Add ${item.title} as a prerequisite`} onClick={() => view.open({
          title: 'Add prerequisite', subject: item.title, description: 'The selected task is a prerequisite for this task.',
          run: async (_, signal) => { await view.collaboration.dependency(view.project.id, taskId, item.id, signal) },
        })}>Add</Button>
      </li>)}</ul>
      {!rows.data.items.some((item) => item.id !== taskId && !data.prerequisites.some((row) => row.taskId === item.id)) && <p>No eligible choices on this page.</p>}
      <Pagination count={rows.data.items.length} size={pageSize} offset={offset} change={setOffset} last={rows.data.total - 1} />
    </>}
  </div>
}
function Relationships({ view, taskId, data, groups, task }: Loaded) {
  const [picker, showPicker] = useState(false)
  const p = view.project.id
  const create = () => view.open({
    title: 'Create subtask',
    description: 'The new task has one accountable assignee. A subtask cannot have children.',
    fields: [{ name: 'title', label: 'Subtask title', type: 'text', max: 200 }, note('description', 'Description (optional)', 5000),
      { name: 'priority', label: 'Priority', type: 'select', initial: 'medium', options },
      { name: 'assignee', label: 'Accountable assignee', type: 'select', options: assignees(view) },
      { name: 'milestone', label: 'Milestone', type: 'select', initial: '', options: [{ value: '', label: 'No milestone' },
        ...groups.filter((m) => !m.archived && m.status !== 'completed').map((m) => ({ value: m.id, label: m.name }))] },
      dateField('due', 'Due date (optional)')],
    run: async (form, signal) => {
      await view.collaboration.subtask(p, taskId, { title: value(form, 'title'), description: fieldValue(form, 'description'),
        priority: choice(form.get('priority'), priorities), assignee_user_id: value(form, 'assignee'),
        milestone_id: fieldValue(form, 'milestone') || null, due_date: fieldValue(form, 'due') || null }, signal)
    },
  })
  const context = { view, taskId, data, groups, task }
  const available = members(view, (member) => member.userId !== task?.assignee && !data.collaborators.includes(member.userId))
  return <>
    <section className="collab-group">
      <div className="org-section-heading"><h3>Subtasks</h3>
        {leader(view) && <Button onClick={create}>Create subtask</Button>}</div>
      <RelatedRows context={context} rows={data.subtasks} kind="subtasks" />
    </section>
    <section className="collab-group">
      <div className="org-section-heading"><h3>Prerequisites</h3>
        {leader(view) && <Button aria-expanded={picker} onClick={() => showPicker(!picker)}>{picker ? 'Close task selector' : 'Choose prerequisite'}</Button>}</div>
      {data.prerequisites.length > 0 && <p>{data.blocked ? 'Waiting on visible prerequisites.' : 'Visible prerequisites are complete.'} Status changes remain manual.</p>}
      <RelatedRows context={context} rows={data.prerequisites} kind="dependencies" />
      {picker && <PrerequisitePicker context={context} />}
    </section>
    <section className="collab-group">
      <div className="org-section-heading"><h3>Collaborators</h3>
        {leader(view) && available.length > 0 && <Button onClick={() => view.open({
          title: 'Add collaborator', fields: [{ name: 'member', label: 'Project member', type: 'select', options: available }],
          run: async (form, signal) => { await view.collaboration.participant(p, taskId, value(form, 'member'), true, signal) },
        })}>Add collaborator</Button>}</div>
      <p>Collaborators can participate here. The accountable assignee stays the same.</p>
      {data.collaborators.length ? <ul className="collab-records">{data.collaborators.map((user) => <li key={user}>{person(view, user)}
        {leader(view) && <Button variant="quiet" onClick={() => view.open({ title: 'Remove collaborator', subject: person(view, user), dangerous: true,
          run: async (_, signal) => { await view.collaboration.participant(p, taskId, user, false, signal) },
        })}>Remove collaborator</Button>}
      </li>)}</ul> : <p>No collaborators yet.</p>}
    </section>
  </>
}
function Discussion({ view, taskId, data, task }: Loaded) {
  const p = view.project.id
  const [offset, setOffset] = useState(0)
  const load = useCallback((signal: AbortSignal) => view.collaboration.comments(p, taskId, offset, signal), [view.collaboration, p, taskId, offset])
  const rows = useWorkspaceRead(load, view.version)
  const mentionable = members(view, (member) => member.role !== 'student' ||
    member.userId === task?.assignee || member.userId === view.self.userId || data.collaborators.includes(member.userId))
  return <section className="collab-group">
    <div className="org-section-heading"><h3>Discussion</h3>
      {view.writable && <Button onClick={() => view.open({ title: 'Post comment',
        fields: [note('body', 'Comment', 4000), { name: 'mention', type: 'choices', label: 'Mention project members (optional)', options: mentionable }],
        run: async (form, signal) => {
          const selected = form.getAll('mention').map(String)
          if (selected.length > 16) throw new Error('Choose up to 16 mentions.')
          await view.collaboration.addComment(p, taskId, value(form, 'body'), selected, signal)
        },
      })}>Write comment</Button>}
    </div>
    {rows.state === 'loading' && <Skeleton label="Loading discussion" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={view.refresh} />}
    {rows.state === 'ready' && <>
      {rows.data.length ? <ol className="collab-discussion">{rows.data.map((comment) => <li key={comment.id}>
        <header><strong>{person(view, comment.author)}</strong> <time dateTime={comment.created}>{when(comment.created)}</time>
          {comment.edited && !comment.removed && <small>Edited</small>}</header>
        <p className="project-description">{comment.removed ? 'Comment removed.' : comment.body}</p>
        {comment.mentions.length > 0 && <p className="org-meta">Mentions {comment.mentions.map((user) => person(view, user)).join(', ')}</p>}
        {view.writable && !comment.removed && <div className="inline">
          {comment.author === view.self.userId && <Button variant="quiet" onClick={() => view.open({
            title: 'Edit comment', fields: [note('body', 'Comment', 4000, comment.body)],
            run: async (form, signal) => { await view.collaboration.editComment(p, taskId, comment.id, value(form, 'body'), signal) },
          })}>Edit comment</Button>}
          {(comment.author === view.self.userId || leader(view)) && <Button variant="quiet" onClick={() => view.open({
            title: 'Remove comment', dangerous: true, description: 'The comment body and mentions will be hidden. The original author and timestamp remain visible.',
            run: async (_, signal) => { await view.collaboration.removeComment(p, taskId, comment.id, signal) },
          })}>Remove comment</Button>}
        </div>}
      </li>)}</ol> : <p>No comments on this page.</p>}
      <Pagination count={rows.data.length} size={collaborationPageSize} offset={offset} change={setOffset} />
    </>}
  </section>
}
export function CollaborationPanel({ fallback, ...context }: TaskContext & { fallback: boolean }) {
  const [expanded, setExpanded] = useState(false)
  return <section className="org-section collaboration">
    {fallback ? <CollaborationContent {...context} /> :
    <details open={expanded} onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary>Task collaboration</summary>
      {expanded && <CollaborationContent {...context} />}
    </details>}
  </section>
}
function CollaborationContent(context: TaskContext) {
  const { view, taskId } = context
  const [section, setSection] = useState<'Execution' | 'Relationships' | 'Discussion'>('Execution')
  const p = view.project.id
  const load = useCallback((signal: AbortSignal) => view.collaboration.detail(p, taskId, signal), [view.collaboration, p, taskId])
  const read = useWorkspaceRead(load, view.version)
  if (read.state === 'loading') return <Skeleton label="Loading task collaboration" />
  if (read.state === 'error') return <ReadError error={read.error} retry={view.refresh} />
  const data = read.data
  const loaded = { ...context, data }
  return <>
    <div className="org-section-heading collab-navigation">
      <div className="inline" role="group" aria-label="Collaboration section">
        {(['Execution', 'Relationships', 'Discussion'] as const).map((name) => <Button aria-pressed={section === name}
          key={name} onClick={() => setSection(name)}>{name}</Button>)}
      </div>
      {view.writable && <Button variant="quiet" onClick={() => view.open({
        title: data.watching ? 'Stop watching' : 'Watch task',
        description: 'Watching records your interest in this task. It does not change access or send notifications.',
        run: async (_, signal) => { await view.collaboration.watch(p, taskId, !data.watching, signal) },
      })}>{data.watching ? 'Stop watching' : 'Watch task'}</Button>}
    </div>
    {!view.writable && <p>Collaboration records are read-only.</p>}
    {section === 'Execution' && <>
      <section className="collab-group">
        <div className="org-section-heading"><h3>Schedule</h3>
          {leader(view) && <Button onClick={() => view.open({
            title: 'Save schedule', fields: [dateField('start', 'Start date (optional)', data.schedule.start_date), dateField('due', 'Due date (optional)', data.schedule.due_date)],
            run: async (form, signal) => {
              const body = scheduleInput(fieldValue(form, 'start') || null, fieldValue(form, 'due') || null)
              await view.collaboration.schedule(p, taskId, body, signal)
            },
          })}>Edit schedule</Button>}</div>
        <dl className="project-facts"><div><dt>Start date</dt><dd>{data.schedule.start_date ?? 'No start date'}</dd></div>
          <div><dt>Due date</dt><dd>{data.schedule.due_date ?? 'No deadline'}</dd></div></dl>
      </section>
      <Checklist {...loaded} />
    </>}
    {section === 'Relationships' && <Relationships {...loaded} />}
    {section === 'Discussion' && <Discussion {...loaded} />}
  </>
}
function blueprintFields(prefix: string, heading: string): Field[] {
  return [{ name: prefix + 'title', label: heading + ' title', type: 'text', max: 200 },
    note(prefix + 'description', heading + ' description (optional)', 5000),
    { name: prefix + 'priority', label: heading + ' priority', type: 'select', initial: 'medium', options },
    note(prefix + 'checklist', heading + ' checklist (one item per line)', 4820)]
}
function blueprintInput(data: FormData, prefix: string): TemplateTask {
  const checklist = fieldValue(data, prefix + 'checklist').split(/\r?\n/).map((item) => item.trim()).filter(Boolean)
  if (checklist.length > 20 || checklist.some((item) => item.length > 240)) throw new TypeError('Invalid template checklist')
  return { title: value(data, prefix + 'title'), description: fieldValue(data, prefix + 'description'),
    priority: choice(data.get(prefix + 'priority'), priorities), checklist }
}
function BlueprintContents({ task }: { task: TemplateTask }) {
  return <div className="collab-blueprint">
    <strong>{task.title}</strong><small>{task.priority} priority</small>
    {task.description && <p className="project-description">{task.description}</p>}
    {task.checklist.length > 0 && <ul>{task.checklist.map((item, index) => <li key={index}>{item}</li>)}</ul>}
  </div>
}
export function TemplateRegister({ view }: { view: Context }) {
  const [offset, setOffset] = useState(0)
  const [children, setChildren] = useState(0)
  const p = view.project.id
  const load = useCallback((signal: AbortSignal) => view.collaboration.templates(p, offset, signal), [view.collaboration, p, offset])
  const rows = useWorkspaceRead(load, view.version)
  const apply = (template: Template) => view.open({
    title: 'Create task from template', subject: template.name,
    description: 'Creates a new task and its blueprint subtasks and checklists. The selected assignee will own the new tasks.',
    fields: [{ name: 'assignee', label: 'Accountable assignee', type: 'select', options: assignees(view) },
      dateField('start', 'Start date (optional)')],
    run: async (form, signal) => {
      const task = await view.collaboration.applyTemplate(p, template.id, value(form, 'assignee'), fieldValue(form, 'start') || null, signal)
      signal.throwIfAborted()
      view.navigate(taskPath(p, task.id))
    },
  })
  return <section className="org-section collaboration">
    <h2>Task templates</h2>
    {leader(view) && <div className="inline collab-template-toolbar">
      <label className="field">Subtasks in new template<select value={children} onChange={(event) => setChildren(Number(event.target.value))}>
        {Array.from({ length: 9 }, (_, n) => <option key={n} value={n}>{n}</option>)}
      </select></label>
      <Button variant="primary" onClick={() => view.open({
        title: 'Create template',
        fields: [{ name: 'name', label: 'Template name', type: 'text', max: 160 }, ...blueprintFields('main_', 'Task'),
          { name: 'duration', label: 'Duration in days (optional)', type: 'number', min: 0, max: 365, optional: true },
          ...Array.from({ length: children }, (_, n) => blueprintFields(`child_${n}_`, `Subtask ${n + 1}`)).flat()],
        run: async (form, signal) => {
          const duration = fieldValue(form, 'duration')
          const body: Blueprint = { ...blueprintInput(form, 'main_'), name: value(form, 'name'),
            duration_days: duration ? Number(duration) : null,
            subtasks: Array.from({ length: children }, (_, n) => blueprintInput(form, `child_${n}_`)) }
          await view.collaboration.createTemplate(p, body, signal)
        },
      })}>Create template</Button>
    </div>}
    {rows.state === 'loading' && <Skeleton label="Loading templates" />}
    {rows.state === 'error' && <ReadError error={rows.error} retry={view.refresh} />}
    {rows.state === 'ready' && <>
      {rows.data.length ? <ul className="collab-templates">{rows.data.map((template) => <li key={template.id}>
        <details><summary>{template.name}</summary>
          <BlueprintContents task={template} />
          {template.duration_days !== null && <p>{template.duration_days} calendar days when a start date is supplied.</p>}
          {template.subtasks.length > 0 && <ol>{template.subtasks.map((child, n) => <li key={n}><BlueprintContents task={child} /></li>)}</ol>}
          {leader(view) && <div className="inline">
            <Button onClick={() => apply(template)}>Use template</Button>
            <Button variant="quiet" onClick={() => view.open({ title: 'Archive template', subject: template.name, dangerous: true,
              description: 'Existing tasks created from this template remain in the project.',
              run: async (_, signal) => { await view.collaboration.archiveTemplate(p, template.id, signal) },
            })}>Archive template</Button>
          </div>}
        </details>
      </li>)}</ul> : <p>No templates on this page.</p>}
      <Pagination count={rows.data.length} size={collaborationPageSize} offset={offset} change={setOffset} />
    </>}
  </section>
}

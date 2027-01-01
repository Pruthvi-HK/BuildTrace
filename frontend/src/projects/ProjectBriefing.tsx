import { useDeployment } from '../api/deployment-context'
import { useCallback, useState } from 'react'
import type { ReactNode } from 'react'
import { roleLabel } from '../api/contracts'
import type { Project } from '../api/contracts'
import { ReadError } from '../organizations/controls'
import { formatDate, useWorkspaceRead } from '../organizations/state'
import { Button, Skeleton } from '../ui/Primitives'
import { pageSize, statusLabel } from '../work/api'
import { briefingWork, canAccessReviewQueue } from './briefing'
import { TaskActivity } from '../work/WorkArea'
import type { ProjectApi, ProjectMember } from './api'
import { projectPath } from './routes'
import type { ProjectRoute } from './routes'
import './briefing.css'

export type ProjectLink = (path: ProjectRoute, label: string, current?: boolean) => ReactNode
type Context = { api: ProjectApi; project: Project; self: ProjectMember; members: ProjectMember[]; link: ProjectLink }
const taskPath = (project: string, task: string): ProjectRoute => `/projects/${project}/tasks/${task}`
const activityPath = (project: string, task: string): ProjectRoute => `/projects/${project}/activity/${task}`

function WorkBrief({ api, project, self, members, link }: Context) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => {
    return api.work.tasks(project.id, briefingWork(self.role, self.userId).query, 0, signal, 5)
  }, [api, project.id, self.role, self.userId])
  const read = useWorkspaceRead(load, revision)
  const { heading } = briefingWork(self.role, self.userId)
  return <section className="briefing-section">
    <div className="org-section-heading"><h3>{heading}</h3>{link(projectPath(project.id, 'tasks'), 'Open task register')}</div>
    {read.state === 'loading' && <Skeleton label="Loading work" />}
    {read.state === 'error' && <ReadError error={read.error} retry={() => setRevision((n) => n + 1)} />}
    {read.state === 'ready' && (read.data.items.length ? <>
      {read.data.total > read.data.items.length && <p className="org-meta">Showing up to five tasks. Open the register for more.</p>}
      <ul className="briefing-records">{read.data.items.map((task) => <li key={task.id}>
        <div>{link(taskPath(project.id, task.id), task.title)}<small>{members.find((m) => m.userId === task.assignee)?.email ?? 'Assignee unavailable'}</small></div>
        <div className="briefing-status"><strong>{statusLabel[task.status]}</strong>
          {task.due ? <time dateTime={task.due}>Due {task.due}</time> : <span>No deadline</span>}</div>
      </li>)}</ul>
    </> : <p>No tasks match this view.</p>)}
    {self.role === 'student' && <p className="org-meta">Open an assigned task to work with its collaboration and evidence records.</p>}
  </section>
}
function MilestoneBrief({ api, project, link }: Context) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.work.milestones(project.id, signal), [api, project.id])
  const read = useWorkspaceRead(load, revision)
  const rows = read.state === 'ready' ? read.data.filter((item) => !item.archived).slice(0, 5) : []
  return <>
    {read.state === 'loading' && <Skeleton label="Loading milestones" />}
    {read.state === 'error' && <ReadError error={read.error} retry={() => setRevision((n) => n + 1)} />}
    {read.state === 'ready' && (rows.length ? <ul className="briefing-records">{rows.map((item) => <li key={item.id}>
      {link(`/projects/${project.id}/milestones/${item.id}`, item.name)}
      <div className="briefing-status"><strong>{statusLabel[item.status]}</strong>
        {item.target && <time dateTime={item.target}>Target {item.target}</time>}</div>
    </li>)}</ul> : <p>No active milestones.</p>)}
  </>
}
function ReviewBrief({ api, project, members, link }: Context) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.evidence.queue(project.id, 0, signal, undefined, 3), [api, project.id])
  const read = useWorkspaceRead(load, revision)
  return <>
    {read.state === 'loading' && <Skeleton label="Loading pending reviews" />}
    {read.state === 'error' && <ReadError error={read.error} retry={() => setRevision((n) => n + 1)} />}
    {read.state === 'ready' && (read.data.items.length ? <ul className="briefing-records">{read.data.items.map((item) => <li key={item.id}>
      <div>{link(`/projects/${project.id}/submissions/${item.id}`, item.taskTitle)}
        <small>{members.find((m) => m.userId === item.submitter)?.email ?? item.submitter}</small></div>
      <time dateTime={item.created}>{formatDate(item.created)}</time>
    </li>)}</ul> : <p>No submissions are awaiting review.</p>)}
  </>
}
function BriefDisclosure({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return <details className="briefing-disclosure" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>{label}</summary>{open && children}
  </details>
}
export function ProjectOverview({ organizationName, ...ctx }: Context & { organizationName?: string }) {
  const { project, self, link, members } = ctx
  const leader = members.find((m) => m.role === 'leader')
  const milestone = <BriefDisclosure label="Active milestones">
    <p>{link(projectPath(project.id, 'milestones'), 'Open milestone register')}</p><MilestoneBrief {...ctx} />
  </BriefDisclosure>
  const evidence = useDeployment()?.evidence ?? true
  const review = evidence && canAccessReviewQueue(self.role) && <BriefDisclosure label="Oldest pending reviews">
    <p>{link(projectPath(project.id, 'review-queue'), 'Open review queue')}</p><ReviewBrief {...ctx} />
  </BriefDisclosure>
  return <>
    {project.description && <p className="project-description briefing-description">{project.description}</p>}
    <section className="org-section project-briefing">
      <h2>Work briefing</h2>
      {self.role === 'faculty_mentor' && review}
      <WorkBrief {...ctx} />
      {milestone}
      {self.role !== 'faculty_mentor' && review}
    </section>
    <section className="org-section">
      <div className="org-section-heading"><h2>Project record</h2>{link(projectPath(project.id, 'activity'), 'Browse task activity')}</div>
      <dl className="project-facts">
        <div><dt>Ownership</dt><dd>{organizationName ?? 'Independent'}</dd></div>
        <div><dt>{roleLabel(project.type, 'leader')}</dt><dd>{leader?.email ?? 'No eligible leader is visible'}</dd></div>
        <div><dt>Created</dt><dd><time dateTime={project.createdAt}>{formatDate(project.createdAt)}</time></dd></div>
        {project.archivedAt && <div><dt>Archived</dt><dd><time dateTime={project.archivedAt}>{formatDate(project.archivedAt)}</time></dd></div>}
      </dl>
      <div className="inline briefing-links">{link(projectPath(project.id, 'members'), 'Project members')}
        {link(projectPath(project.id, 'history'), 'Membership history')}
        {self.role === 'leader' && link(projectPath(project.id, 'settings'), 'Project settings')}</div>
    </section>
  </>
}
export function ProjectActivity({ resource, ...ctx }: Context & { resource?: string }) {
  const [revision, setRevision] = useState(0)
  const { api, project, link, members } = ctx
  return <>
    <section className="org-section">
      <h2>Task activity</h2>
      <p>View recorded changes for one task at a time. {link(projectPath(project.id, 'history'), 'Membership history')} is available separately.</p>
      {resource ? <div className="inline briefing-links">
        {link(projectPath(project.id, 'activity'), 'Choose another task')}
        <Button onClick={() => setRevision((n) => n + 1)}>Refresh activity</Button>
      </div> : <ActivityTaskPicker {...ctx} />}
    </section>
    {resource && <TaskActivity api={api.work} projectId={project.id} taskId={resource} members={members} version={revision}
      related={<AssociatedTask api={api} projectId={project.id} taskId={resource} version={revision} link={link} />}
      refresh={() => setRevision((n) => n + 1)} />}
  </>
}
function AssociatedTask({ api, projectId, taskId, version, link }: {
  api: ProjectApi; projectId: string; taskId: string; version: number; link: ProjectLink
}) {
  const load = useCallback((signal: AbortSignal) => api.work.task(projectId, taskId, signal), [api, projectId, taskId])
  const task = useWorkspaceRead(load, version)
  if (task.state === 'loading') return <p role="status">Loading associated task…</p>
  if (task.state === 'error') return <p>The associated task is unavailable.</p>
  return <p className="inline briefing-links"><strong>{task.data.title}</strong>{link(taskPath(projectId, taskId), 'Open associated task')}</p>
}
function ActivityTaskPicker({ api, project, link }: Context) {
  const [offset, setOffset] = useState(0)
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.work.tasks(project.id, {}, offset, signal), [api, project.id, offset])
  const read = useWorkspaceRead(load, revision)
  if (read.state === 'loading') return <Skeleton label="Loading task choices" />
  if (read.state === 'error') return <ReadError error={read.error} retry={() => setRevision((n) => n + 1)} />
  return <>
    {read.data.items.length ? <ul className="briefing-records">{read.data.items.map((task) => <li key={task.id}>
      {link(activityPath(project.id, task.id), task.title)}<strong>{statusLabel[task.status]}</strong>
    </li>)}</ul> : <p>No tasks on this page.</p>}
    {(offset > 0 || read.data.total > pageSize) && <nav aria-label="Task choices pages" className="inline briefing-links">
      <Button disabled={!offset} onClick={() => setOffset(Math.max(0, offset - pageSize))}>Previous</Button>
      <Button disabled={offset + pageSize >= read.data.total} onClick={() => setOffset(offset + pageSize)}>Next</Button>
    </nav>}
  </>
}

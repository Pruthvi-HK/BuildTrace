import { useDeployment } from '../api/deployment-context'

import { useCallback, useState } from 'react'
import type { Route } from '../account/routes'
import type { ReactNode } from 'react'
import { ApiError } from '../api/client'
import { roleLabel } from '../api/contracts'
import { ReadError } from '../organizations/controls'
import { organizationPath } from '../organizations/routes'
import { roleName, useWorkspaceRead } from '../organizations/state'
import { projectListPath, projectPath } from '../projects/routes'
import { Skeleton } from '../ui/Primitives'
import type { ReportingApi, Work } from './api'
import type { DashboardRoute } from './routes'
import './dashboard.css'

type Link = (href: Route, label: string) => ReactNode
const labels = { todo: 'To do', in_progress: 'In progress', blocked: 'Blocked', completed: 'Completed' }
const decisions = { approved: 'Approved', changes_requested: 'Changes requested', rejected: 'Rejected' }
const dateLabel = (date: string) => new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(date))

function Facts({ values }: { values: [string, number][] }) {
  return <dl className="dash-facts">{values.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd>{value.toLocaleString()}</dd></div>)}</dl>
}

function ReviewList({ items, feedback, link }: { items: Work['pending']; feedback?: boolean; link: Link }) {
  if (!items.length) return <p className="org-meta">{feedback ? 'No recorded feedback.' : 'No reviews awaiting your decision.'}</p>
  return <ul className="dash-register">{items.map((row) => <li key={row.id}>
    {link(`/projects/${row.project}/submissions/${row.id}`, row.title)}
    <span>{row.decision ? decisions[row.decision] : 'Awaiting review'}</span>
  </li>)}</ul>
}

function WorkPanels({ work, link, assigned, archived }: { work: Work; link: Link; assigned: boolean; archived: boolean }) {
  const evidence = useDeployment()?.evidence ?? true
  return <div className="dash-grid">
    <div>
      <section className="dash-section" aria-labelledby="dash-attention">
        <h2 id="dash-attention">Needs attention</h2>
        {work.attention.length ? <ul className="dash-register">{work.attention.map((task) =>
          <li key={task.id}>
            {link(`/projects/${task.project}/tasks/${task.id}`, task.title)}
            <span>{[
              task.due && task.due < work.asOf ? 'Overdue' : null,
              task.status === 'blocked' ? 'Blocked' : null,
              task.prerequisites ? 'Incomplete prerequisites' : null,
              task.due ? dateLabel(task.due) : null,
            ].filter(Boolean).join(' · ')}</span>
          </li>)}</ul> : <p className="org-meta">{archived ? 'Deadline attention ends when the project is archived.' : 'No overdue, blocked or upcoming work in this scope.'}</p>}
      </section>
      {work.pendingCount !== null && !archived && <section className="dash-section" aria-labelledby="dash-reviews">
        <h2 id="dash-reviews">Pending reviews <span className="dash-inline-count">{work.pendingCount}</span></h2>
        <ReviewList items={work.pending} link={link} />
      </section>}
      {evidence && <section className="dash-section" aria-labelledby="dash-feedback">
        <h2 id="dash-feedback">Feedback on my submissions</h2>
        <ReviewList items={work.feedback} feedback link={link} />
      </section>}
    </div>
    <section className="dash-section" aria-labelledby="dash-status">
      <h2 id="dash-status">{assigned ? 'Assigned task status' : 'Task status'}</h2>
      <p className="dash-completion">{work.total ? <><strong>{work.completed.toLocaleString()}</strong> of {work.total.toLocaleString()} completed</> : 'No tasks in this scope.'}</p>
      {work.total > 0 && <div className="dash-bar" aria-hidden="true">{work.status.map(({ status, count }) =>
        <span key={status} className={`dash-bar-${status}`} style={{ flexGrow: count }} />)}</div>}
      <Facts values={work.status.map(({ status, count }): [string, number] => [labels[status], count])} />
      {!archived && <><h3>Active work</h3><Facts values={[
        ['Open tasks', work.active], ['Overdue', work.overdue], ['Due today or next 6 days', work.upcoming],
      ]} /></>}
    </section>
  </div>
}

export function DashboardArea({ path, api, link }: { path: DashboardRoute; api: ReportingApi; link: Link }) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.get(path, signal), [api, path])
  const result = useWorkspaceRead(load, revision)
  if (result.state === 'loading') return <><h1>Dashboard</h1><Skeleton label="Loading reporting data" /></>
  if (result.state === 'error' && path === '/dashboard' &&
      result.error instanceof ApiError && result.error.kind === 'conflict') {
    return <><h1>Personal totals unavailable</h1>
      <p role="status">This dashboard can summarize up to 100 candidate projects. Open the project register to view reporting for an individual project.</p>
      {link('/projects', 'Open project register')}
    </>
  }
  if (result.state === 'error') return <><h1>Dashboard unavailable</h1><ReadError error={result.error} retry={() => setRevision(revision + 1)} /></>
  const data = result.data
  if (data.scope === 'organization') return <article className="dashboard">
    <header className="dash-heading"><div><p>Organization reporting</p><h1>{data.name}</h1>
      <p>{roleName[data.role]} · <strong className="capitalize">{data.state}</strong></p></div>
      <nav className="dash-links" aria-label="Organization report actions">{link(organizationPath(data.id), 'Organization overview')}
        {link(`/reports/organization/${data.id}`, 'Organization report')}</nav></header>
    <div className="dash-grid dash-organization-grid">
      <section className="dash-section" aria-labelledby="dash-members"><h2 id="dash-members">Membership</h2>
        <Facts values={[[ 'Active members', data.active ], [ 'Suspended members', data.suspended ]]} />
        {link(organizationPath(data.id, 'members'), 'Open membership register')}
      </section>
      <section className="dash-section" aria-labelledby="dash-divisions"><h2 id="dash-divisions">Departments and teams</h2>
        <Facts values={[[ 'Active departments', data.departments ], [ 'Active teams', data.teams ]]} />
        <nav aria-label="Organization divisions" className="dash-links">{link(organizationPath(data.id, 'departments'), 'Departments')}{link(organizationPath(data.id, 'teams'), 'Teams')}</nav>
      </section>
    </div>
    <section className="dash-section"><h2>Projects I can access</h2>
      {data.state === 'suspended' ? <p className="org-meta">Project access is unavailable while this organization is suspended.</p> :
        link(projectListPath(data.id), 'Open authorized project register')}
    </section>
  </article>
  const project = data.scope === 'project'
  return <article className="dashboard">
    <header className="dash-heading"><div>
      <p>{project ? 'Project reporting' : 'All authorized workspaces'}</p>
      <h1>{project ? data.name : 'My work'}</h1>
      <p>{project ? <>{roleLabel(data.projectType, data.role)} · <strong>{data.archived ? 'Archived' : 'Active'}</strong></> :
        `${data.projects.toLocaleString()} accessible ${data.projects === 1 ? 'project' : 'projects'}`} · {dateLabel(data.asOf)} UTC</p>
    </div><nav className="dash-links" aria-label="Report actions">{link(project ? projectPath(data.id) : '/projects', project ? 'Project overview' : 'Project register')}
      {link(project ? `/reports/${data.id}` : '/reports/personal', project ? 'Project reports' : 'Personal report')}</nav></header>
    <WorkPanels work={data} link={link} assigned={!project || data.role === 'student'} archived={project && data.archived} />
    {project && data.milestoneCount !== null && <section className="dash-section"><h2>Milestones <span className="dash-inline-count">{data.milestoneCount}</span></h2>
      {data.milestones.length ? <ul className="dash-register">{data.milestones.map((row) => <li key={row.id}>
        {link(`/projects/${data.id}/milestones/${row.id}`, row.name)}
        <span>{row.status === 'planned' ? 'Planned' : labels[row.status]} · {row.total ? `${row.completed} of ${row.total} tasks completed` : 'No tasks'}{row.due && ` · ${dateLabel(row.due)}`}</span>
      </li>)}</ul> : <p className="org-meta">No unarchived milestones.</p>}
      {link(projectPath(data.id, 'milestones'), 'Open milestone register')}
    </section>}
  </article>
}

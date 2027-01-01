import { useDeployment } from '../api/deployment-context'
import type { ApiClient } from '../api/client'
import type { ReportRoute } from '../reports/api'
import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { AccountForm } from '../account/AccountForm'
import type { Field } from '../account/AccountForm'
import { ApiError } from '../api/client'
import { roleLabel } from '../api/contracts'
import type { Organization, Project } from '../api/contracts'
import { OperationDialog, ReadError, RecordCell, Register } from '../organizations/controls'
import type { Operation } from '../organizations/controls'
import type { OrganizationApi } from '../organizations/api'
import { fieldValue, formatDate, nameField, nameValue, useWorkspaceRead, workspaceMessage } from '../organizations/state'
import { Button, Skeleton } from '../ui/Primitives'
import { projectsInScope } from './api'
import type { MemberRole, ProjectApi, ProjectMember } from './api'
import { projectListPath, projectPath, projectSections } from './routes'
import type { ProjectRoute, ProjectSection } from './routes'
import './projects.css'
import { WorkArea } from '../work/WorkArea'
import { ReviewQueue, SubmissionDetail } from '../evidence/EvidenceArea'
import { ProjectActivity, ProjectOverview } from './ProjectBriefing'
import { canAccessReviewQueue } from './briefing'

type Link = (path: ProjectRoute | import('../dashboards/routes').DashboardRoute | ReportRoute, label: string, current?: boolean) => ReactNode
const DevelopmentArea = lazy(() => import('../github/GithubArea').then(({ DevelopmentArea }) => ({ default: DevelopmentArea })))
const sections: Record<ProjectSection, string> = { overview: 'Overview', development: 'Development', milestones: 'Milestones', tasks: 'Tasks', templates: 'Task templates',
  'review-queue': 'Review queue', activity: 'Activity', submissions: 'Evidence', members: 'Members', history: 'Membership history', settings: 'Settings' }
const descriptionField: Field = { name: 'description', label: 'Description (optional)', type: 'textarea', max: 5000 }
const roleField = (project: Project, initial?: MemberRole): Field => ({
  name: 'role', label: 'Project role', type: 'select', initial,
  options: (['student', 'faculty_mentor'] as const).map((value) => ({ value, label: roleLabel(project.type, value) })),
})
function chosenRole(data: FormData): MemberRole {
  const role = fieldValue(data, 'role')
  if (role !== 'student' && role !== 'faculty_mentor') throw new TypeError('Invalid role')
  return role
}
function fields(project?: Project) {
  return [nameField('Project name', 160, project?.name), { ...descriptionField, initial: project?.description }]
}
function input(data: FormData) {
  return { name: nameValue(data), description: String(data.get('description') ?? '') }
}

function ProjectRegister({ api, scope, organizations, link }: {
  api: ProjectApi; scope?: string | null; organizations: Organization[]; link: Link
}) {
  const [revision, setRevision] = useState(0)
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('all')
  const load = useCallback((signal: AbortSignal) => api.list(signal), [api])
  const records = useWorkspaceRead(load, revision)
  const org = organizations.find((row) => row.id === scope)
  const reload = () => setRevision((value) => value + 1)
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible') setRevision((value) => value + 1) }
    document.addEventListener('visibilitychange', refresh)
    return () => document.removeEventListener('visibilitychange', refresh)
  }, [])
  const scoped = records.state === 'ready' ? projectsInScope(records.data, scope) : []
  const query = search.trim().toLowerCase()
  const rows = scoped.filter((row) => (status === 'all' || (status === 'archived') === Boolean(row.archivedAt)) &&
    (row.name + ' ' + row.description).toLowerCase().includes(query))
  const portfolio = useDeployment()?.portfolio
  const canCreate = !portfolio && (scope == null || (org?.state === 'active' && (org.role === 'owner' || org.role === 'admin')))
  return <>
    <header className="org-heading"><h1>Projects</h1><p className="org-meta">{scope === null ? 'Independent workspace' : org?.name ?? 'Authorized projects'}</p></header>
    <section className="org-section">
      <div className="org-section-heading"><div className="org-links">{scope !== undefined && link('/projects', 'All projects')}{scope !== null && link('/projects/independent', 'Independent projects')}</div>
        {canCreate && <span className="project-create-action">{link(scope ? `/projects/new/${scope}` : '/projects/new', 'Create project')}</span>}</div>
      {org?.state === 'suspended' && <p className="org-notice">This organization is suspended. Its projects are unavailable.</p>}
      {org?.state === 'archived' && <p className="org-notice">This organization is archived. Authorized project records are read-only.</p>}
      {records.state === 'loading' && <Skeleton label="Loading projects" />}
      {records.state === 'error' && <ReadError error={records.error} retry={reload} />}
      {records.state === 'ready' && <>
        {scoped.length > 0 && <div className="org-filter">
          <label className="field">Find a project<input type="search" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
          <label className="field">Status<select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="all">All statuses</option><option value="active">Active</option><option value="archived">Archived</option>
          </select></label>
        </div>}
        {rows.length ? <Register label="Authorized projects" headings={['Project', 'Ownership', 'Created', 'Status']}>
          {rows.map((row) => <tr role="row" key={row.id}>
            <th role="rowheader" scope="row">{link(projectPath(row.id), row.name)}<span className="project-kind capitalize">{row.type}</span></th>
            <RecordCell label="Ownership">{row.organizationId ? organizations.find((item) => item.id === row.organizationId)?.name ?? 'Organization-owned' : 'Independent'}</RecordCell>
            <RecordCell label="Created"><time dateTime={row.createdAt}>{formatDate(row.createdAt)}</time></RecordCell>
            <RecordCell label="Status">{row.archivedAt ? 'Archived' : 'Active'}</RecordCell>
          </tr>)}
        </Register> : <p>{scoped.length ? 'No projects match these filters.' : 'No projects are available in this workspace.'}</p>}
        <div><Button onClick={reload}>Refresh projects</Button></div>
      </>}
    </section>
  </>
}

function ProjectCreation({ api, organizationApi, organizations, scope, navigate, link }: {
  api: ProjectApi; organizationApi: OrganizationApi; organizations: Organization[]; scope?: string;
  navigate: (path: ProjectRoute) => void; link: Link
}) {
  const [owner, setOwner] = useState(scope ?? '')
  const [department, setDepartment] = useState('')
  const load = useCallback(async (signal: AbortSignal) => {
    if (!owner) return { departments: [], teams: [] }
    const [departments, teams] = await Promise.all([
      organizationApi.divisions(owner, 'departments', signal), organizationApi.divisions(owner, 'teams', signal),
    ])
    return { departments, teams }
  }, [organizationApi, owner])
  const divisions = useWorkspaceRead(load, 0)
  const departments = divisions.state === 'ready' ? divisions.data.departments.filter((item) => item.state === 'active') : []
  const teams = divisions.state === 'ready' ? divisions.data.teams.filter((item) =>
    item.state === 'active' && (!department || !item.departmentId || item.departmentId === department)) : []
  const divisionFields: Field[] = departments.length || teams.length ? [{
    name: 'department', label: 'Department (optional)', type: 'select', selected: department, onSelect: setDepartment,
    options: [{ value: '', label: 'No department' }, ...departments.map((item) => ({ value: item.id, label: item.name }))],
  }, {
    name: 'team', label: 'Team (optional)', type: 'select', initial: '',
    options: [{ value: '', label: 'No team' }, ...teams.map((item) => ({ value: item.id, label: item.name }))],
  }] : []
  const options = organizations.filter((org) => org.state === 'active' && (org.role === 'owner' || org.role === 'admin'))
  const allowed = !scope || options.some((org) => org.id === scope)
  return <><header className="org-heading"><h1>Create project</h1>{link('/projects', 'Back to projects')}</header>
    <section className="org-section org-form">
      <p>Ownership determines where the project belongs. Project type determines the role names used inside it. Organization projects require an eligible, verified account.</p>
      {owner && divisions.state === 'loading' && <p role="status">Checking available departments and teams…</p>}
      {owner && divisions.state === 'error' && <p role="status">Departments and teams could not be loaded. You can create the project without a division.</p>}
      {allowed ? <AccountForm fields={[...fields(),
        { name: 'ownership', label: 'Ownership', type: 'select', selected: owner,
          onSelect: (value) => { setOwner(value); setDepartment('') },
          options: [{ value: '', label: 'Independent' }, ...options.map((org) => ({ value: org.id, label: org.name }))] },
        { name: 'type', label: 'Project type', type: 'select',
          options: [{ value: 'academic', label: 'Academic' }, { value: 'corporate', label: 'Corporate' }] },
        ...divisionFields,
      ]} action="Create project" formatError={workspaceMessage} run={async (data, signal) => {
        const ownership = fieldValue(data, 'ownership')
        const type = fieldValue(data, 'type')
        if ((type !== 'academic' && type !== 'corporate') || (ownership && !options.some((org) => org.id === ownership))) throw new TypeError('Invalid project options')
        const team = fieldValue(data, 'team')
        if ((department && !departments.some((item) => item.id === department)) ||
            (team && !teams.some((item) => item.id === team))) throw new TypeError('Invalid project division')
        const row = await api.create({ ...input(data), organization_id: ownership || null, project_type: type,
          department_id: department || null, team_id: team || null }, signal)
        signal.throwIfAborted()
        navigate(projectPath(row.id))
      }} /> : <p role="status">Organization project creation is unavailable in this workspace.</p>}
    </section>
  </>
}

function MembershipTrail({ api, project, members, revision }: {
  api: ProjectApi; project: Project; members: ProjectMember[]; revision: number
}) {
  const [retry, setRetry] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.history(project.id, signal), [api, project.id])
  const result = useWorkspaceRead(load, revision + retry)
  if (result.state === 'loading') return <Skeleton label="Loading membership history" />
  if (result.state === 'error') return <ReadError error={result.error} retry={() => setRetry(retry + 1)} />
  return <section className="org-section project-trace">
    <h2>Membership history</h2>
    <p>Each entry is a recorded role period. An open period does not on its own establish current access.</p>
    {result.data.length ? <ol>{result.data.map((entry) => <li key={entry.id}>
      <strong>{roleLabel(project.type, entry.role)}</strong>
      <span className="project-account-id">{members.find((member) => member.userId === entry.userId)?.email ?? entry.userId}</span>
      <span>Joined <time dateTime={entry.joined}>{formatDate(entry.joined)}</time></span>
      <span>{entry.left ? <>Ended <time dateTime={entry.left}>{formatDate(entry.left)}</time></> : 'No end date recorded'}</span>
    </li>)}</ol> : <p>No membership episodes are recorded.</p>}
  </section>
}

function ProjectMembers({ project, members, writable, leader, api, open }: {
  project: Project; members: ProjectMember[]; writable: boolean; leader: ProjectMember | undefined;
  api: ProjectApi; open: (operation: Operation) => void
}) {
  const [query, setQuery] = useState('')
  const needle = query.trim().toLowerCase()
  const shown = members.filter((member) => [member.email, member.userId, roleLabel(project.type, member.role)]
    .some((value) => value.toLowerCase().includes(needle)))
  return <section className="org-section">
    <div className="org-section-heading"><h2>Project members</h2>{writable && <Button variant="primary" onClick={() => open({
      title: 'Add project member',
      description: project.organizationId
        ? 'Enter the ID of an eligible current organization member to grant project access. Members can find their ID in Account settings.'
        : 'Enter the ID of an eligible registered user. They can find their ID in Account settings.',
      fields: [{ name: 'account', label: 'Account ID', type: 'text', max: 36,
        pattern: '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}' }, roleField(project)],
      run: async (data, signal) => { await api.add(project.id, fieldValue(data, 'account'), chosenRole(data), signal) },
    })}>Add project member</Button>}</div>
    {members.length > 0 && <label className="field org-search">Filter by email, account ID, or role<input type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>}
    {shown.length ? <Register label="Active eligible project members" headings={['Member', 'Role', 'Joined', 'Actions']}>
      {shown.map((member) => <tr role="row" key={member.id}>
        <th role="rowheader" scope="row">{member.email}<span className="project-kind">{member.userId}</span></th>
        <RecordCell label="Role">{roleLabel(project.type, member.role)}</RecordCell>
        <RecordCell label="Joined"><time dateTime={member.joined}>{formatDate(member.joined)}</time></RecordCell>
        <RecordCell label="Actions">{writable && member.role !== 'leader' ? <details className="org-actions"><summary>Manage</summary>
          <Button variant="quiet" onClick={() => open({
            title: 'Change project role', subject: member.email, fields: [roleField(project, member.role === 'leader' ? undefined : member.role)],
            run: async (data, signal) => { await api.change(project.id, member.userId, chosenRole(data), signal) },
          })}>Change role</Button>
          <Button variant="quiet" onClick={() => open({
            title: 'Remove project member', subject: member.email, dangerous: true,
            description: 'The member loses project access. Existing project records remain. Reassign any tasks first.',
            run: async (_, signal) => { await api.remove(project.id, member.userId, signal) },
          })}>Remove member</Button>
          {member.role === 'student' && leader && <Button variant="quiet" onClick={() => open({
            title: 'Transfer project leadership', subject: member.email, dangerous: true,
            description: `${member.email} becomes ${roleLabel(project.type, 'leader')}. ${leader.email} becomes ${roleLabel(project.type, 'student')}. Task assignments stay in place.`,
            run: async (_, signal) => { await api.transfer(project.id, member.userId, signal) },
          })}>Transfer leadership</Button>}
        </details> : 'No changes available'}</RecordCell>
      </tr>)}
    </Register> : <p>{query ? 'No members match this filter.' : 'No eligible active members are available.'}</p>}
  </section>
}

function ProjectDetail({ github, api, accountId, id, section, resource, link, navigate }: {
  github: ApiClient; api: ProjectApi; accountId: string; id: string; section: ProjectSection; resource?: string; link: Link;
  navigate: (path: ProjectRoute) => void
}) {
  const [revision, setRevision] = useState(0)
  const [operation, setOperation] = useState<Operation>()
  const [notice, setNotice] = useState('')
  const load = useCallback(async (signal: AbortSignal) => {
    const project = await api.detail(id, signal)
    const [members, organization] = await Promise.all([
      api.members(id, signal),
      project.organizationId ? api.organization(project.organizationId, signal) : Promise.resolve(null),
    ])
    return { project, members, organization }
  }, [api, id])
  const read = useWorkspaceRead(load, revision)
  const reload = () => setRevision((value) => value + 1)
  useEffect(() => {
    const refresh = () => {
      if (document.documentElement.dataset.githubAuthorization !== 'active' && document.visibilityState === 'visible' && !operation && !document.querySelector('dialog[open]')) setRevision((value) => value + 1)
    }
    document.addEventListener('visibilitychange', refresh)
    return () => document.removeEventListener('visibilitychange', refresh)
  }, [operation])
  const deployment = useDeployment()
  const evidence = deployment?.evidence ?? true
  const development = deployment?.github ?? true
  const self = read.state === 'ready' ? read.data.members.find((row) =>
    row.id === read.data.project.membershipId && row.userId === accountId) : undefined
  if (read.state === 'loading') return <><h1>Project</h1><Skeleton label="Checking project access" /></>
  if (read.state !== 'ready' || !self || read.data.organization?.state === 'suspended') return <section className="org-section">
    <h1>Project unavailable</h1><p>This project is unavailable or you no longer have access.</p>
    {read.state === 'error' && read.error instanceof ApiError && read.error.status !== 404 && read.error.status !== 403 &&
      <ReadError error={read.error} retry={reload} />}
    {link('/projects', 'Back to projects')}
  </section>
  const { project, members, organization } = read.data
  const workWritable = !deployment?.portfolio && !project.archivedAt && (!organization || organization.state === 'active')
  const writable = workWritable && self.role === 'leader'
  const leader = members.find((row) => row.role === 'leader')
  const open = (action: Operation) => setOperation({ ...action, run: async (data, signal) => {
    try {
      await action.run(data, signal)
      signal.throwIfAborted()
      setNotice('Project records updated.')
    } catch (error) {
      if (signal.aborted || !(error instanceof ApiError) || ![403, 404].includes(error.status ?? 0)) throw error
      setNotice(workspaceMessage(error))
    }
    setOperation(undefined)
    reload()
  } })
  return <>
    <header className="org-heading">
      {link(projectListPath(project.organizationId), organization?.name ?? 'Independent projects')}
      <h1>{project.name}</h1>
      {link(`/dashboard/projects/${project.id}`, 'Project dashboard')}
      {link(`/reports/${project.id}`, 'Project reports')}
      <div className="org-meta"><span className="capitalize">{project.type}</span>
        <span>{roleLabel(project.type, self.role)}</span><strong>{project.archivedAt ? 'Archived' : 'Active'}</strong></div>
    </header>
    <nav className="org-sections" aria-label="Project sections">{projectSections.filter((page) => page !== 'submissions' &&
      (page !== 'templates' || self.role === 'leader') && (page !== 'review-queue' || evidence && canAccessReviewQueue(self.role)) &&
      (page !== 'development' || development)).map((page) =>
      <span key={page}>{link(projectPath(project.id, page), sections[page], section === page)}</span>)}</nav>
    {notice && <p className="org-notice" role="status">{notice}</p>}
    {(project.archivedAt || organization?.state === 'archived') && <p className="org-notice">Archived records are read-only.</p>}
    {section === 'development' && development && <Suspense fallback={<Skeleton label="Loading development workspace" />}>
      <DevelopmentArea key={project.id + ':' + self.id} api={github} project={project.id} leader={self.role === 'leader'} writable={writable} />
    </Suspense>}
    {section === 'overview' && <ProjectOverview api={api} project={project} members={members} self={self} link={link} organizationName={organization?.name} />}
    {section === 'activity' && <ProjectActivity api={api} project={project} members={members} self={self} link={link} resource={resource} />}
    {section === 'members' && <ProjectMembers project={project} api={api} writable={writable} leader={leader} members={members} open={open} />}
    {section === 'history' && <MembershipTrail api={api} project={project} members={members} revision={revision} />}
    {(section === 'tasks' || section === 'milestones' || section === 'templates') && <WorkArea
      github={github} api={api.work} collaboration={api.collaboration} evidence={api.evidence} project={project} members={members} self={self} writable={workWritable}
      section={section} resource={resource} link={link} navigate={navigate} />}
    {section === 'review-queue' && evidence && (self.role === 'student' ? <p>Review queue unavailable for your project role.</p> :
      <ReviewQueue ctx={{ api: api.evidence, projectId: project.id, self, members, link, navigate,
        writable: workWritable }} taskId={resource} />)}
    {section === 'submissions' && evidence && resource && <SubmissionDetail submissionId={resource}
      ctx={{ api: api.evidence, taskApi: api.work.task, projectId: project.id, self, members, link, navigate,
        writable: workWritable }} />}
    {(!evidence && (section === 'review-queue' || section === 'submissions') || !development && section === 'development') &&
      <p className="org-notice">This section is unavailable in the restricted demonstration.</p>}
    {section === 'settings' && <section className="org-section">
      <h2>Project settings</h2>
      <dl className="project-facts">
        <div><dt>Project type</dt><dd className="capitalize">{project.type}</dd></div>
        <div><dt>Ownership</dt><dd>{organization?.name ?? 'Independent'}</dd></div>
        <div><dt>Lifecycle</dt><dd>{project.archivedAt ? 'Archived' : 'Active'}</dd></div>
      </dl>
      <div className="inline briefing-links">{link(projectPath(id, 'members'), writable ? 'Manage members and transfer leadership' : 'View project members')}
        {link(projectPath(id, 'history'), 'Membership history')}</div>
      {writable ? <div className="inline">
        <Button onClick={() => open({
          title: 'Save project details', fields: fields(project),
          run: async (data, signal) => { await api.edit(project.id, input(data), signal) },
        })}>Edit details</Button>
        <Button variant="danger" onClick={() => open({
          title: 'Archive project', subject: project.name, dangerous: true,
          description: 'Archival makes the project read-only for authorized viewers. Historical records remain accessible according to current access rules.',
          run: async (_, signal) => { await api.archive(project.id, signal) },
        })}>Archive project</Button>
      </div> : <p>Project settings are read-only for your current access.</p>}
    </section>}
    {operation && <OperationDialog operation={operation} close={() => setOperation(undefined)} />}
  </>
}

export function ProjectArea({ path, github, api, organizationApi, accountId, organizations, directoryState, link, navigate }: {
  path: ProjectRoute; github: ApiClient; api: ProjectApi; organizationApi: OrganizationApi; accountId: string; organizations: Organization[];
  directoryState: 'loading' | 'ready' | 'error'; link: Link; navigate: (path: ProjectRoute) => void
}) {
  const portfolio = useDeployment()?.portfolio
  const [, , key, page, resource] = path.split('/')
  if (key === 'new') {
    if (portfolio) return <p>Project creation is unavailable in the read-only demo.</p>
    if (page && directoryState === 'loading') return <Skeleton label="Checking workspace access" />
    return <ProjectCreation api={api} organizationApi={organizationApi} organizations={organizations} scope={page} link={link} navigate={navigate} />
  }
  const section = projectSections.find((item) => item === page)
  if (section) return <ProjectDetail github={github} api={api} id={key} section={section} resource={resource} accountId={accountId} link={link} navigate={navigate} />
  return <ProjectRegister api={api} scope={key === 'independent' ? null : key === 'organization' ? page : undefined}
    organizations={organizations} link={link} />
}

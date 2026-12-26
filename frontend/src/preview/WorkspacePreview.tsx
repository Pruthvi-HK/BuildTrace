import { useState } from 'react'
import { roleLabel } from '../api/contracts'
import { Badge, Button, Dialog, SearchInput, SelectField, Skeleton, StatePanel } from '../ui/Primitives'
import { Shell } from '../ui/Shell'
import { projectRecords, projects, workspaces } from './projects'
import type { PreviewProject } from './projects'

type ProjectFilter = 'all' | 'active' | 'archived'
const filters: { key: ProjectFilter; label: string }[] = [
  { key: 'all', label: 'All projects' }, { key: 'active', label: 'Active' }, { key: 'archived', label: 'Archived' },
]
const formatDate = new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' })
const extendedInventory = Array.from({ length: 16 }, (_, index) =>
  projects.map((project) => ({
    ...project,
    id: `${project.id}-${index + 1}`,
    name: `${project.name}: Accessibility and operational readiness review, cohort ${index + 1}`,
  })),
).flat()
function ProjectTable({ rows, select }: { rows: PreviewProject[]; select: (project: PreviewProject) => void }) {
  return <table className="project-table" role="table">
    <caption className="sr-only">Projects in the current workspace</caption>
    <thead role="rowgroup"><tr role="row"><th scope="col">Project</th><th scope="col">Workspace</th>
      <th scope="col">Latest record</th><th scope="col">Status</th></tr></thead>
    <tbody role="rowgroup">{rows.map((project) => {
      const record = projectRecords[project.id]?.[0]
      return <tr key={project.id} role="row">
        <th scope="row" role="rowheader">
          <button type="button" className="project-link" onClick={() => select(project)}>
            <strong>{project.name}</strong>
            <small className="capitalize">{project.type}</small>
          </button>
        </th>
        <td role="cell" className="project-scope">{project.workspace}</td>
        <td role="cell" className="latest-record">{record ? <div className="record-summary">
          <strong>{record.action}</strong>
          <span>{record.subject}</span>
          <time dateTime={record.date}>{formatDate.format(new Date(record.date))}</time>
        </div> : 'No activity recorded'}</td>
        <td role="cell"><Badge tone={project.archived ? 'neutral' : 'active'}>{project.archived ? 'Archived' : 'Active'}</Badge></td>
      </tr>
    })}</tbody>
  </table>
}

function ProjectTrace({ project }: { project: PreviewProject }) {
  const records = projectRecords[project.id]
  return <section className="project-trace">
    <h3>Recorded activity</h3>
    {records?.length ? <ol>{records.map((record) => <li key={record.date + record.action}>
      <time dateTime={record.date}>{formatDate.format(new Date(record.date))}</time>
      <strong>{record.action}</strong>
      <span>{record.subject}</span>
      <span>{record.actor}</span>
    </li>)}</ol> : <p>No activity has been recorded for this project.</p>}
  </section>
}

function Showcase() {
  const [dialog, setDialog] = useState(false)
  const [saved, setSaved] = useState(false)
  return <>
    <div className="page-heading"><h1>Design system</h1><p>Controls and feedback used in the workspace.</p></div>
    <div className="showcase">
      <section className="showcase-panel">
        <h2>Controls</h2>
        <div className="inline"><Button variant="primary" icon="check" onClick={() => setSaved(true)}>Save preview</Button>
          <Button onClick={() => setDialog(true)}>Open confirmation</Button></div>
        <p role="status" className="feedback">{saved ? 'Preview saved for this visit.' : ''}</p>
        <label className="field">Project name<input defaultValue="Atlas Research" /></label>
        <label className="field">Start date<input type="date" /></label>
        <label className="field">Description<textarea rows={3} defaultValue="Document the field interviews." /></label>
        <label className="check-field"><input type="checkbox" /> Include archived projects</label>
        <div className="inline"><Badge tone="active">Active</Badge><Badge tone="neutral">Archived</Badge>
          <Badge tone="warning">Blocked</Badge><Badge tone="info">In progress</Badge><Badge tone="danger">High priority</Badge></div>
      </section>
      <section className="showcase-panel">
        <h2>Feedback states</h2>
        <Skeleton label="Loading project list" />
        <StatePanel heading="h3" icon="projects" title="No projects" description="No projects are available in this workspace." />
        <StatePanel heading="h3" icon="info" title="Could not load projects" description="Check your connection and try again." error />
        <StatePanel heading="h3" icon="lock" title="Access unavailable" description="Your account does not have access to this resource." />
      </section>
    </div>
    {dialog && <Dialog title="Clear preview message?" onClose={() => setDialog(false)}>
      <p>This clears the preview confirmation message.</p>
      <div className="dialog-actions">
        <Button onClick={() => setDialog(false)}>Cancel</Button>
        <Button variant="danger" onClick={() => { setSaved(false); setDialog(false) }}>Clear message</Button>
      </div>
    </Dialog>}
  </>
}

export default function WorkspacePreview() {
  const inventory = new URLSearchParams(window.location.search).get('inventory') === 'extended'
    ? extendedInventory : projects
  const [workspace, setWorkspace] = useState<string>(workspaces[0])
  const [page, setPage] = useState<'projects' | 'design'>('projects')
  const [filter, setFilter] = useState<ProjectFilter>('all')
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState('recent')
  const [detail, setDetail] = useState<PreviewProject | null>(null)
  const scope = inventory.filter((project) => workspace === workspaces[0] || workspace === project.workspace)
  const rows = scope.filter((project) =>
    (filter === 'all' || project.archived === (filter === 'archived'))
      && `${project.name} ${project.description}`.toLowerCase().includes(search.trim().toLowerCase()))
    .sort((a, b) => sort === 'name' ? a.name.localeCompare(b.name) : b.created.localeCompare(a.created))

  const workspaceControl = <div className="workspace-control">
    <SelectField label="Select workspace" value={workspace} onChange={(event) => {
      setWorkspace(event.currentTarget.value)
      setDetail(null)
    }}>
      {workspaces.map((name) => <option key={name}>{name}</option>)}
    </SelectField>
  </div>

  return <Shell workspace={workspace} page={page === 'projects' ? 'Projects' : 'Design system'}
    workspaceControl={workspaceControl}
    account={<span className="preview-account"><span>Development preview</span></span>}
    navigation={[
      { label: 'Projects', icon: 'projects', current: page === 'projects', action: () => setPage('projects') },
      { label: 'Design system', icon: 'grid', current: page === 'design', action: () => setPage('design') },
    ]}>
    {page === 'design' ? <Showcase /> : <>
      <header className="page-heading"><h1>Projects</h1><p className="compact-workspace">{workspace}</p></header>
      <section className="project-panel" aria-label="Project results">
        <div className="toolbar">
          <div className="filters" role="group" aria-label="Project status">
            {filters.map((item) => <button type="button" key={item.key}
              aria-pressed={filter === item.key} onClick={() => setFilter(item.key)}>{item.label}</button>)}
          </div>
          <div className="toolbar-tools">
            <SearchInput label="Search projects" value={search} onChange={(event) => setSearch(event.target.value)} />
            <SelectField label="Sort projects" value={sort} onChange={(event) => setSort(event.target.value)}>
              <option value="recent">Newest first</option><option value="name">Name Aâ€“Z</option>
            </SelectField>
          </div>
        </div>
        {rows.length ? <ProjectTable rows={rows} select={setDetail} /> :
          <StatePanel icon="search" title="No matching projects"
            description="Try a different search or status filter."
            action={<Button onClick={() => { setSearch(''); setFilter('all') }}>Clear filters</Button>} />}
        <div className="result-count" role="status">{rows.length} of {scope.length} projects</div>
      </section>
    </>}
    {detail && <Dialog title={detail.name} drawer onClose={() => setDetail(null)}>
      <div className="detail-title">
        <Badge tone={detail.archived ? 'neutral' : 'active'}>{detail.archived ? 'Archived' : 'Active'}</Badge>
      </div>
      <p>{detail.description}</p>
      <dl className="detail-list">
        <div><dt>Workspace</dt><dd>{detail.workspace}</dd></div>
        <div><dt>Project type</dt><dd className="capitalize">{detail.type}</dd></div>
        <div><dt>Leadership role</dt><dd>{roleLabel(detail.type, 'leader')}</dd></div>
        <div><dt>Created</dt><dd>{formatDate.format(new Date(detail.created))}</dd></div>
      </dl>
      <ProjectTrace project={detail} />
    </Dialog>}
  </Shell>
}

import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { ApiError } from '../api/client'
import type { Organization } from '../api/contracts'
import { AccountForm } from '../account/AccountForm'
import type { Field } from '../account/AccountForm'
import { Button, SelectField, Skeleton } from '../ui/Primitives'
import type { Invitation, OrganizationApi, Reason } from './api'
import { OperationDialog, ReadError, RecordCell, Register } from './controls'
import type { Operation } from './controls'
import { Divisions } from './Divisions'
import { Members } from './Members'
import type { SectionProps } from './Members'
import { organizationContext, organizationPath, organizationSections } from './routes'
import type { OrganizationSection, WorkspaceRoute } from './routes'
import { canManage, fieldValue, formatDate, nameField, nameValue, roleName, useWorkspaceDirectory, useWorkspaceRead, workspaceMessage } from './state'
import './workspace.css'

const labels: Record<OrganizationSection, string> = {
  overview: 'Overview', members: 'Members', history: 'Membership history', departments: 'Departments',
  teams: 'Teams', invitations: 'Invitations', settings: 'Settings',
}
type Link = (route: WorkspaceRoute | import('../projects/routes').ProjectRoute, text: string, current?: boolean) => ReactNode
type Navigate = (route: WorkspaceRoute) => void
const email: Field = { name: 'email', label: 'Recipient email', type: 'email', autocomplete: 'email' }
const code: Field = { name: 'code', label: 'Invitation code', type: 'token', min: 40, max: 128, autocomplete: 'off' }

export function WorkspaceSelector({ organizations, id, independent, choose, status }: {
  organizations: Organization[]; id?: string; independent?: boolean; choose: Navigate; status: 'loading' | 'ready' | 'error'
}) {
  const selected = organizations.find((row) => row.id === id)
  return <div className="workspace-control">
    <SelectField label="Switch workspace" value={independent ? 'independent' : selected?.id ?? ''} onChange={(event) => {
      const value = event.currentTarget.value
      const menu = event.currentTarget.closest('details')
      menu?.removeAttribute('open')
      menu?.querySelector('summary')?.focus()
      if (value === 'independent') choose('/independent')
      else if (organizations.some((row) => row.id === value)) choose(organizationPath(value))
    }}>
      <option value="" disabled>{status === 'loading' ? 'Loading workspaces' : status === 'error' ? 'Organizations unavailable' : 'Switch workspace'}</option>
      <option value="independent">Independent</option>
      {organizations.map((row) => <option key={row.id} value={row.id}>{row.name}</option>)}
    </SelectField>
  </div>
}

function Directory({ directory, link, refresh }: {
  directory: ReturnType<typeof useWorkspaceDirectory>; link: Link; refresh: () => void
}) {
  const [query, setQuery] = useState('')
  const [state, setState] = useState('all')
  if (directory.state === 'loading') return <Skeleton label="Loading workspaces" />
  if (directory.state === 'error') return <ReadError error={directory.error} retry={refresh} />
  const rows = directory.data.filter((row) => row.name.toLowerCase().includes(query.trim().toLowerCase()) && (state === 'all' || row.state === state))
  return <section className="org-section">
    <div className="org-section-heading"><h2>Organizations</h2>{link('/organizations/new', 'Create organization')}</div>
    {directory.data.length > 0 && <div className="org-filter">
      <label className="field">Filter by name<input type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>
      <label className="field">Status<select value={state} onChange={(event) => setState(event.target.value)}>
        <option value="all">All statuses</option><option value="active">Active</option>
        <option value="suspended">Suspended</option><option value="archived">Archived</option>
      </select></label>
    </div>}
    {rows.length ? <Register label="Authorized organizations" headings={['Organization', 'Type', 'Your role', 'Status']}>
      {rows.map((row) => <tr role="row" key={row.id}>
        <th role="rowheader" scope="row">{link(organizationPath(row.id), row.name)}</th><RecordCell label="Type" className="capitalize">{row.type}</RecordCell>
        <RecordCell label="Your role">{row.role ? roleName[row.role] : 'Unavailable'}</RecordCell><RecordCell label="Status" className="capitalize">{row.state}</RecordCell>
      </tr>)}
    </Register> : <p>{directory.data.length ? 'No organizations match these filters.' : 'You have no organization memberships.'}</p>}
    <div className="org-links">{link('/independent', 'Independent workspace')}{link('/accept-invitation', 'Accept invitation')}</div>
  </section>
}

function Settings({ org, api, open }: SectionProps) {
  const reasons: { value: Reason; label: string }[] = [
    { value: 'member_request', label: 'Member request' }, { value: 'policy', label: 'Policy' },
    { value: 'security', label: 'Security' }, { value: 'organization_closure', label: 'Organization closure' },
  ]
  const active = org.state === 'active'
  const owner = org.role === 'owner'
  return <section className="org-section">
    <h2>Organization settings</h2>
    <p>{org.state === 'archived' ? 'Archived settings are read-only.' : 'Name and workspace lifecycle controls.'}</p>
    <div className="inline">
      {active && canManage(org) && <Button onClick={() => open({
        title: 'Save organization name', fields: [nameField('Organization name', 160, org.name)],
        run: async (data, signal) => { await api.rename(org.id, nameValue(data), signal) },
      })}>Edit name</Button>}
      {owner && active && <Button onClick={() => open({
        title: 'Suspend organization',
        description: 'Suspension blocks ordinary linked-project access. Membership and history remain in place.',
        run: async (_, signal) => { await api.suspend(org.id, signal) },
      })}>Suspend organization</Button>}
      {owner && org.state !== 'archived' && (['restore', 'archive'] as const).filter((action) => !active || action === 'archive').map((action) =>
        <Button key={action} onClick={() => open({
          title: action === 'restore' ? 'Restore organization' : 'Archive organization',
          dangerous: action === 'archive',
          description: action === 'restore' ? 'Restore active workspace operations, subject to current membership and account eligibility.'
            : 'Archival preserves historical records and ends ordinary changes. Active linked projects must be archived first.',
          fields: [{ name: 'reason', label: 'Reason', type: 'select', options: reasons }],
          run: async (data, signal) => {
            const reason = reasons.find(({ value }) => value === fieldValue(data, 'reason'))
            if (!reason) throw new TypeError('Reason required')
            await api.transition(org.id, action, reason.value, signal)
          },
        })}>{action === 'restore' ? 'Restore organization' : 'Archive organization'}</Button>)}
    </div>
  </section>
}

function Invitations({ org, api, open, receipts, remember }: SectionProps & {
  receipts: Invitation[]; remember: (row: Invitation) => void
}) {
  return <section className="org-section">
    <h2>Invitations</h2>
    <p>Invitations grant the Organization Member role. Issuing another invitation to the same recipient replaces a pending invitation. Delivery depends on trusted infrastructure.</p>
    {canManage(org) && org.state !== 'archived' && <div className="inline">
      {org.state === 'active' && <Button variant="primary" onClick={() => open({
        title: 'Issue member invitation', fields: [email],
        description: 'The invitation grants organization membership only. Issuance does not confirm email delivery.',
        run: async (data, signal) => {
          const row = await api.issue(org.id, fieldValue(data, 'email'), signal)
          signal.throwIfAborted()
          remember(row)
        },
      })}>Issue or replace invitation</Button>}
      <Button onClick={() => open({
        title: 'Cancel pending invitation', fields: [{ name: 'receipt', label: 'Invitation ID', type: 'text', max: 36 }],
        run: async (data, signal) => {
          const row = await api.cancel(org.id, fieldValue(data, 'receipt'), signal)
          signal.throwIfAborted()
          remember(row)
        },
      })}>Cancel by invitation ID</Button>
    </div>}
    <h3>Latest invitation receipt</h3>
    <p>The service does not provide an invitation directory. A receipt records the response to the last action in this workspace view.</p>
    {receipts.length > 0 && <Register label="Invitation receipts" headings={['Invitation ID', 'Recorded status', 'Expiration']}>
      {receipts.map((row) => <tr role="row" key={row.id}><th role="rowheader" scope="row">{row.id}</th>
        <RecordCell label="Status" className="capitalize">{row.state}</RecordCell><RecordCell label="Expiration">{formatDate(row.expires)}</RecordCell></tr>)}
    </Register>}
  </section>
}

function OrganizationView({ id, section, api, refresh, link }: {
  id: string; section: OrganizationSection; api: OrganizationApi; refresh: () => void; link: Link
}) {
  const [revision, setRevision] = useState(0)
  const [operation, setOperation] = useState<Operation>()
  const [receipt, setReceipt] = useState<Invitation>()
  const [notice, setNotice] = useState('')
  const reload = useCallback(() => {
    setRevision((value) => value + 1)
    refresh()
  }, [refresh])
  useEffect(() => {
    const verify = () => {
      if (document.visibilityState === 'visible' && !operation) {
        setOperation(undefined)
        setReceipt(undefined)
        reload()
      }
    }
    document.addEventListener('visibilitychange', verify)
    return () => document.removeEventListener('visibilitychange', verify)
  }, [reload, operation])
  const load = useCallback((signal: AbortSignal) => api.detail(id, signal), [api, id])
  const result = useWorkspaceRead(load, revision)
  if (result.state === 'loading') return <><h1>Organization</h1><Skeleton label="Checking workspace access" /></>
  if (result.state === 'error' || !result.data.role) return <section className="org-section"><h1>Organization unavailable</h1>
    {result.state === 'error' && <ReadError error={result.error} retry={reload} />}{link('/organizations', 'Back to workspaces')}</section>
  const org = result.data
  const open = (action: Operation) => setOperation({ ...action, run: async (data, signal) => {
    try {
      await action.run(data, signal)
      signal.throwIfAborted()
    } catch (error) {
      if (!signal.aborted && error instanceof ApiError && error.status === 404) {
        setOperation(undefined)
        setReceipt(undefined)
        setNotice(workspaceMessage(error))
        reload()
        return
      }
      throw error
    }
    setOperation(undefined)
    setNotice('Organization changes saved.')
    reload()
  } })
  const props = { org, api, revision, open }
  return <>
    <header className="org-heading"><h1>{org.name}</h1><div className="org-meta">
      <span className="capitalize">{org.type}</span><span>{org.role && roleName[org.role]}</span>
      <strong className="capitalize">{org.state}</strong>
    </div></header>
    <nav className="org-sections" aria-label="Organization sections">
      {organizationSections.filter((item) => !['history', 'invitations', 'settings'].includes(item) || canManage(org)).map((item) =>
        <span key={item}>{link(organizationPath(org.id, item), labels[item], section === item)}</span>)}
    </nav>
    {notice && <p className="account-note org-notice" role="status">{notice}</p>}
    {org.state !== 'active' && <p className="org-notice">{org.state === 'archived'
      ? 'This organization is archived. Available records remain read-only.'
      : 'This organization is suspended. Routine changes are unavailable.'}</p>}
    {section === 'overview' && <section className="org-section"><h2>Workspace overview</h2>
      <p>Your organization membership gives you access to the organization records allowed by your role.</p>
      <ul className="org-links">
        {org.state !== 'suspended' && <li>{link(`/projects/organization/${org.id}`, 'View authorized projects')}</li>}
        <li>{link(organizationPath(org.id, 'members'), 'View members')}</li>
        <li>{link(organizationPath(org.id, 'departments'), 'View departments')}</li>
        <li>{link(organizationPath(org.id, 'teams'), 'View teams')}</li>
      </ul></section>}
    {section === 'members' && <Members {...props} />}
    {section === 'history' && canManage(org) && <Members {...props} history />}
    {(section === 'departments' || section === 'teams') && <Divisions {...props} kind={section} />}
    {section === 'settings' && canManage(org) && <Settings {...props} />}
    {section === 'invitations' && canManage(org) && <Invitations {...props} receipts={receipt ? [receipt] : []} remember={setReceipt} />}
    {['settings', 'history', 'invitations'].includes(section) && !canManage(org) &&
      <p className="org-notice" role="status">This section is unavailable for your organization role.</p>}
    {operation && <OperationDialog operation={operation} close={() => setOperation(undefined)} />}
  </>
}

export function WorkspaceArea({ path, api, directory, link, navigate, refresh, claimed }: {
  path: WorkspaceRoute; api: OrganizationApi; directory: ReturnType<typeof useWorkspaceDirectory>
  link: Link; navigate: Navigate; refresh: () => void; claimed: () => void
}) {
  const context = organizationContext(path)
  if (context) return <OrganizationView key={path} id={context.id} section={context.section} api={api} refresh={refresh} link={link} />
  const title = path === '/organizations/new' ? 'Create organization' : path === '/independent' ? 'Independent workspace' :
    path === '/accept-invitation' ? 'Accept organization invitation' : path === '/claim-invitation' ? 'Claim organization invitation' : 'Workspaces'
  return <><header className="org-heading"><h1>{title}</h1></header>
    {path === '/organizations' && <Directory directory={directory} link={link} refresh={refresh} />}
    {path === '/independent' && <section className="org-section"><h2>Independent ownership</h2>
      <p>This workspace is separate from organization-owned projects.</p><div className="org-links">
        {link('/projects/independent', 'View independent projects')}{link('/organizations', 'Browse organization workspaces')}
      </div></section>}
    {path === '/organizations/new' && <div className="org-section org-form">
      <p>Organization creation requires a verified email address.</p>
      <AccountForm fields={[nameField('Organization name', 160), { name: 'type', label: 'Organization type', type: 'select',
        options: [{ value: 'academic', label: 'Academic' }, { value: 'corporate', label: 'Corporate' }] }]}
        formatError={workspaceMessage} action="Create organization" run={async (data, signal) => {
          const type = fieldValue(data, 'type')
          if (type !== 'academic' && type !== 'corporate') throw new TypeError('Invalid organization type')
          const org = await api.create(nameValue(data), type, signal)
          signal.throwIfAborted()
          refresh()
          navigate(organizationPath(org.id))
        }} />
    </div>}
    {path === '/accept-invitation' && <div className="org-section org-form">
      <p>Sign in with the verified address that received the invitation. This grants organization membership only.</p>
      <AccountForm fields={[code]} action="Accept invitation" formatError={(error) => workspaceMessage(error, true)} run={async (data, signal) => {
        await api.accept(fieldValue(data, 'code'), signal)
        signal.throwIfAborted()
        refresh()
        navigate('/organizations')
      }} />
      {link('/claim-invitation', 'Complete a pending account claim')}
    </div>}
    {path === '/claim-invitation' && <div className="org-section org-form">
      <p>Use a mailbox-bound invitation and a new password of 12 to 128 characters. Existing verified accounts should sign in to accept.</p>
      <AccountForm fields={[{ ...email, label: 'Invited email address' }, code,
        { name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', min: 12, max: 128 }]}
        action="Claim invitation" formatError={(error) => workspaceMessage(error, true)} run={async (data, signal) => {
          await api.claim(fieldValue(data, 'code'), fieldValue(data, 'email'), String(data.get('password') ?? ''), signal)
          signal.throwIfAborted()
          claimed()
        }} />
      {link('/accept-invitation', 'Accept with an existing account')}
    </div>}
  </>
}

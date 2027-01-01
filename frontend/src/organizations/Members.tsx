import { useDeployment } from '../api/deployment-context'
import { useCallback, useState } from 'react'
import type { Organization } from '../api/contracts'
import { Button, Skeleton } from '../ui/Primitives'
import type { OrganizationApi, Member } from './api'
import { ReadError, RecordCell, Register } from './controls'
import type { Operation } from './controls'
import { canManageMember, formatDate, roleName, useWorkspaceRead } from './state'

export type SectionProps = { org: Organization; api: OrganizationApi; revision: number; open: (action: Operation) => void }

export function Members({ org, api, revision, open, history = false }: SectionProps & { history?: boolean }) {
  const demonstration = useDeployment()?.profile === 'demonstration'
  const [query, setQuery] = useState('')
  const [retry, setRetry] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.members(org.id, signal, history), [api, org.id, history])
  const result = useWorkspaceRead(load, revision + retry)
  if (result.state === 'loading') return <Skeleton label="Loading members" />
  if (result.state === 'error') return <ReadError error={result.error} retry={() => setRetry(retry + 1)} />
  const rows = result.data.filter((member) => [member.userId, member.state, roleName[member.role]].some((item) => item.toLowerCase().includes(query.trim().toLowerCase())))
  function manage(member: Member) {
    const active = member.state === 'active'
    const choices = []
    if (active) choices.push({ value: 'suspend', label: 'Suspend membership' })
    if (org.state === 'active') {
      if (!active) choices.push({ value: 'restore', label: 'Restore membership' })
      if (!demonstration) choices.push({ value: 'offboard', label: 'Offboard permanently' })
      if (org.role === 'owner' && active) choices.push({ value: 'transfer', label: 'Transfer ownership' })
      if (org.role === 'owner') choices.push({ value: 'role', label: member.role === 'member' ? 'Make administrator' : 'Make member' })
    }
    return choices.map((choice) => <Button key={choice.value} variant="quiet" onClick={() => open({
      title: choice.label,
      subject: member.userId,
      description: choice.value === 'offboard'
        ? 'This permanently ends the current membership. An authorized person must resolve any project leadership and task assignments first.'
        : choice.value === 'transfer'
          ? 'The selected member becomes the accountable organization owner. You become an Organization Administrator.'
          : choice.value === 'suspend'
            ? 'The member loses workspace access until an authorized person restores the membership.'
            : choice.value === 'restore' ? 'Restore access for this membership. Existing project authorization rules still apply.' : undefined,
      dangerous: choice.value === 'offboard' || choice.value === 'transfer',
      run: async (_, signal) => {
        if (choice.value === 'role') await api.role(org.id, member.userId, member.role === 'member' ? 'admin' : 'member', signal)
        else if (choice.value === 'transfer') await api.transfer(org.id, member.userId, signal)
        else if (choice.value === 'suspend' || choice.value === 'restore' || choice.value === 'offboard') {
          await api.memberAction(org.id, member.userId, choice.value, signal)
        }
      },
    })}>{choice.label}</Button>)
  }
  return <section className="org-section">
    <h2>{history ? 'Membership history' : 'Organization members'}</h2>
    {history && <p>Each row is a membership episode. A role change can end one episode and start another.</p>}
    <label className="field org-search">Filter by account ID, role, or status<input type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>
    {rows.length === 0 ? <p>{query ? 'No records match this filter.' : 'No membership records are available.'}</p> :
      <Register label={history ? 'Membership episodes' : 'Current members'}
        headings={history ? ['Account ID', 'Role', 'Status', 'Generation', 'Started', 'Ended'] : ['Account ID', 'Role', 'Status', 'Actions']}>
        {rows.map((member) => <tr role="row" key={member.id}>
          <th role="rowheader" scope="row">{member.userId}</th>
          <RecordCell label="Role">{roleName[member.role]}</RecordCell><RecordCell label="Status" className="capitalize">{history && member.state === 'offboarded' ? 'Ended' : member.state}</RecordCell>
          {history ? <><RecordCell label="Generation">{member.generation}</RecordCell><RecordCell label="Started">{formatDate(member.created)}</RecordCell>
            <RecordCell label="Ended">{member.ended ? formatDate(member.ended) : 'Open'}</RecordCell></> :
            <RecordCell label="Actions">{org.state !== 'archived' && canManageMember(org, member) && (org.state === 'active' || member.state === 'active') ?
              <details className="org-actions"><summary>Manage</summary>{manage(member)}</details> : '—'}</RecordCell>}
        </tr>)}
      </Register>}
  </section>
}

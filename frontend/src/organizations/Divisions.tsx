import { useCallback, useState } from 'react'
import { Button, Skeleton } from '../ui/Primitives'
import type { Division, DivisionKind } from './api'
import { ReadError, RecordCell, Register } from './controls'
import { fieldValue, nameField, nameValue } from './state'
import type { SectionProps } from './Members'
import { canManage, useWorkspaceRead } from './state'

function Associations({ org, api, revision, open, kind, division }: SectionProps & { kind: DivisionKind; division: Division }) {
  const [retry, setRetry] = useState(0)
  const writable = org.state === 'active' && division.state === 'active' && canManage(org)
  const load = useCallback(async (signal: AbortSignal) => {
    const [associated, members] = await Promise.all([
      api.divisionMembers(org.id, kind, division.id, signal), writable ? api.members(org.id, signal) : Promise.resolve([]),
    ])
    return { associated, members }
  }, [api, kind, division.id, org.id, writable])
  const result = useWorkspaceRead(load, revision + retry)
  if (result.state === 'loading') return <Skeleton label="Loading associations" />
  if (result.state === 'error') return <ReadError error={result.error} retry={() => setRetry(retry + 1)} />
  const { associated, members } = result.data
  const eligible = members.filter((member) => member.state === 'active' &&
    (org.role === 'owner' || member.role === 'member') && !associated.some((item) => item.userId === member.userId))
  return <section className="org-associations">
    <h3>{division.name} members</h3>
    {writable && eligible.length > 0 && <Button onClick={() => open({
      title: 'Add member association',
      description: 'This associates an existing organization member with this division. Project access still requires project membership.',
      fields: [{ name: 'member', label: 'Organization member account ID', type: 'select',
        options: eligible.map((member) => ({ value: member.userId, label: member.userId })) }],
      run: async (data, signal) => { await api.associate(org.id, kind, division.id, fieldValue(data, 'member'), true, signal) },
    })}>Add member</Button>}
    {associated.length ? <ul>{associated.map((member) => <li key={member.id}>
      <span>{member.userId}</span>
      {writable && (org.role === 'owner' || member.role === 'member') && <Button variant="quiet" onClick={() => open({
        title: 'Remove member association', subject: member.userId,
        description: 'The member remains in the organization. This only ends the division association.',
        run: async (_, signal) => { await api.associate(org.id, kind, division.id, member.userId, false, signal) },
      })}>Remove association</Button>}
    </li>)}</ul> : <p>No current associations.</p>}
  </section>
}

export function Divisions(props: SectionProps & { kind: DivisionKind }) {
  const { org, api, revision, open, kind } = props
  const [selected, setSelected] = useState<string>()
  const [retry, setRetry] = useState(0)
  const [query, setQuery] = useState('')
  const load = useCallback(async (signal: AbortSignal) => {
    const [divisions, departments] = await Promise.all([
      api.divisions(org.id, kind, signal),
      kind === 'teams' ? api.divisions(org.id, 'departments', signal) : Promise.resolve([]),
    ])
    return { divisions, departments }
  }, [api, kind, org.id])
  const result = useWorkspaceRead(load, revision + retry)
  if (result.state === 'loading') return <Skeleton label={`Loading ${kind}`} />
  if (result.state === 'error') return <ReadError error={result.error} retry={() => setRetry(retry + 1)} />
  const { divisions, departments } = result.data
  const rows = divisions.filter((division) => division.name.toLowerCase().includes(query.trim().toLowerCase()))
  const label = kind === 'teams' ? 'team' : 'department'
  const writable = org.state === 'active' && canManage(org)
  function edit(division?: Division) {
    const fields = [nameField(kind === 'teams' ? 'Team name' : 'Department name', 120, division?.name)]
    open({
      title: division ? `Save ${label} changes` : `Create ${label}`,
      fields: kind === 'teams' ? [...fields, { name: 'department', label: 'Department', type: 'select',
        initial: division?.departmentId ?? '', options: [{ value: '', label: 'No department' },
          ...departments.filter((row) => row.state === 'active' || row.id === division?.departmentId)
            .map((row) => ({ value: row.id, label: row.name }))] }] : fields,
      run: async (data, signal) => {
        await api.saveDivision(org.id, kind, nameValue(data), fieldValue(data, 'department') || null, signal, division?.id)
      },
    })
  }
  return <section className="org-section">
    <div className="org-section-heading"><h2 className="capitalize">{kind}</h2>
      {writable && <Button variant="primary" onClick={() => edit()}>Create {label}</Button>}</div>
    {divisions.length > 0 && <label className="field org-search">Filter {kind}<input type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>}
    {rows.length ? <Register label={kind} headings={kind === 'teams' ? ['Team', 'Department', 'Status', 'Actions'] : ['Department', 'Status', 'Actions']}>
      {rows.map((division) => <tr role="row" key={division.id}>
        <th role="rowheader" scope="row">{division.name}</th>
        {kind === 'teams' && <RecordCell label="Department">{division.departmentId ? departments.find((department) => department.id === division.departmentId)?.name ?? 'Unavailable' : 'No department'}</RecordCell>}
        <RecordCell label="Status" className="capitalize">{division.state}</RecordCell>
        <RecordCell label="Actions"><div className="inline">
          <Button onClick={() => setSelected(selected === division.id ? undefined : division.id)} aria-expanded={selected === division.id}>Members</Button>
          {writable && division.state === 'active' && <>
            <Button variant="quiet" onClick={() => edit(division)}>Edit</Button>
            <Button variant="quiet" onClick={() => open({
              title: `Archive ${label}`, dangerous: true, subject: division.name,
              description: kind === 'teams' ? 'This ends current team associations and retains their history.'
                : 'This archives the department and its active teams, ends current associations, and retains their history.',
              run: async (_, signal) => { await api.archiveDivision(org.id, kind, division.id, signal) },
            })}>Archive</Button>
          </>}
        </div></RecordCell>
      </tr>)}
    </Register> : <p>{query ? 'No records match this filter.' : `No ${kind} yet.`}</p>}
    {rows.filter((division) => division.id === selected).map((division) =>
      <Associations {...props} division={division} key={division.id} />)}
  </section>
}

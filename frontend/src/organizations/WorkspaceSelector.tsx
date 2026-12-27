import type { Organization } from '../api/contracts'
import { SelectField } from '../ui/Primitives'
import { organizationPath } from './routes'
import type { WorkspaceRoute } from './routes'

export function WorkspaceSelector({ organizations, id, independent, choose, status }: {
  organizations: Organization[]; id?: string; independent?: boolean; choose: (route: WorkspaceRoute) => void; status: 'loading' | 'ready' | 'error'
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

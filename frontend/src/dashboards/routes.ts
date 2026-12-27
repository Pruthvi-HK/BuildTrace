import { isId } from '../organizations/routes.ts'

export type DashboardRoute = '/dashboard' | `/dashboard/${'projects' | 'organizations'}/${string}`

export function dashboardRoute(path: string): DashboardRoute | undefined {
  if (path === '/dashboard') return path
  const [empty, root, scope, id, extra] = path.split('/')
  if (empty === '' && root === 'dashboard' && (scope === 'projects' || scope === 'organizations') &&
      id && isId(id) && extra === undefined) {
    return `/dashboard/${scope}/${id.toLowerCase()}`
  }
}

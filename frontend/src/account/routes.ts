import { reportRoute, type ReportRoute } from '../reports/api.ts'
import { dashboardRoute } from '../dashboards/routes.ts'
import type { DashboardRoute } from '../dashboards/routes.ts'
import { projectRoute } from '../projects/routes.ts'
import type { ProjectRoute } from '../projects/routes.ts'
import { workspaceRoute } from '../organizations/routes.ts'
import type { WorkspaceRoute } from '../organizations/routes.ts'

export const routes = [
  '/', '/login', '/register', '/account-help', '/recover', '/claim', '/reactivate',
  '/reset-password', '/verify-email', '/restore-account', '/account', '/change-password',
  '/change-email', '/confirm-email', '/deactivate', '/anonymize', '/notifications', '/account/github',
] as const
export type Route = typeof routes[number] | WorkspaceRoute | ProjectRoute | DashboardRoute | ReportRoute

export function resolveRoute(path: string): Route | undefined {
  return routes.find((route) => route === path) ?? workspaceRoute(path) ?? projectRoute(path) ?? dashboardRoute(path) ?? reportRoute(path)
}

const settings = ['/account/github', '/notifications', '/account', '/change-password', '/change-email', '/confirm-email', '/deactivate', '/anonymize']
export function requiresSession(route: Route | undefined) {
  return route === '/' || Boolean(route && (settings.includes(route) || dashboardRoute(route) || reportRoute(route) || projectRoute(route) || (workspaceRoute(route) && route !== '/claim-invitation')))
}

export function afterLogin(route: Route | undefined): Route {
  return route && requiresSession(route) ? route : '/account'
}

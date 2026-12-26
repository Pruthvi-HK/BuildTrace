export const organizationSections = ['overview', 'members', 'history', 'departments', 'teams', 'invitations', 'settings'] as const
export type OrganizationSection = typeof organizationSections[number]
export type WorkspaceRoute = '/organizations' | '/organizations/new' | '/independent' |
  '/accept-invitation' | '/claim-invitation' | `/organizations/${string}/${OrganizationSection}`

export function isId(value: string): boolean {
  return /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)
}

export function organizationContext(path: string) {
  const [, root, id, segment, extra] = path.split('/')
  const section = organizationSections.find((item) => item === segment)
  if (root === 'organizations' && id && isId(id) && section && extra === undefined) return { id: id.toLowerCase(), section }
}

export function workspaceRoute(path: string): WorkspaceRoute | undefined {
  if (path === '/organizations' || path === '/organizations/new' || path === '/independent' ||
      path === '/accept-invitation' || path === '/claim-invitation') return path
  const context = organizationContext(path)
  if (context) return organizationPath(context.id, context.section)
}

export function organizationPath(id: string, section: OrganizationSection = 'overview'): WorkspaceRoute {
  return `/organizations/${id}/${section}`
}

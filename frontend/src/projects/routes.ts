import { isId } from '../organizations/routes.ts'

export const projectSections = ['overview', 'milestones', 'tasks', 'templates', 'review-queue', 'activity', 'submissions', 'members', 'history', 'settings', 'development'] as const
export type ProjectSection = typeof projectSections[number]
export type ProjectRoute = '/projects' | '/projects/independent' | '/projects/new' |
  `/projects/organization/${string}` | `/projects/new/${string}` | `/projects/${string}/${ProjectSection}` |
  `/projects/${string}/${'tasks' | 'milestones' | 'review-queue' | 'submissions' | 'activity'}/${string}`

export function projectRoute(path: string): ProjectRoute | undefined {
  if (path === '/projects' || path === '/projects/independent' || path === '/projects/new') return path
  const [, base, id, section, extra, trailing] = path.split('/')
  if (base !== 'projects' || !id || !section || trailing !== undefined) return
  if (extra !== undefined) {
    if ((section === 'tasks' || section === 'milestones' || section === 'review-queue' || section === 'submissions' || section === 'activity') && isId(id) && isId(extra)) {
      return `/projects/${id.toLowerCase()}/${section}/${extra.toLowerCase()}`
    }
    return
  }
  if ((id === 'organization' || id === 'new') && isId(section)) return `/projects/${id}/${section.toLowerCase()}`
  const page = projectSections.find((candidate) => candidate === section)
  if (page && page !== 'submissions' && isId(id)) return `/projects/${id.toLowerCase()}/${page}`
}

export function projectPath(id: string, section: ProjectSection = 'overview'): ProjectRoute {
  return `/projects/${id}/${section}`
}

export function projectListPath(organizationId: string | null): ProjectRoute {
  return organizationId ? `/projects/organization/${organizationId}` : '/projects/independent'
}

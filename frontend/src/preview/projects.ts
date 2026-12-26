import type { ProjectType } from '../api/contracts'

export type PreviewProject = {
  id: string
  name: string
  description: string
  workspace: string
  type: ProjectType
  archived: boolean
  created: string
  color: 'violet' | 'green' | 'blue' | 'amber' | 'rose' | 'slate'
}

export const workspaces = ['All workspaces', 'Fieldwork Studio', 'Independent'] as const

export const projects: PreviewProject[] = [
  { id: 'atlas', name: 'Atlas Research', description: 'Field interviews and synthesis for the campus mobility study.',
    workspace: 'Fieldwork Studio', type: 'academic', archived: false, created: '2026-11-24', color: 'violet' },
  { id: 'north', name: 'Northstar Onboarding', description: 'Map the first-week experience and validate onboarding changes.',
    workspace: 'Fieldwork Studio', type: 'corporate', archived: false, created: '2026-11-19', color: 'green' },
  { id: 'carbon', name: 'Carbon Ledger', description: 'Build an auditable record of measured lab emissions.',
    workspace: 'Independent', type: 'academic', archived: false, created: '2026-11-12', color: 'blue' },
  { id: 'relay', name: 'Relay Design System', description: 'Unify product patterns and accessibility guidance across teams.',
    workspace: 'Fieldwork Studio', type: 'corporate', archived: false, created: '2026-11-05', color: 'amber' },
  { id: 'harbor', name: 'Harbor Accessibility', description: 'Collect and review accessibility findings for the public site.',
    workspace: 'Independent', type: 'corporate', archived: false, created: '2026-10-28', color: 'rose' },
  { id: 'foundry', name: 'Foundry Pilot', description: 'Historical evidence from the fall workshop pilot.',
    workspace: 'Fieldwork Studio', type: 'academic', archived: true, created: '2026-10-13', color: 'slate' },
]

type ProjectRecord = { date: string; action: string; subject: string; actor: string }

export const projectRecords: Readonly<Partial<Record<string, readonly ProjectRecord[]>>> = {
  atlas: [
    { date: '2026-12-18', action: 'Evidence approved', subject: 'Campus mobility interview notes', actor: 'Maya Chen' },
    { date: '2026-12-15', action: 'Evidence submitted', subject: 'Campus mobility interview notes', actor: 'Ellis Grant' },
    { date: '2026-12-02', action: 'Milestone created', subject: 'Field interviews', actor: 'Leena Shah' },
  ],
  north: [{ date: '2026-12-16', action: 'Task completed', subject: 'Walk through first-week setup', actor: 'Avery Brooks' }],
  carbon: [{ date: '2026-12-14', action: 'Evidence submitted', subject: 'November meter readings', actor: 'Noah Silva' }],
  relay: [{ date: '2026-12-12', action: 'Changes requested', subject: 'Keyboard interaction notes', actor: 'Sam Okafor' }],
  harbor: [{ date: '2026-12-09', action: 'Milestone created', subject: 'Public-site accessibility review', actor: 'Olivia Reed' }],
  foundry: [{ date: '2026-12-03', action: 'Project archived', subject: 'Fall workshop pilot', actor: 'Leena Shah' }],
}

import { useCallback, useLayoutEffect, useState } from 'react'
import { ApiError } from '../api/client.ts'
import type { Organization, OrganizationRole } from '../api/contracts.ts'
import type { Member, OrganizationApi } from './api.ts'

export const roleName: Record<OrganizationRole, string> = {
  owner: 'Organization Owner', admin: 'Organization Administrator', member: 'Organization Member',
}
export const formatDate = (value: string) => new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(new Date(value))

export function canManage(org: Organization) {
  return org.role === 'owner' || org.role === 'admin'
}
export function canManageMember(org: Organization, member: Member) {
  return member.role !== 'owner' && (org.role === 'owner' || (org.role === 'admin' && member.role === 'member'))
}
export function workspaceMessage(error: unknown, invitationCode = false) {
  if (!(error instanceof ApiError)) {
    return error instanceof TypeError ? 'Check the information you entered and try again.' : 'Could not complete this request.'
  }
  if (invitationCode && [400, 403, 404, 409].includes(error.status ?? 0)) {
    return 'This invitation could not be used. Check the code or ask the sender for a new invitation.'
  }
  switch (error.code) {
    case 'project_assignment_conflict': return 'Reassign this member’s tasks before changing their role or removing them.'
    case 'milestone_incomplete_tasks': return 'Complete the milestone’s remaining tasks before marking it completed.'
    case 'task_status_transition': return 'The task cannot move to that status. Refresh the task and check its available transitions.'
    case 'task_archived_milestone': return 'Choose an active milestone or leave the task without a milestone.'
    case 'task_dependency_cycle': return 'That prerequisite would create a dependency cycle. Choose a different task.'
    case 'task_dependency_duplicate': return 'That task is already a prerequisite. Refresh the relationship list.'
    case 'task_subtask_depth': return 'Subtasks can only be created under a top-level task.'
    case 'task_schedule_range': return 'Choose a start date on or before the due date.'
    case 'organization_verified_email': return 'Verify your email before taking this action.'
    case 'organization_containment': return 'This organization is restricted to containment actions. Ask the organization owner for next steps.'
    case 'organization_leadership_conflict': return 'Transfer the member’s project leadership before offboarding.'
    case 'organization_assignment_conflict': return 'Reassign the member’s project tasks before offboarding.'
    case 'organization_archive_conflict': return 'An authorized project leader must archive active projects before this organization can be archived.'
    case 'organization_delivery_unavailable': return 'Invitation delivery is unavailable. No invitation was issued.'
    case 'organization_invitation_rate': return 'Too many invitation requests. Wait before trying again.'
  }
  return error.message
}

type Read<T> = { state: 'loading' } | { state: 'ready'; data: T } | { state: 'error'; error: unknown }
export function useWorkspaceRead<T>(loader: (signal: AbortSignal) => Promise<T>, revision: number) {
  const [result, setResult] = useState<{ loader: typeof loader; revision: number; value: Read<T> }>()
  useLayoutEffect(() => {
    const controller = new AbortController()
    void loader(controller.signal).then(
      (data) => { if (!controller.signal.aborted) setResult({ loader, revision, value: { state: 'ready', data } }) },
      (error: unknown) => { if (!controller.signal.aborted) setResult({ loader, revision, value: { state: 'error', error } }) },
    )
    return () => controller.abort()
  }, [loader, revision])
  return result?.loader === loader && result.revision === revision ? result.value : { state: 'loading' } as const
}

export function useWorkspaceDirectory(api: OrganizationApi, accountId: string | undefined, revision: number) {
  const load = useCallback((signal: AbortSignal) => accountId ? api.list(signal) : Promise.resolve([]), [api, accountId])
  return useWorkspaceRead(load, revision)
}

export const fieldValue = (data: FormData, field: string) => String(data.get(field) ?? '').trim()

export const nameField = (label: string, max: number, initial?: string) => ({ name: 'name', label, type: 'text' as const, max, initial })
export function nameValue(data: FormData) {
  const name = fieldValue(data, 'name')
  if (!name) throw new TypeError('Name required')
  return name
}

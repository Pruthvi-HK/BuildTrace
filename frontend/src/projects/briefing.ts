import type { ProjectRole } from '../api/contracts.ts'
import type { TaskQuery } from '../work/api.ts'

export function briefingWork(role: ProjectRole, userId: string): { heading: string; query: TaskQuery } {
  if (role === 'student') return { heading: 'Assigned work', query: { assignee_user_id: userId, sort_by: 'due_date', sort_order: 'asc' } }
  if (role === 'leader') return { heading: 'In-progress work', query: { status: 'in_progress', sort_by: 'due_date', sort_order: 'asc' } }
  return { heading: 'Recently created tasks', query: {} }
}
export function canAccessReviewQueue(role: ProjectRole) {
  return role === 'leader' || role === 'faculty_mentor'
}

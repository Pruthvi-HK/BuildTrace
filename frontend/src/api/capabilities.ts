export type Capabilities = {
  profile: 'development' | 'production' | 'demonstration'
  account_delivery: boolean
  evidence: boolean
  notifications: boolean
  github: boolean
}

export function decodeCapabilities(value: unknown): Capabilities {
  if (!value || typeof value !== 'object' || !('profile' in value) ||
    (value.profile !== 'development' && value.profile !== 'production' && value.profile !== 'demonstration') ||
    !('account_delivery' in value) || typeof value.account_delivery !== 'boolean' ||
    !('evidence' in value) || typeof value.evidence !== 'boolean' ||
    !('notifications' in value) || typeof value.notifications !== 'boolean' ||
    !('github' in value) || typeof value.github !== 'boolean') {
    throw new TypeError('Invalid deployment capabilities')
  }
  return {
    profile: value.profile, account_delivery: value.account_delivery,
    evidence: value.evidence, notifications: value.notifications, github: value.github,
  }
}

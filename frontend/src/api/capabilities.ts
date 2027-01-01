export type Capabilities = {
  profile: 'development' | 'production' | 'demonstration'
  account_delivery: boolean
  evidence: boolean
  notifications: boolean
  github: boolean
  portfolio?: boolean
}

export function decodeCapabilities(value: unknown): Capabilities {
  if (!value || typeof value !== 'object' || !('profile' in value) ||
    (value.profile !== 'development' && value.profile !== 'production' && value.profile !== 'demonstration') ||
    !('account_delivery' in value) || typeof value.account_delivery !== 'boolean' ||
    !('evidence' in value) || typeof value.evidence !== 'boolean' ||
    !('notifications' in value) || typeof value.notifications !== 'boolean' ||
    !('github' in value) || typeof value.github !== 'boolean' ||
    ('portfolio' in value && (value.portfolio !== true || value.profile !== 'demonstration'))) {
    throw new TypeError('Invalid deployment capabilities')
  }
  return {
    profile: value.profile, account_delivery: value.account_delivery,
    evidence: value.evidence, notifications: value.notifications, github: value.github,
    ...('portfolio' in value ? { portfolio: true } : {}),
  }
}

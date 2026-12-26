export const routes = [
  '/', '/login', '/register', '/account-help', '/recover', '/claim', '/reactivate',
  '/reset-password', '/verify-email', '/restore-account', '/account', '/change-password',
  '/change-email', '/confirm-email', '/deactivate', '/anonymize',
] as const
export type Route = typeof routes[number]

export function resolveRoute(path: string): Route | undefined {
  return routes.find((route) => route === path)
}

const settings = ['/account', '/change-password', '/change-email', '/confirm-email', '/deactivate', '/anonymize']
export function requiresSession(route: Route | undefined) {
  return route === '/' || Boolean(route && settings.includes(route))
}

export function afterLogin(route: Route | undefined): Route {
  return route && requiresSession(route) ? route : '/account'
}

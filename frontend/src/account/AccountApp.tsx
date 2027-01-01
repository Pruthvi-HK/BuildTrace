import { reportRoute } from '../reports/api'
import { dashboardRoute } from '../dashboards/routes'
import { projectListPath, projectRoute } from '../projects/routes'
import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { flushSync } from 'react-dom'
import type { MouseEvent, ReactNode } from 'react'
import { Shell } from '../ui/Shell'
import { RouteErrorBoundary } from '../ui/RouteErrorBoundary'
import { Button, Skeleton } from '../ui/Primitives'
import { AccountForm } from './AccountForm'
import type { Field } from './AccountForm'
import type { Recovery } from './api'
import { createSession } from './session'
import type { Session } from './session'
import { afterLogin, requiresSession, resolveRoute } from './routes'
import type { Route } from './routes'
import { organizationContext, workspaceRoute } from '../organizations/routes'
import { useWorkspaceRead, useWorkspaceDirectory } from '../organizations/state'
import { WorkspaceSelector } from '../organizations/WorkspaceSelector'
import { useDeployment } from '../api/deployment-context'
import '../organizations/workspace.css'
import './account.css'

const GithubIdentity = lazy(() => import('../github/GithubArea').then(({ GithubIdentity }) => ({ default: GithubIdentity })))
const NotificationArea = lazy(() => import('../notifications/NotificationArea').then(({ NotificationArea }) => ({ default: NotificationArea })))
const ReportArea = lazy(() => import('../reports/ReportArea').then(({ ReportArea }) => ({ default: ReportArea })))
const DashboardArea = lazy(() => import('../dashboards/DashboardArea').then(({ DashboardArea }) => ({ default: DashboardArea })))
const WorkspaceArea = lazy(() => import('../organizations/WorkspaceArea').then(({ WorkspaceArea }) => ({ default: WorkspaceArea })))
const ProjectArea = lazy(() => import('../projects/ProjectArea').then(({ ProjectArea }) => ({ default: ProjectArea })))

const email: Field = { name: 'email', label: 'Email address', type: 'email', autocomplete: 'username' }
const password: Field = { name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' }
const newPassword: Field = { ...password, label: 'New password', autocomplete: 'new-password', min: 12, max: 128 }
const currentPassword: Field = { ...password, name: 'current', label: 'Current password', max: 128 }
const newEmail: Field = { ...email, label: 'New email address', autocomplete: 'email' }
const code: Field = { name: 'code', label: 'Account code', type: 'token', autocomplete: 'off', min: 40, max: 128 }
const recoveryRoutes = {
  '/recover': { purpose: 'recovery', title: 'Recover your password', redeem: '/reset-password' },
  '/claim': { purpose: 'claim', title: 'Request an email verification code', redeem: '/verify-email' },
  '/reactivate': { purpose: 'reactivation', title: 'Request account reactivation', redeem: '/restore-account' },
} satisfies Partial<Record<Route, { purpose: Recovery; title: string; redeem: Route }>>
const redemptionRoutes = {
  '/reset-password': { purpose: 'recovery', title: 'Reset your password', action: 'Reset password', request: '/recover' },
  '/verify-email': { purpose: 'claim', title: 'Verify your email', action: 'Verify email', request: '/claim' },
  '/restore-account': { purpose: 'reactivation', title: 'Reactivate your account', action: 'Reactivate account', request: '/reactivate' },
} satisfies Partial<Record<Route, { purpose: Recovery; title: string; action: string; request: Route }>>

export function AccountApp() {
  const deployment = useDeployment()
  const demo = deployment?.profile === 'demonstration'
  const accountDelivery = deployment?.account_delivery ?? true
  const notificationEnabled = deployment?.notifications ?? true
  const githubEnabled = deployment?.github ?? true
  const [path, setPath] = useState(() => window.location.pathname)
  const [session, setSession] = useState<Session>({ state: 'signed-out' })
  const [controller] = useState(() => createSession(setSession))
  const [notice, setNotice] = useState('')
  const { api } = controller
  const route = resolveRoute(path)
  const [workspaceRevision, setWorkspaceRevision] = useState(0)
  const refreshWorkspaces = useCallback(() => setWorkspaceRevision((value) => value + 1), [])
  const account = session.state === 'authenticated' ? session.account : undefined
  const protectedPage = requiresSession(route)
  const signingIn = (protectedPage && !account) || route === '/login'
  const directory = useWorkspaceDirectory(controller.organizations, account?.id, workspaceRevision)
  const view = signingIn ? '/login' : route
  const accountId = account?.id
  const [countRevision, setCountRevision] = useState(0)
  const refreshCount = useCallback(() => setCountRevision((value) => value + 1), [])
  const loadCount = useCallback((signal: AbortSignal) => accountId && notificationEnabled
    ? controller.notifications.count(signal) : Promise.resolve(undefined), [controller, accountId, notificationEnabled])
  const count = useWorkspaceRead(loadCount, countRevision)
  const unread = count.state === 'ready' ? count.data : undefined
  useEffect(() => {
    if (!accountId) return
    const onVisibility = () => { if (document.visibilityState === 'visible') refreshCount() }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [accountId, refreshCount])

  useEffect(() => {
    function back() {
      setNotice('')
      setPath(window.location.pathname)
    }
    window.addEventListener('popstate', back)
    // Discard the in-memory session before a browser can cache this document.
    const leave = () => flushSync(() => controller.logout())
    window.addEventListener('pagehide', leave)
    return () => {
      window.removeEventListener('popstate', back)
      window.removeEventListener('pagehide', leave)
    }
  }, [controller])

  useEffect(() => {
    document.querySelector<HTMLElement>('.account-sheet h1, .org-workspace')?.focus()
  }, [path, view])

  function navigate(next: Route, message = '', replace = false) {
    if (replace) window.history.replaceState(null, '', next)
    else if (window.location.pathname !== next) window.history.pushState(null, '', next)
    setPath(next)
    setNotice(message)
  }

  function follow(event: MouseEvent<HTMLAnchorElement>, next: Route) {
    if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigate(next)
  }

  const link = (next: Route, label: string, current?: boolean) =>
    <a href={next} aria-current={current ? 'page' : undefined} onClick={(event) => follow(event, next)}>{label}</a>
  const value = (data: FormData, field: Field) => String(data.get(field.name) ?? '')
  const finish = (message: string) => {
    controller.logout()
    navigate('/login', message, true)
  }

  function renderView(): { title: string; body: ReactNode } {
    if ((!accountDelivery && (view === '/register' || view === '/account-help' ||
      view === '/change-email' || view === '/confirm-email' ||
      view && (Object.hasOwn(recoveryRoutes, view) || Object.hasOwn(redemptionRoutes, view)))) ||
      (demo && (view === '/deactivate' || view === '/anonymize')) ||
      (!githubEnabled && view === '/account/github') || (!notificationEnabled && view === '/notifications')) {
      return { title: 'Feature unavailable', body: <p>This feature is unavailable in the restricted demonstration.</p> }
    }
    if (view === '/login' && deployment?.portfolio) return { title: 'Explore BuildTrace', body: <>
      <p className="account-instruction">Browse sample projects, milestones, tasks, and reports. The workspace is read-only and uses synthetic data.</p>
      <AccountForm fields={[]} action="Explore the demo" operation="login" run={async (_data, signal) => {
        if (await controller.portfolio(signal)) {
          const destination = afterLogin(route)
          navigate(destination === '/account' || destination === '/' ? '/projects' : destination, '', true)
        }
      }} />
    </> }
    if (view === '/login') return { title: 'Sign in to BuildTrace', body: <>
      <AccountForm fields={[email, password]} action="Sign in" operation="login" run={async (data, signal) => {
        if (await controller.login(value(data, email), value(data, password), signal)) {
          navigate(afterLogin(route), '', true)
        }
      }} />
      {accountDelivery ? <div className="account-links">{link('/account-help', 'Need help signing in?')}{link('/register', 'Create an account')}</div>
        : <p className="account-instruction">Sign in with an individually authorized demonstration account. Ask the demonstration coordinator for access or sign-in help.</p>}
    </> }

    if (view === '/register') return { title: 'Create an account', body: <>
      <p>Use a password with 12 to 128 characters.</p>
      <AccountForm fields={[email, newPassword]} action="Create account" operation="register" run={async (data, signal) => {
        try {
          await api.register(value(data, email), value(data, newPassword), signal)
          signal.throwIfAborted()
        } catch (error) {
          signal.throwIfAborted()
          // Use the same notice for duplicate and unavailable registration.
          if (!(error instanceof Error && 'status' in error && (error.status === 409 || error.status === 503))) throw error
          setNotice('Registration could not be completed. If you already have access, sign in.')
          return
        }
        navigate('/verify-email', 'If verification is needed, use your account code here. If you already have access, sign in.', true)
      }} />
      {link('/login', 'Back to sign in')}
    </> }

    if (view === '/account-help') return { title: 'Account help', body: <ul className="account-actions">
      <li>{link('/recover', 'Recover your password')}{link('/reset-password', 'I have a password reset code')}</li>
      <li>{link('/claim', 'Request an email verification code')}{link('/verify-email', 'I have a verification code')}</li>
      <li>{link('/reactivate', 'Request account reactivation')}{link('/restore-account', 'I have a reactivation code')}</li>
    </ul> }

    if (view === '/recover' || view === '/claim' || view === '/reactivate') {
      const option = recoveryRoutes[view]
      return { title: option.title, body: <>
        <AccountForm fields={[email]} action="Request a code" operation="request" run={async (data, signal) => {
          await api.request(option.purpose, value(data, email), signal)
          signal.throwIfAborted()
          navigate(option.redeem, 'If the account is eligible and delivery is available, you may receive a code.', true)
        }} />
        {link(option.redeem, 'I already have a code')}
      </> }
    }

    if (view === '/reset-password' || view === '/verify-email' || view === '/restore-account') {
      const option = redemptionRoutes[view]
      return { title: option.title, body: <>
        <p>Enter your code and choose a password with 12 to 128 characters.</p>
        <AccountForm fields={[code, newPassword]} action={option.action} run={async (data, signal) => {
          await api.redeem(option.purpose, value(data, code), value(data, newPassword), signal)
          signal.throwIfAborted()
          finish('Account update confirmed. Sign in with your new password.')
        }} />
        {link(option.request, 'Request a new code')}
      </> }
    }

    if (account && (view === '/' || view === '/account')) return { title: 'Your account', body: <>
      <dl className="account-record"><dt>Email address</dt><dd>{account.email}</dd>
        <dt>Account ID</dt><dd className="project-account-id">{account.id}</dd></dl>
      <section className="account-section"><h2>Sign-in details</h2>
        {githubEnabled && <p>{link('/account/github', 'GitHub identity')}</p>}
        <ul className="account-actions"><li>{link('/change-password', 'Change password')}</li>{accountDelivery && <li>{link('/change-email', 'Change email address')}</li>}</ul>
      </section>
      {demo ? <p>Email changes, account lifecycle changes and GitHub identity are unavailable in this demonstration.</p> : <section className="account-section"><h2>Account access</h2>
        <ul className="account-actions"><li>{link('/deactivate', 'Deactivate account')}</li><li>{link('/anonymize', 'Anonymize account')}</li></ul>
      </section>}
    </> }

    if (account && view === '/account/github') return { title: 'Connected identity', body:
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading identity settings" />}>
        <GithubIdentity key={account.id} api={controller.github} />
      </Suspense></RouteErrorBoundary> }
    if (account && view === '/change-password') return { title: 'Change password', body: <>
      <p>Use 12 to 128 characters. After the change, sign in with your new password.</p>
      <AccountForm fields={[currentPassword, newPassword]} action="Change password" run={async (data, signal) => {
        await api.changePassword(value(data, currentPassword), value(data, newPassword), signal)
        signal.throwIfAborted()
        finish('Password changed. Sign in again to continue.')
      }} />
    </> }

    if (account && view === '/change-email') return { title: 'Change email address', body: <>
      <AccountForm fields={[newEmail, currentPassword]} action="Request an email change" run={async (data, signal) => {
        await api.requestEmail(value(data, newEmail), value(data, currentPassword), signal)
        signal.throwIfAborted()
        navigate('/confirm-email', 'If delivery is available, use the code sent to the new address.', true)
      }} />
      {link('/confirm-email', 'I already have an email change code')}
    </> }

    if (account && view === '/confirm-email') return { title: 'Confirm email change', body:
      <AccountForm fields={[newEmail, code]} action="Confirm email change" run={async (data, signal) => {
        await api.confirmEmail(value(data, newEmail), value(data, code), signal)
        signal.throwIfAborted()
        finish('Email address changed. Sign in with the new address.')
      }} />,
    }

    if (account && (view === '/deactivate' || view === '/anonymize')) {
      const anonymize = view === '/anonymize'
      const action = anonymize ? 'Anonymize account' : 'Deactivate account'
      return { title: action, body: <>
        <p>{anonymize
          ? 'This permanently removes your ability to sign in to this account. Historical work records are retained. You cannot undo this change.'
          : 'You will lose access to your account and memberships. Reactivation requires an eligible account and a code. It does not restore ended memberships.'}</p>
        <AccountForm dangerous fields={[currentPassword, {
          name: 'confirm', type: 'confirmation', label: anonymize ? 'I understand this change is permanent.' : 'I understand I will lose account access.',
        }]} action={action} run={async (data, signal) => {
          await api.lifecycle(anonymize ? 'anonymization' : 'deactivation', value(data, currentPassword), signal)
          signal.throwIfAborted()
          finish(anonymize ? 'Anonymization accepted. This session has ended.' : 'Deactivation accepted. This session has ended.')
        }} />
      </> }
    }

    return { title: 'Page not found', body: link(account ? '/account' : '/login', account ? 'Go to your account' : 'Go to sign in') }
  }

  const notifications = notificationEnabled && view === '/notifications' && Boolean(account)
  const report = view && reportRoute(view)
  const dashboard = view && dashboardRoute(view)
  const workspace = view && workspaceRoute(view)
  const project = view && projectRoute(view)
  const { title, body } = workspace || project || dashboard || notifications || report ? { title: '', body: null } : renderView()
  const selected = workspace && organizationContext(workspace)
  const projectOrganization = project && /^\/projects\/(?:new|organization)\/([^/]+)$/.exec(project)?.[1]
  const independent = workspace === '/independent' || project === '/projects/independent'
  const organizations = directory.state === 'ready' ? directory.data : []
  return <Shell workspace={independent ? 'Independent' : 'BuildTrace'} page={notifications ? 'Notifications' : dashboard || report ? 'Reporting' : project ? 'Projects' : workspace ? 'Workspaces' : account ? 'Account' : 'Account access'} mode={account ? 'account' : 'public'}
    workspaceControl={account ? <WorkspaceSelector organizations={organizations} id={projectOrganization || (selected ? selected.id : undefined)}
      independent={independent} choose={(next) => navigate(project && next !== '/organizations'
        ? projectListPath(organizationContext(next)?.id ?? null) : next)} status={directory.state} /> : undefined}
    navigation={account ? [
      { label: 'My work', icon: 'projects', current: dashboard === '/dashboard', action: () => navigate('/dashboard') },
      { label: 'Workspaces', icon: 'building', current: Boolean(workspace), action: () => navigate('/organizations') },
      { label: 'Projects', icon: 'projects', current: Boolean(project), action: () => navigate('/projects') },
      { label: 'Account settings', icon: 'lock', current: protectedPage && !workspace && !project && !dashboard && !notifications && !report, action: () => navigate('/account') },
    ] : undefined}
    notification={account && notificationEnabled && <Button variant="quiet" icon="bell" aria-current={notifications ? 'page' : undefined}
      aria-label={unread === undefined ? 'Notifications' : `Notifications, ${unread} unread`}
      onClick={() => { refreshCount(); navigate('/notifications') }}>{unread ? (unread > 99 ? '99+' : unread) : null}</Button>}
    account={account && <details className="account-menu">
      <summary>Account</summary><div className="account-menu-popover">
        <p>{account.email}</p><a href="/account" onClick={(event) => {
          follow(event, '/account')
          if (event.defaultPrevented) {
            const menu = event.currentTarget.closest('details')
            menu?.removeAttribute('open')
            menu?.querySelector('summary')?.focus()
          }
        }}>Account settings</a>
        <Button variant="quiet" onClick={() => finish('Signed out on this device.')}>Sign out</Button>
      </div>
    </details>}>
    {demo && <p className="demonstration-note"><strong>Restricted demonstration</strong> <span>{deployment?.portfolio ? 'Read-only sample workspace.' : 'Real application services with synthetic data.'}</span></p>}
    {notifications && account ? <div className="org-workspace" tabIndex={-1} key={account.id + ':notifications'}>
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading notifications" />}>
        <NotificationArea api={controller.notifications} link={link} refreshCount={refreshCount} />
      </Suspense></RouteErrorBoundary>
    </div> : report && account ? <div className="org-workspace" tabIndex={-1} key={account.id + ':' + report}>
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading reports" />}>
        <ReportArea project={report.slice('/reports/'.length)} api={controller.reports} projects={controller.projects} />
      </Suspense></RouteErrorBoundary>
    </div> : dashboard && account ? <div className="org-workspace" tabIndex={-1} key={account.id + ':' + path}>
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading dashboard" />}>
        <DashboardArea path={dashboard} api={controller.reporting} link={link} />
      </Suspense></RouteErrorBoundary>
    </div> : workspace ? <div className="org-workspace" tabIndex={-1} key={path}>
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading workspace" />}><WorkspaceArea path={workspace} api={controller.organizations} directory={directory} link={link}
        navigate={navigate} refresh={refreshWorkspaces} claimed={() => finish('Invitation claimed. Sign in with your new password.')} /></Suspense></RouteErrorBoundary>
    </div> : project && account ? <div className="org-workspace" tabIndex={-1} key={account.id + path}>
      <RouteErrorBoundary><Suspense fallback={<Skeleton label="Loading projects" />}><ProjectArea path={project} api={controller.projects} github={controller.github} organizationApi={controller.organizations} accountId={account.id} organizations={organizations}
        directoryState={directory.state} link={link} navigate={navigate} /></Suspense></RouteErrorBoundary>
    </div> : <article className="account-sheet" key={path + ':' + view}>
      <h1 tabIndex={-1}>{title}</h1>
      {session.state === 'expired' && <p role="status" className="account-note">Your session ended. Sign in again to continue.</p>}
      {notice && <p role="status" className="account-note">{notice}</p>}
      {protectedPage && !account && session.state === 'signed-out' && route !== '/' &&
        <p className="account-instruction">Sign in to continue.</p>}
      {body}
      {!account && view !== '/login' && view !== '/register' && <footer>{link('/login', 'Back to sign in')}</footer>}
      {account && view !== '/account' && view !== '/' && <footer>{link('/account', 'Back to account settings')}</footer>}
    </article>}
  </Shell>
}

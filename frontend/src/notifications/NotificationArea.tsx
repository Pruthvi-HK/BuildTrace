import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { roleLabel } from '../api/contracts'
import type { Route } from '../account/routes'
import { ReadError } from '../organizations/controls'
import { useWorkspaceRead, workspaceMessage } from '../organizations/state'
import { Button, Skeleton } from '../ui/Primitives'
import { categories, isNotificationKind, noticePath } from './api'
import type { Cursor, Kind, Notice, NotificationApi } from './api'
import './notifications.css'

const format = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const deadlineFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeZone: 'UTC' })
function toCursor(row: Notice): Cursor { return { created: row.created, id: row.id } }

export function NotificationArea({ api, link, refreshCount }: {
  api: NotificationApi; link: (path: Route, label: string) => ReactNode; refreshCount: () => void
}) {
  const [unread, setUnread] = useState(false)
  const [category, setCategory] = useState<Kind | ''>('')
  const [pages, setPages] = useState<Cursor[]>([])
  const [revision, setRevision] = useState(0)
  const [notice, setNotice] = useState('')
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState(false)
  const heading = useRef<HTMLHeadingElement>(null)
  const pending = useRef<AbortController | null>(null)
  const load = useCallback((signal: AbortSignal) => api.list(unread, category || false, pages.at(-1), signal), [api, unread, category, pages])
  const result = useWorkspaceRead(load, revision)
  const reload = () => setRevision((value) => value + 1)

  useEffect(() => () => pending.current?.abort(), [])
  async function mark(row?: Notice) {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    setBusy(true)
    setFailure('')
    setNotice('')
    try {
      if (row) await api.read(row, controller.signal)
      else {
        const current = await api.list(true, false, undefined, controller.signal)
        if (current.items[0]) await api.readAll(toCursor(current.items[0]), controller.signal)
        controller.signal.throwIfAborted()
        setPages([])
      }
      controller.signal.throwIfAborted()
      setNotice(row ? 'Notification marked as read.' : 'Unread notifications marked as read.')
      heading.current?.focus()
      reload()
      refreshCount()
    } catch (error) {
      if (!controller.signal.aborted) setFailure(workspaceMessage(error))
    } finally {
      if (!controller.signal.aborted) setBusy(false)
      pending.current = null
    }
  }

  return <section className="notification-centre">
    <header className="org-heading notification-heading">
      <h1 ref={heading} tabIndex={-1}>Notifications</h1>
      <Button variant="quiet" disabled={busy || result.state !== 'ready'} onClick={() => void mark()}>Mark all as read</Button>
    </header>
    <div className="notification-filters">
      <label>Read state<select value={unread ? 'unread' : 'all'} disabled={busy} onChange={(event) => {
        setUnread(event.target.value === 'unread'); setPages([])
      }}><option value="all">All notifications</option><option value="unread">Unread</option></select></label>
      <label>Category<select value={category} disabled={busy} onChange={(event) => {
        const value = event.target.value
        setCategory(isNotificationKind(value) ? value : ''); setPages([])
      }}><option value="">All categories</option>{Object.entries(categories).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
    </div>
    {result.state === 'ready' && (pages.length > 0 || result.data.more) &&
      <nav className="notification-pagination" aria-label="Notification pages">
        {pages.length > 0 && <Button variant="quiet" disabled={busy} onClick={() => { heading.current?.focus(); setPages(pages.slice(0, -1)) }}>Previous</Button>}
        {result.data.more && <Button variant="quiet" disabled={busy} onClick={() => {
          const last = result.data.items.at(-1)
          if (last) { heading.current?.focus(); setPages([...pages, toCursor(last)]) }
        }}>Next</Button>}
      </nav>}
    {notice && <p role="status">{notice}</p>}
    {failure && <p role="alert">{failure}</p>}
    {result.state === 'loading' && <Skeleton label="Loading notifications" />}
    {result.state === 'error' && <ReadError error={result.error} retry={reload} />}
    {result.state === 'ready' && <>
      {result.data.items.length ? <ol className="notification-register">
        {result.data.items.map((row) => <li key={row.id} className={row.read ? '' : 'notification-unread'}>
          <div><p className="notification-project">{row.projectName}</p>
            {link(noticePath(row), row.title)}
            <p>{row.kind === 'task_assigned' && row.mode ? `Assigned by the ${roleLabel(row.mode, 'leader')}` : categories[row.kind]}{!row.read && <strong>Unread</strong>}</p>
          </div>
          <div className="notification-meta">
            <div className={row.deadline ? 'notification-dates' : undefined}>
              {row.deadline && <span>Due <time dateTime={row.deadline}>{deadlineFormat.format(new Date(row.deadline))}</time></span>}
              <span>{row.deadline && 'Recorded '}<time dateTime={row.occurred}>{format.format(new Date(row.occurred))}</time></span>
            </div>
            {!row.read && <Button variant="quiet" disabled={busy} onClick={() => void mark(row)} aria-label={`Mark ${row.title} as read`}>Mark as read</Button>}
          </div>
        </li>)}
      </ol> : <p>{unread ? 'No unread notifications.' : category ? 'No notifications in this category.' : 'No notifications yet.'}</p>}

    </>}
  </section>
}

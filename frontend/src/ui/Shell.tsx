import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Icon } from './Icon'
import type { IconName } from './Icon'
import { IconButton } from './Primitives'

type Theme = 'light' | 'dark'
type Destination = { label: string; icon: IconName; current: boolean; action: () => void }

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem('buildtrace-theme')
    if (saved === 'light' || saved === 'dark') return saved
  } catch {
    // Appearance remains available even where storage is blocked.
  }
  return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function Shell({ workspace, page, navigation, workspaceControl, notification, account, mode, children }: {
  workspace: string
  page: string
  navigation?: Destination[]
  workspaceControl?: ReactNode
  notification?: ReactNode
  account?: ReactNode
  mode?: 'account' | 'public'
  children: ReactNode
}) {
  const main = useRef<HTMLElement>(null)
  const [theme, setTheme] = useState(initialTheme)
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem('buildtrace-theme', theme) } catch { /* Optional preference. */ }
  }, [theme])

  const links = navigation?.map((item) => (
    <button type="button" key={item.label} className="navigation-item"
      aria-current={item.current ? 'page' : undefined}
      onClick={item.action}>
      <Icon name={item.icon} />{item.label}
    </button>
  ))
  const brand = <span className="brand"><span className="brand-icon" aria-hidden="true" />BuildTrace</span>

  return <div className={mode ? `app-shell shell-${mode}` : 'app-shell'}>
    <a href="#main-content" className="skip-link" onClick={(event) => {
      event.preventDefault()
      main.current?.focus()
    }}>Skip to content</a>
    <aside className="rail">
      {brand}
      {workspaceControl}
      {navigation && <nav aria-label="Main navigation" className="rail-nav">{links}</nav>}
    </aside>
    <div className="app-main">
      <header className="topbar" onKeyDown={(event) => {
        if (event.key !== 'Escape' || !(event.target instanceof Element)) return
        const disclosure = event.target.closest<HTMLDetailsElement>('details[open]')
        if (!disclosure) return
        event.preventDefault()
        disclosure.open = false
        disclosure.querySelector('summary')?.focus()
      }}>
        <div className="topbar-start">
          <div className="mobile-brand">{brand}</div>
          {navigation && <details className="mobile-navigation">
            <summary aria-label="Open navigation"><Icon name="menu" /></summary>
            <div className="mobile-menu">
              {workspaceControl}
              <nav aria-label="Mobile navigation">{navigation.map((item) => (
                <button type="button" key={item.label} className="navigation-item"
                  aria-current={item.current ? 'page' : undefined}
                  onClick={(event) => {
                    item.action()
                    const details = event.currentTarget.closest('details')
                    details?.removeAttribute('open')
                    details?.querySelector('summary')?.focus()
                  }}>
                  <Icon name={item.icon} />{item.label}
                </button>
              ))}</nav>
            </div>
          </details>}
          <nav className="breadcrumbs" aria-label="Breadcrumb">
            <span>{workspace}</span><Icon name="chevron" /><span aria-current="page">{page}</span>
          </nav>
        </div>
        <div className="topbar-end">
          <IconButton icon={theme === 'dark' ? 'sun' : 'moon'}
            label={theme === 'dark' ? 'Use light theme' : 'Use dark theme'}
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} />
          {notification}
          {account}
        </div>
      </header>
      <main ref={main} id="main-content" tabIndex={-1} className="page">{children}</main>
    </div>
  </div>
}

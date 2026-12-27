import { useId, useLayoutEffect, useRef } from 'react'
import type { ComponentPropsWithRef, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'
import { Icon } from './Icon'
import type { IconName } from './Icon'

export function Button({
  variant = 'secondary', icon, children, className = '', ...props
}: ComponentPropsWithRef<'button'> & {
  variant?: 'primary' | 'secondary' | 'quiet' | 'danger'
  icon?: IconName
}) {
  return <button type="button" className={`button button--${variant} ${className}`} {...props}>
    {icon && <Icon name={icon} />}{children}
  </button>
}

export function IconButton({
  icon, label, ...props
}: Omit<ComponentPropsWithRef<'button'>, 'children'> & { icon: IconName; label: string }) {
  return <Button variant="quiet" icon={icon} className="button--icon" aria-label={label}
    title={label} {...props} />
}

export function Badge({ tone, children }: {
  tone: 'active' | 'neutral' | 'warning' | 'info' | 'danger'; children: ReactNode
}) {
  return <span className={`badge badge--${tone}`}><span aria-hidden="true" />{children}</span>
}

export function SearchInput({ label, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string }) {
  return <label className="search-field">
    <Icon name="search" /><span className="sr-only">{label}</span>
    <input type="search" placeholder={label} {...props} />
  </label>
}

export function SelectField({ label, children, ...props }: SelectHTMLAttributes<HTMLSelectElement> & {
  label: string
}) {
  return <label className="select-field">
    <span className="sr-only">{label}</span>
    <select {...props}>{children}</select>
    <Icon name="down" />
  </label>
}

export function StatePanel({ icon, title, description, action, error = false, heading = 'h2' }: {
  icon: IconName; title: string; description: string; action?: ReactNode; error?: boolean
  heading?: 'h2' | 'h3'
}) {
  const Heading = heading
  return <div className="state-panel" role={error ? 'alert' : undefined}>
    <span className="state-icon"><Icon name={icon} /></span>
    <Heading>{title}</Heading><p>{description}</p>{action}
  </div>
}

export function Skeleton({ label }: { label: string }) {
  return <div className="skeleton" role="status" aria-label={label}>
    {[0, 1, 2].map((line) => (
      <div key={line} className="skeleton-line" aria-hidden="true">
        <span /><span /><span />
      </div>
    ))}
  </div>
}

export function Dialog({ title, children, onClose, drawer = false }: {
  title: string; children: ReactNode; onClose: () => void; drawer?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const headingId = useId()
  useLayoutEffect(() => {
    const dialog = ref.current
    const trigger = document.activeElement
    dialog?.showModal()
    return () => {
      dialog?.close()
      if (trigger instanceof HTMLElement && trigger.isConnected) {
        trigger.focus()
      } else if (document.activeElement === document.body && dialog?.isConnected) {
        dialog.closest('main')?.focus()
      }
    }
  }, [])
  return <dialog ref={ref} className={drawer ? 'dialog drawer' : 'dialog'}
    aria-labelledby={headingId} onCancel={(event) => { event.preventDefault(); onClose() }}>
    <header className="dialog-header">
      <h2 id={headingId}>{title}</h2>
      <IconButton icon="close" label="Close dialog" onClick={onClose} />
    </header>
    {children}
  </dialog>
}

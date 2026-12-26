import { useLayoutEffect, useId, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { Button } from '../ui/Primitives'
import { accountMessage } from './api'

export type Field = {
  name: string; label: string; type: 'email' | 'password' | 'token' | 'confirmation' | 'text' | 'select' | 'textarea' | 'date' | 'number' | 'choices';
  autocomplete?: string; min?: number; max?: number; pattern?: string
  initial?: string; optional?: boolean; options?: readonly { value: string; label: string }[]
  selected?: string; onSelect?: (value: string) => void
}

function FormField({ field, invalid, visible, toggle }: { field: Field; invalid: string | undefined; visible: boolean; toggle: () => void }) {
  const id = useId()
  if (field.type === 'confirmation') return <label className="check-field">
    <input name={field.name} type="checkbox" required />{field.label}
  </label>
  if (field.type === 'choices') return <fieldset className="choice-list"><legend>{field.label}</legend>
    {field.options?.map((option) => <label className="check-field" key={option.value}>
      <input type="checkbox" name={field.name} value={option.value} />{option.label}
    </label>)}
  </fieldset>
  if (field.type === 'select') return <label className="field">{field.label}
    <select name={field.name} defaultValue={field.selected === undefined ? field.initial : undefined}
      value={field.selected} onChange={field.onSelect && ((event) => field.onSelect?.(event.target.value))}
      required={field.initial === undefined && field.selected === undefined}>
      {field.options?.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select>
  </label>
  if (field.type === 'textarea') return <label className="field">{field.label}
    <textarea name={field.name} defaultValue={field.initial} maxLength={field.max} rows={5} />
  </label>
  return <div className="field">
    <label htmlFor={id}>{field.label}</label>
    <div className={field.type === 'password' ? 'password-control' : undefined}>
      <input id={id} name={field.name} type={field.type === 'password' && visible ? 'text' : field.type === 'token' ? 'password' : field.type}
        defaultValue={field.initial} autoComplete={field.autocomplete} required={!field.optional}
        min={field.type === 'number' ? field.min : undefined} max={field.type === 'number' ? field.max : undefined}
        minLength={field.min} maxLength={field.max} pattern={field.pattern}
        aria-invalid={Boolean(invalid)} aria-describedby={invalid ? id + '-error' : undefined} />
      {field.type === 'password' && <Button variant="quiet" aria-label={(visible ? 'Hide ' : 'Show ') + field.label.toLowerCase()}
        onClick={toggle}>{visible ? 'Hide' : 'Show'}</Button>}
    </div>
    {invalid && <span id={id + '-error'} className="account-error">{invalid}</span>}
  </div>
}

export function AccountForm({ fields, action, run, operation, dangerous = false, formatError, onEdit }: {
  fields: Field[]; action: string; run: (data: FormData, signal: AbortSignal) => Promise<void>;
  operation?: 'login' | 'register' | 'request'; dangerous?: boolean
  formatError?: (error: unknown) => string; onEdit?: () => void
}) {
  const active = useRef<AbortController | null>(null)
  useLayoutEffect(() => () => active.current?.abort(), [])
  const [busy, setBusy] = useState(false)
  const [visibleField, setVisibleField] = useState<string>()
  const [error, setError] = useState('')
  const [invalid, setInvalid] = useState<string>()
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (active.current) return
    const form = event.currentTarget
    const data = new FormData(form)
    const blankPassword = fields.find((field) => field.autocomplete === 'new-password' &&
      !String(data.get(field.name) ?? '').trim())
    if (blankPassword) {
      setInvalid(blankPassword.name)
      const input = form.elements.namedItem(blankPassword.name)
      if (input instanceof HTMLElement) input.focus()
      return
    }
    const submission = new AbortController()
    active.current = submission
    setInvalid(undefined)
    setVisibleField(undefined)
    setBusy(true)
    setError('')
    try {
      await run(data, submission.signal)
    } catch (failure) {
      if (!submission.signal.aborted) setError(formatError ? formatError(failure) : accountMessage(failure, operation))
    } finally {
      for (const field of fields) {
        const input = form.elements.namedItem(field.name)
        if (input instanceof HTMLInputElement && (field.type === 'password' || field.type === 'token')) {
          input.value = ''
        }
      }
      active.current = null
      if (!submission.signal.aborted) setBusy(false)
    }
  }
  return <form className="account-form" onSubmit={submit} onChange={onEdit} aria-busy={busy}>
    <fieldset disabled={busy}>
      {fields.map((field) => <FormField key={field.name} field={field} visible={visibleField === field.name}
        toggle={() => setVisibleField(visibleField === field.name ? undefined : field.name)}
        invalid={invalid === field.name ? 'Enter a password that includes a non-space character.' : undefined} />)}
      {error && <p role="alert" className="account-error">{error}</p>}
      <Button type="submit" variant={dangerous ? 'danger' : 'primary'}>{busy ? 'Working…' : action}</Button>
    </fieldset>
  </form>
}

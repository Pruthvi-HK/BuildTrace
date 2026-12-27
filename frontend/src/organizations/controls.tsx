import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { AccountForm } from '../account/AccountForm'
import type { Field } from '../account/AccountForm'
import { Button, Dialog, StatePanel } from '../ui/Primitives'
import { workspaceMessage } from './state'

export type Operation = {
  title: string
  description?: string
  subject?: string
  fields?: Field[]
  dangerous?: boolean
  run: (data: FormData, signal: AbortSignal) => Promise<void>
}

export function ReadError({ error, retry }: { error: unknown; retry: () => void }) {
  return <StatePanel icon="info" title="Could not load records" description={workspaceMessage(error)} error
    action={<Button onClick={retry}>Reload</Button>} />
}

export function OperationDialog({ operation, close, formatError = workspaceMessage }: {
  operation: Operation; close: () => void; formatError?: (error: unknown) => string
}) {
  const [edited, setEdited] = useState(false)
  const [discard, setDiscard] = useState(false)
  const [pending, setPending] = useState(false)
  const keepEditing = useRef<HTMLButtonElement>(null)
  const cancel = useRef<HTMLButtonElement>(null)
  const wasDiscarding = useRef(false)
  useLayoutEffect(() => {
    if (discard) keepEditing.current?.focus()
    else if (wasDiscarding.current) cancel.current?.focus()
    wasDiscarding.current = discard
  }, [discard])
  useEffect(() => {
    if (!edited) return
    const warn = (event: BeforeUnloadEvent) => event.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [edited])
  function requestClose() {
    if (pending) return
    if (discard) setDiscard(false)
    else if (edited) setDiscard(true)
    else close()
  }
  return <Dialog title={operation.title} onClose={requestClose}>
    {operation.subject && <p className="org-subject">{operation.subject}</p>}
    {operation.description && <p>{operation.description}</p>}
    <div hidden={discard}>
      <AccountForm fields={operation.fields ?? []} action={operation.title} run={async (data, signal) => {
        setPending(true)
        try { await operation.run(data, signal) }
        finally { if (!signal.aborted) setPending(false) }
      }} dangerous={operation.dangerous}
        formatError={formatError} onEdit={() => setEdited(true)} />
      <Button ref={cancel} variant="quiet" onClick={requestClose} disabled={pending}>Cancel</Button>
    </div>
    {discard && <div className="org-discard" role="group" aria-label="Discard changes">
      <p>Discard your unsaved changes?</p>
      <Button ref={keepEditing} onClick={() => setDiscard(false)}>Keep editing</Button>{' '}
      <Button variant="danger" onClick={close}>Discard changes</Button>
    </div>}
  </Dialog>
}

export function RecordCell({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return <td role="cell" className={className}><span className="org-cell-label" aria-hidden="true">{label}</span>{children}</td>
}

export function Register({ headings, children, label }: { headings: string[]; children: ReactNode; label: string }) {
  return <div className="org-register">
    <table role="table">
      <caption className="sr-only">{label}</caption>
      <thead role="rowgroup"><tr role="row">{headings.map((heading) => <th role="columnheader" scope="col" key={heading}>{heading}</th>)}</tr></thead>
      <tbody role="rowgroup">{children}</tbody>
    </table>
  </div>
}

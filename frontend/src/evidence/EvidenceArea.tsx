import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { ApiError } from '../api/client'
import type { ProjectMember } from '../projects/api'
import { projectPath } from '../projects/routes'
import type { ProjectRoute } from '../projects/routes'
import { OperationDialog, RecordCell, Register } from '../organizations/controls'
import type { Operation } from '../organizations/controls'
import { useWorkspaceRead } from '../organizations/state'
import { Button, Dialog, Skeleton } from '../ui/Primitives'
import type { workApi } from '../work/api'
import { allowedExtensions, attachmentError, pageSize, reviewInput, reviewLabels, saveAttachment, submissionForm } from './api'
import type { Attachment, Decision, Submission, evidenceApi } from './api'
import './evidence.css'

export type EvidenceContext = {
  api: ReturnType<typeof evidenceApi>; projectId: string; members: ProjectMember[]; self: ProjectMember; writable: boolean;
  taskApi?: ReturnType<typeof workApi>['task'];
  link: (path: ProjectRoute, label: string) => ReactNode; navigate: (path: ProjectRoute) => void;
}
const time = (value: string) => new Date(value).toLocaleString()
const submissionPath = (project: string, item: string): ProjectRoute => `/projects/${project}/submissions/${item}`
const queuePath = (project: string, task: string): ProjectRoute => `/projects/${project}/review-queue/${task}`
const taskPath = (project: string, task: string): ProjectRoute => `/projects/${project}/tasks/${task}`
const name = (ctx: EvidenceContext, user: string) => ctx.members.find((member) => member.userId === user)?.email ?? user
function failure(error: unknown) {
  if (error instanceof ApiError) {
    switch (error.code) {
      case 'evidence_review_conflict': return 'A review is already recorded for this submission. Close this form to read the recorded decision.'
      case 'evidence_upload_unavailable': return 'The upload service or scanner could not accept this submission. Check the submission register before trying again.'
      case 'evidence_file_unavailable': return 'The attachment is unavailable.'
      case 'evidence_feedback_required': return 'Enter feedback for this decision, up to 5,000 characters.'
    }
    if (error.status === 413) return 'The attachments exceed the configured upload limits.'
    if (error.status === 415) return 'The server rejected the attachment type or contents.'
    return error.message
  }
  return 'BuildTrace could not finish this action.'
}
function ReadFailure({ error, retry }: { error: unknown; retry: () => void }) {
  return <div className="evidence-feedback"><p role="alert">{failure(error)}</p><Button onClick={retry}>Refresh records</Button></div>
}
function Pages({ offset, total, change }: { offset: number; total: number; change: (offset: number) => void }) {
  if (!offset && total <= pageSize) return null
  return <nav className="inline work-pages" aria-label="Evidence pages">
    <Button disabled={offset === 0} onClick={() => change(Math.max(0, offset - pageSize))}>Previous</Button>
    <span>{offset < total ? `${offset + 1}–${Math.min(offset + pageSize, total)} of ${total}` : 'No records on this page'}</span>
    <Button disabled={offset + pageSize >= total} onClick={() => change(offset + pageSize)}>Next</Button>
  </nav>
}
function UploadDialog({ ctx, taskId, close, refresh, resubmit }: {
  ctx: EvidenceContext; taskId: string; close: () => void; refresh: () => void; resubmit: boolean
}) {
  const [explanation, setExplanation] = useState('')
  const [files, setFiles] = useState<File[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [discard, setDiscard] = useState(false)
  const [uncertain, setUncertain] = useState(false)
  const active = useRef<AbortController | null>(null)
  const dirty = Boolean(explanation || files.length)
  const reconcile = useCallback((signal: AbortSignal) => uncertain ? ctx.api.list(ctx.projectId, taskId, 0, signal) : Promise.resolve(null),
    [uncertain, ctx.api, ctx.projectId, taskId])
  const [recheck, setRecheck] = useState(0)
  const recent = useWorkspaceRead(reconcile, recheck)
  useLayoutEffect(() => () => active.current?.abort(), [])
  useEffect(() => {
    if (!dirty && !busy) return
    const warn = (event: BeforeUnloadEvent) => event.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty, busy])
  const title = resubmit ? 'Submit new evidence' : 'Submit evidence'
  function requestClose() {
    if (active.current) return
    if (dirty) setDiscard(true)
    else close()
  }
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (active.current || uncertain) return
    const validation = attachmentError(files)
    if (validation || !explanation.trim()) { setError(validation ?? 'Enter a work explanation.'); return }
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setError('')
    try {
      const saved = await ctx.api.submit(ctx.projectId, taskId, submissionForm(explanation, files), controller.signal)
      controller.signal.throwIfAborted()
      ctx.navigate(submissionPath(ctx.projectId, saved.id))
    } catch (reason) {
      if (controller.signal.aborted) return
      if (reason instanceof ApiError && (reason.kind === 'network' || reason.kind === 'invalid-response' || (reason.status ?? 0) >= 500)) {
        setUncertain(true)
        refresh()
        setError('Submission could not be confirmed. Check the register for a new record before trying again.')
      } else setError(failure(reason))
    } finally {
      active.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }
  return <Dialog title={title} drawer onClose={requestClose}>
    <p>{resubmit ? 'This creates a separate submission. Earlier evidence and feedback remain in the task history.' :
      'Explain the work and attach supporting files if needed.'}</p>
    <form className="account-form" aria-busy={busy} hidden={discard} onSubmit={submit}>
      <fieldset disabled={busy}>
        <label className="field">Work explanation<textarea required maxLength={5000} rows={5} value={explanation}
          onChange={(event) => setExplanation(event.target.value)} /></label>
        <label className="evidence-picker"><span>Add attachments</span><input className="sr-only" type="file" multiple accept={allowedExtensions.join(',')}
          aria-describedby="evidence-file-guidance" onChange={(event) => {
            const selected = Array.from(event.currentTarget.files ?? [])
            event.currentTarget.value = ''
            const next = files.concat(selected.filter((item) => !files.some((f) =>
              f.name === item.name && f.size === item.size && f.lastModified === item.lastModified)))
            const error = attachmentError(next)
            setError(error ?? '')
            if (!error) setFiles(next)
          }} /></label>
        <p id="evidence-file-guidance">PDF, PNG, JPEG, or TXT. Default limits are five files, 10 MiB per file and 30 MiB in total.</p>
        {files.length > 0 && <ul className="evidence-records" aria-label="Files selected for upload">
          {files.map((file, i) => <li key={i}><span>{file.name}</span><Button variant="quiet"
            aria-label={`Remove ${file.name}`} onClick={() => setFiles(files.filter((_, index) => i !== index))}>Remove</Button></li>)}
        </ul>}
        {error && <p className="account-error" role="alert">{error}</p>}
        {uncertain && <section className="evidence-group">
          <h3>Latest submissions</h3>
          {recent.state === 'loading' && <Skeleton label="Checking for a saved submission" />}
          {recent.state === 'error' && <ReadFailure error={recent.error} retry={() => setRecheck((n) => n + 1)} />}
          {recent.state === 'ready' && recent.data && <>
            <ul className="evidence-records">{recent.data.items.slice(0, 5).map((item) => <li key={item.id}>
              <span>{item.explanation}<small>{time(item.created)} · {item.files.length} attachments</small></span>
            </li>)}</ul>
            {!recent.data.items.length && <p>No submissions found.</p>}
            <Button variant="quiet" onClick={() => setUncertain(false)}>Continue with this draft</Button>
          </>}
        </section>}
        {busy && <p role="status">Submitting evidence. Attachments may be checked before the server confirms the submission.</p>}
        <div className="inline"><Button type="submit" variant="primary" disabled={uncertain}>{busy ? 'Submitting…' : title}</Button>
          <Button onClick={requestClose}>Cancel</Button></div>
      </fieldset>
      {busy && <Button variant="quiet" onClick={() => {
        active.current?.abort()
        setBusy(false)
        setUncertain(true)
        refresh()
        setError('The request was cancelled here. Check the register to see whether the server saved the submission.')
      }}>Cancel upload request</Button>}
    </form>
    {discard && <div role="group" aria-label="Discard evidence draft">
      <p>Discard your explanation and selected attachments?</p>
      <div className="inline"><Button onClick={() => setDiscard(false)}>Keep editing</Button>
        <Button variant="danger" onClick={close}>Discard draft</Button></div>
    </div>}
  </Dialog>
}
export function TaskEvidence({ ctx, taskId, assignee }: { ctx: EvidenceContext; taskId: string; assignee?: string }) {
  const [open, setOpen] = useState(false)
  return <section className="org-section evidence-section">
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Evidence</summary>
      {open && <TaskEvidenceRegister ctx={ctx} taskId={taskId} assignee={assignee} />}
    </details>
  </section>
}
function TaskEvidenceRegister({ ctx, taskId, assignee }: { ctx: EvidenceContext; taskId: string; assignee?: string }) {
  const [offset, setOffset] = useState(0)
  const [revision, setRevision] = useState(0)
  const [upload, setUpload] = useState(false)
  const { api, projectId, self } = ctx
  const refresh = () => setRevision((n) => n + 1)
  const load = useCallback((signal: AbortSignal) => api.list(projectId, taskId, offset, signal), [api, projectId, taskId, offset])
  const rows = useWorkspaceRead(load, revision)
  const maySubmit = ctx.writable && assignee === self.userId && self.role !== 'faculty_mentor'
  return <>
    <div className="org-section-heading evidence-heading"><h3>Submissions</h3>
      <div className="inline">
        {self.role !== 'student' && ctx.link(queuePath(projectId, taskId), 'Review queue for this task')}
        <Button variant="quiet" onClick={refresh}>Refresh evidence</Button>
        {rows.state === 'ready' && maySubmit && <Button variant="primary" onClick={() => setUpload(true)}>Submit evidence</Button>}
      </div>
    </div>
    {rows.state === 'loading' && <Skeleton label="Loading submissions" />}
    {rows.state === 'error' && <ReadFailure error={rows.error} retry={refresh} />}
    {rows.state === 'ready' && <>
      {rows.data.items.length ? <Register label="Task evidence submissions" headings={['Submission', 'Submitter', 'Submitted', 'Review', 'Files']}>
        {rows.data.items.map((item) => <tr role="row" key={item.id}>
          <th role="rowheader" scope="row">{ctx.link(submissionPath(projectId, item.id), item.explanation.slice(0, 110) + (item.explanation.length > 110 ? '…' : ''))}</th>
          <RecordCell label="Submitter">{name(ctx, item.submitter)}</RecordCell>
          <RecordCell label="Submitted"><time dateTime={item.created}>{time(item.created)}</time></RecordCell>
          <RecordCell label="Review" className="evidence-review-cell">{reviewLabels[item.state]}</RecordCell><RecordCell label="Files">{item.files.length}</RecordCell>
        </tr>)}
      </Register> : <p>{offset ? 'No submissions on this page.' : 'No evidence has been submitted.'}</p>}
      <Pages offset={offset} total={rows.data.total} change={setOffset} />
    </>}
    {upload && <UploadDialog ctx={ctx} taskId={taskId} close={() => setUpload(false)} refresh={refresh} resubmit={false} />}
  </>
}
function Attachments({ ctx, item }: { ctx: EvidenceContext; item: Submission }) {
  const [working, setWorking] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const active = useRef<AbortController | null>(null)
  useLayoutEffect(() => () => active.current?.abort(), [])
  async function download(file: Attachment) {
    if (active.current) return
    const request = new AbortController()
    active.current = request
    setWorking(file.id)
    setError('')
    setNotice('')
    try {
      const result = await ctx.api.download(ctx.projectId, item.id, file, request.signal)
      request.signal.throwIfAborted()
      saveAttachment(result.blob, result.name)
      setNotice('Download handed to your browser.')
    } catch (error) {
      if (!request.signal.aborted) setError(failure(error))
    } finally {
      active.current = null
      if (!request.signal.aborted) setWorking('')
    }
  }
  return <section className="evidence-group">
    <h3>Attachments</h3>
    {item.files.length ? <ul className="evidence-records">{item.files.map((file) => <li key={file.id}>
      <div><strong>{file.name}</strong><small>{file.bytes.toLocaleString()} bytes · {file.scan === 'clean' ? 'Scanner approved' : 'Not scanned'}</small></div>
      <Button aria-label={`Download ${file.name}`} disabled={Boolean(working)} onClick={() => void download(file)}>
        {working === file.id ? 'Downloading…' : 'Download'}
      </Button>
    </li>)}</ul> : <p>No files attached.</p>}
    {error && <p className="account-error" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>
}
export function SubmissionDetail({ ctx, submissionId }: { ctx: EvidenceContext; submissionId: string }) {
  const [revision, setRevision] = useState(0)
  const [operation, setOperation] = useState<Operation>()
  const [upload, setUpload] = useState(false)
  const [notice, setNotice] = useState('')
  const { api, projectId, self } = ctx
  const refresh = () => setRevision((n) => n + 1)
  const load = useCallback((signal: AbortSignal) => api.detail(projectId, submissionId, signal), [api, projectId, submissionId])
  const loadHistory = useCallback((signal: AbortSignal) => api.history(projectId, submissionId, signal), [api, projectId, submissionId])
  const read = useWorkspaceRead(load, revision)
  const history = useWorkspaceRead(loadHistory, revision)
  const item = read.state === 'ready' ? read.data : null
  const taskId = item?.taskId
  const taskApi = ctx.taskApi
  const loadTask = useCallback((signal: AbortSignal) => taskId && taskApi ? taskApi(projectId, taskId, signal) : Promise.resolve(null),
    [taskId, taskApi, projectId])
  const task = useWorkspaceRead(loadTask, revision)
  const reviewable = ctx.writable && item && self.role !== 'student' && item.submitter !== self.userId && item.state === 'submitted' &&
    history.state === 'ready' && !history.data.length
  function decide(decision: Decision, item: Submission) {
    const action = decision === 'approved' ? 'Approve evidence' : decision === 'rejected' ? 'Reject evidence' : 'Request changes'
    setOperation({ title: action, subject: `Submission from ${time(item.created)}`, dangerous: decision === 'rejected',
      description: `This records a final decision for submission ${item.id}. The task status and previous records stay intact.`,
      fields: [{ name: 'feedback', label: decision === 'approved' ? 'Feedback (optional)' : 'Feedback (required)', type: 'textarea', max: 5000 }],
      run: async (data, signal) => {
        try {
          await api.decide(projectId, item.id, reviewInput(decision, String(data.get('feedback') ?? '')), signal)
          signal.throwIfAborted()
          setOperation(undefined)
          setNotice(`${reviewLabels[decision]} decision recorded.`)
          refresh()
        } catch (error) {
          if (error instanceof ApiError && error.status === 409) refresh()
          throw error
        }
      },
    })
  }
  return <section className="org-section evidence-section">
    <div className="org-section-heading"><h2>Evidence inspection</h2><Button variant="quiet" onClick={refresh}>Refresh evidence</Button></div>
    {!ctx.writable && <p>Evidence history is read-only for this project.</p>}
    {notice && <p role="status">{notice}</p>}
    {read.state === 'loading' && <Skeleton label="Loading submission" />}
    {read.state === 'error' && <ReadFailure error={read.error} retry={refresh} />}
    {item && <>
      <div className="evidence-meta">
        {ctx.link(taskPath(projectId, item.taskId), task.state === 'ready' && task.data ? task.data.title : 'Open task')}
        <strong>{reviewLabels[item.state]}</strong>
        <span>{name(ctx, item.submitter)}</span><time dateTime={item.created}>{time(item.created)}</time>
      </div>
      <details><summary>Submission ID</summary><p className="project-account-id">{item.id}</p></details>
      <p className="project-description evidence-explanation">{item.explanation}</p>
      <Attachments ctx={ctx} item={item} />
      <section className="evidence-group project-trace"><h3>Recorded review</h3>
        {history.state === 'loading' && <Skeleton label="Loading recorded review" />}
        {history.state === 'error' && <ReadFailure error={history.error} retry={refresh} />}
        {history.state === 'ready' && (history.data.length ? <ol>{history.data.map((review) => <li key={review.id}>
          <strong>{reviewLabels[review.decision]}</strong><span>{name(ctx, review.reviewer)}</span>
          <time dateTime={review.created}>{time(review.created)}</time>
          {review.feedback && <p className="project-description">{review.feedback}</p>}
        </li>)}</ol> : <p>No review recorded.</p>)}
      </section>
      {reviewable && <div className="inline evidence-actions">
        <Button variant="primary" onClick={() => decide('approved', item)}>Approve evidence</Button>
        <Button onClick={() => decide('changes_requested', item)}>Request changes</Button>
        <Button onClick={() => decide('rejected', item)}>Reject evidence</Button>
      </div>}
      {item.state === 'submitted' && item.submitter === self.userId && self.role !== 'student' &&
        <p>Ask another authorized reviewer to inspect your submission.</p>}
      {ctx.writable && item.state !== 'submitted' && item.submitter === self.userId && self.role !== 'faculty_mentor' &&
        task.state === 'ready' && task.data?.assignee === self.userId &&
        <Button onClick={() => setUpload(true)}>Submit new evidence</Button>}
    </>}
    {upload && taskId && <UploadDialog ctx={ctx} taskId={taskId} close={() => setUpload(false)} refresh={refresh} resubmit />}
    {operation && <OperationDialog operation={operation} close={() => setOperation(undefined)} formatError={failure} />}
  </section>
}
export function ReviewQueue({ ctx, taskId }: { ctx: EvidenceContext; taskId?: string }) {
  const [offset, setOffset] = useState(0)
  const [revision, setRevision] = useState(0)
  const { projectId, api } = ctx
  const refresh = () => setRevision((n) => n + 1)
  const load = useCallback((signal: AbortSignal) => api.queue(projectId, offset, signal, taskId), [api, projectId, offset, taskId])
  const read = useWorkspaceRead(load, revision)
  return <section className="org-section evidence-section">
    <div className="org-section-heading"><h2>Review queue</h2><Button onClick={refresh}>Refresh queue</Button></div>
    {taskId && <div className="inline">{ctx.link(projectPath(projectId, 'review-queue'), 'All pending reviews')}{ctx.link(taskPath(projectId, taskId), 'Back to task')}</div>}
    <p>{ctx.writable ? 'Oldest submissions awaiting a recorded decision appear first.' : 'Pending submissions and review history are read-only.'}</p>
    {read.state === 'loading' && <Skeleton label="Loading review queue" />}
    {read.state === 'error' && <ReadFailure error={read.error} retry={refresh} />}
    {read.state === 'ready' && <>
      {read.data.items.length ? <Register headings={['Submission', 'Task', 'Submitter', 'Submitted', 'Files']} label="Evidence awaiting review">
        {read.data.items.map((item) => <tr role="row" key={item.id}>
          <th role="rowheader" scope="row">{ctx.link(submissionPath(projectId, item.id), item.explanation.slice(0, 110) + (item.explanation.length > 110 ? '…' : ''))}</th>
          <RecordCell label="Task">{item.taskTitle}</RecordCell><RecordCell label="Submitter">{name(ctx, item.submitter)}</RecordCell>
          <RecordCell label="Submitted"><time dateTime={item.created}>{time(item.created)}</time></RecordCell>
          <RecordCell label="Files">{item.files.length}</RecordCell>
        </tr>)}
      </Register> : <p>{offset ? 'No pending submissions on this page.' : 'No submissions are awaiting review.'}</p>}
      <Pages offset={offset} total={read.data.total} change={setOffset} />
    </>}
  </section>
}

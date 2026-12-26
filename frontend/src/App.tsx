/// <reference types="vite/client" />

import { lazy, Suspense } from 'react'
import { Shell } from './ui/Shell'
import { Skeleton, StatePanel } from './ui/Primitives'

const Preview = import.meta.env.DEV ? lazy(() => import('./preview/WorkspacePreview')) : null

export default function App() {
  if (Preview && new URLSearchParams(window.location.search).get('preview') === 'workspace') {
    return <Suspense fallback={<Shell workspace="Preview" page="Projects"><Skeleton label="Loading preview" /></Shell>}>
      <Preview />
    </Suspense>
  }
  return <Shell workspace="BuildTrace" page="Workspace">
    <header className="page-heading"><h1>Workspace</h1></header>
    <div className="project-panel">
      <StatePanel icon="lock" title="No active session"
        description="Projects and organizations are private to authorized accounts." />
    </div>
  </Shell>
}

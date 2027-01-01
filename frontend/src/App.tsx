/// <reference types="vite/client" />

import { lazy, Suspense } from 'react'
import { Shell } from './ui/Shell'
import { Skeleton } from './ui/Primitives'
import { AccountApp } from './account/AccountApp'
import { DeploymentBoundary } from './api/deployment'

const Preview = import.meta.env.DEV ? lazy(() => import('./preview/WorkspacePreview')) : null

export default function App() {
  if (Preview && new URLSearchParams(window.location.search).get('preview') === 'workspace') {
    return <Suspense fallback={<Shell workspace="Preview" page="Projects"><Skeleton label="Loading preview" /></Shell>}>
      <Preview />
    </Suspense>
  }
  return <DeploymentBoundary><AccountApp /></DeploymentBoundary>
}

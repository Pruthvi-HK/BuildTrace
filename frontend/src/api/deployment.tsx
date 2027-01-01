import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { createApiClient, externalApiOrigin } from './client'
import { decodeCapabilities } from './capabilities'
import type { Capabilities } from './capabilities'
import { Deployment } from './deployment-context'
import { Shell } from '../ui/Shell'
import { Button, Skeleton } from '../ui/Primitives'

export function DeploymentBoundary({ children }: { children: ReactNode }) {
  const [attempt, retry] = useState(0)
  const [state, setState] = useState<Capabilities | 'waiting' | 'error'>('waiting')
  useEffect(() => {
    if (!externalApiOrigin) return
    const request = new AbortController()
    const deadline = AbortSignal.timeout(120_000)
    const signal = AbortSignal.any([request.signal, deadline])
    void createApiClient().send('/api/v1/capabilities', decodeCapabilities, { signal, public: true })
      .then((capabilities) => {
        if (request.signal.aborted) return
        if (capabilities.profile !== 'demonstration') throw new TypeError('Unexpected deployment')
        setState(capabilities)
      })
      .catch(() => { if (!request.signal.aborted) setState('error') })
    return () => request.abort()
  }, [attempt])
  if (!externalApiOrigin) return children
  if (typeof state === 'object') return <Deployment.Provider value={state}>{children}</Deployment.Provider>
  return <Shell workspace="BuildTrace" page="Account access" mode="public">
    <article className="account-sheet">
      <h1>BuildTrace demonstration</h1>
      {state === 'waiting' ? <>
        <Skeleton label="Connecting to the demonstration" />
        <p role="status">Starting the application service. The first connection can take a minute.</p>
      </> : <>
        <p role="alert">The demonstration could not connect. Try again to restart the connection.</p>
        <Button onClick={() => { setState('waiting'); retry((value) => value + 1) }}>Try again</Button>
      </>}
    </article>
  </Shell>
}

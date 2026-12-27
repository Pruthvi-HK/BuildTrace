import { Component } from 'react'
import type { ReactNode } from 'react'
import { Button, StatePanel } from './Primitives'

export class RouteErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children

    return <StatePanel icon="info" title="Could not open this page"
      description="Reload to try again. You may need to sign in again."
      action={<Button onClick={() => window.location.reload()}>Reload page</Button>}
      error />
  }
}

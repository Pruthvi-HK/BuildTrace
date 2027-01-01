import { createContext, useContext } from 'react'
import type { Capabilities } from './capabilities'

export const Deployment = createContext<Capabilities | undefined>(undefined)

export function useDeployment() {
  return useContext(Deployment)
}

import { createContext, useContext } from 'react'

export const ReconVisibilityContext = createContext<boolean>(true)

export function useReconVisible() {
  return useContext(ReconVisibilityContext)
}

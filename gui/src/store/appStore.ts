import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface User {
  name: string
  role: string
}

export interface AppState {
  user: User | null
  theme: 'light' | 'dark'
  activeProgramId: number | null
  activeProgramName: string | null
  setUser: (user: User | null) => void
  setTheme: (theme: 'light' | 'dark') => void
  setActiveProgram: (id: number | null, name?: string | null) => void
  initialize: () => void
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      user: null,
      theme: 'light',
      activeProgramId: null,
      activeProgramName: null,
      setUser: (user) => set({ user }),
      setTheme: (theme) => set({ theme }),
      setActiveProgram: (id, name) =>
        set((s) => ({
          activeProgramId: id,
          activeProgramName: name !== undefined ? name : s.activeProgramName
        })),
      initialize: () => {
        const savedUser = localStorage.getItem('user')
        if (savedUser) {
          try {
            set({ user: JSON.parse(savedUser) })
          } catch {
            localStorage.removeItem('user')
          }
        }
      }
    }),
    {
      name: 'app-storage',
      partialize: (state) => ({
        theme: state.theme,
        user: state.user,
        activeProgramId: state.activeProgramId,
        activeProgramName: state.activeProgramName
      })
    }
  )
)
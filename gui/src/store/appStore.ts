import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface User {
  name: string
  role: string
}

export interface NavMemoryEntry {
  mainTabId?: string
  moduleId: string
  subtabId?: string
}

export interface AppState {
  user: User | null
  theme: 'light' | 'dark'
  activeProgramId: number | null
  activeProgramName: string | null
  navMemory: Record<string, NavMemoryEntry>
  setUser: (user: User | null) => void
  setTheme: (theme: 'light' | 'dark') => void
  setActiveProgram: (id: number | null, name?: string | null) => void
  rememberNav: (key: string, moduleId: string, subtabId?: string, mainTabId?: string) => void
  initialize: () => void
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      user: null,
      theme: 'light',
      activeProgramId: null,
      activeProgramName: null,
      navMemory: {},
      setUser: (user) => set({ user }),
      setTheme: (theme) => set({ theme }),
      setActiveProgram: (id, name) =>
        set((s) => ({
          activeProgramId: id,
          activeProgramName: name !== undefined ? name : s.activeProgramName
        })),
      rememberNav: (key, moduleId, subtabId, mainTabId) =>
        set((s) => {
          const prev = s.navMemory[key]
          if (prev?.moduleId === moduleId && prev?.subtabId === subtabId && prev?.mainTabId === mainTabId) return s
          return { navMemory: { ...s.navMemory, [key]: { mainTabId, moduleId, subtabId } } }
        }),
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
        activeProgramName: state.activeProgramName,
        navMemory: state.navMemory
      })
    }
  )
)

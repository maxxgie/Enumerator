import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export interface User {
  name: string
  role: string
}

export interface AppState {
  user: User | null
  theme: 'light' | 'dark'
  setUser: (user: User | null) => void
  setTheme: (theme: 'light' | 'dark') => void
  initialize: () => void
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      user: null,
      theme: 'light',
      setUser: (user) => set({ user }),
      setTheme: (theme) => set({ theme }),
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
        user: state.user
      })
    }
  )
)
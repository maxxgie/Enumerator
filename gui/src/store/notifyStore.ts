import { create } from 'zustand'

export type NoticeType = 'info' | 'success' | 'warning' | 'error'

export interface Notice {
  id: string
  type: NoticeType
  title: string
  message: string
  timestamp: Date
  read: boolean
}

interface Toast {
  id: string
  type: NoticeType
  message: string
}

interface NotifyState {
  notices: Notice[]
  toasts: Toast[]
  notify: (type: NoticeType, title: string, message: string) => void
  toast: (type: NoticeType, message: string) => void
  dismissToast: (id: string) => void
  markRead: (id: string) => void
  markAllRead: () => void
  clear: () => void
}

let seq = 0
const uid = () => `n${Date.now()}_${seq++}`

export const useNotifyStore = create<NotifyState>((set) => ({
  notices: [],
  toasts: [],
  notify: (type, title, message) =>
    set((s) => ({
      notices: [
        { id: uid(), type, title, message, timestamp: new Date(), read: false },
        ...s.notices,
      ].slice(0, 100),
      toasts: [...s.toasts, { id: uid(), type, message }].slice(-4),
    })),
  toast: (type, message) =>
    set((s) => ({ toasts: [...s.toasts, { id: uid(), type, message }].slice(-4) })),
  dismissToast: (id) =>
    set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  markRead: (id) =>
    set((s) => ({
      notices: s.notices.map((n) => (n.id === id ? { ...n, read: true } : n)),
    })),
  markAllRead: () =>
    set((s) => ({ notices: s.notices.map((n) => ({ ...n, read: true })) })),
  clear: () => set({ notices: [] }),
}))
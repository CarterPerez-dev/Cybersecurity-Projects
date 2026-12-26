// ===================
// © AngelaMos | 2026
// ui.store.ts
// ===================

import { atom } from 'nanostores'

type ModalType = 'new-conversation' | 'encryption-info' | 'confirm-logout' | null

interface ToastNotification {
  id: string
  variant: 'info' | 'success' | 'warning' | 'error'
  title: string
  description?: string
  duration?: number
}

const DEFAULT_TOAST_DURATION = 5_000

export const $sidebarOpen = atom<boolean>(true)

export const $activeModal = atom<ModalType>(null)

export const $toasts = atom<ToastNotification[]>([])

let toastIdCounter = 0

export function toggleSidebar(): void {
  $sidebarOpen.set(!$sidebarOpen.get())
}

export function closeSidebar(): void {
  $sidebarOpen.set(false)
}

export function openModal(type: ModalType): void {
  $activeModal.set(type)
}

export function closeModal(): void {
  $activeModal.set(null)
}

export function showToast(
  variant: ToastNotification['variant'],
  title: string,
  description?: string,
  duration: number = DEFAULT_TOAST_DURATION
): string {
  const existingToasts = $toasts.get()
  const duplicate = existingToasts.find(
    (t) =>
      t.title === title && t.description === description && t.variant === variant
  )

  if (duplicate !== undefined) {
    return duplicate.id
  }

  const id = `toast-${++toastIdCounter}`
  $toasts.set([...existingToasts, { id, variant, title, description, duration }])

  if (duration > 0) {
    setTimeout(() => {
      dismissToast(id)
    }, duration)
  }

  return id
}

export function dismissToast(id: string): void {
  $toasts.set($toasts.get().filter((t) => t.id !== id))
}

export type { ModalType, ToastNotification }

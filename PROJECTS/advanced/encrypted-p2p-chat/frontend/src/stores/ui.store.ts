// ===================
// © AngelaMos | 2026
// ui.store.ts
//
// State of the screen: the sidebar, the open dialog and the toasts
//
// Only one dialog can be open at a time. A toast goes after five seconds or after
// the duration it was given, and with 0 it stays until somebody dismisses it. The
// same toast is not shown twice at the same time.
//
// Key exports:
//   $sidebarOpen, toggleSidebar, closeSidebar - The sidebar
//   $activeModal, openModal, closeModal - The dialog, by its name
//   $isFieldInSight, setFieldInSight - Whether somebody can write a message, so that
//     no toast may lie on the field
//   $toasts, showToast, dismissToast - The toasts
//
// Connects to:
//   Header.tsx, AppShell.tsx - open and close the sidebar
//   Chat.tsx - renders the dialog that is open, and says whether the field is in sight
//   Toast.tsx - renders the toasts
//   message.service.ts, room.service.ts and six more - report with showToast()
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

export const $isFieldInSight = atom<boolean>(false)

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

export function setFieldInSight(isInSight: boolean): void {
  $isFieldInSight.set(isInSight)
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

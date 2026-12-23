// ===================
// © AngelaMos | 2026
// AppShell.tsx
// ===================

import type { JSX, ParentProps } from 'solid-js'
import { createEffect, Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import { $activeRoomId, $sidebarOpen, closeSidebar } from '../../stores'
import { Header } from './Header'
import { Sidebar } from './Sidebar'

const BELOW_MD = '(max-width: 767px)'

interface AppShellProps extends ParentProps {
  showSidebar?: boolean
  showHeader?: boolean
}

export function AppShell(props: AppShellProps): JSX.Element {
  const sidebarOpen = useStore($sidebarOpen)
  const activeRoomId = useStore($activeRoomId)

  const showSidebar = (): boolean => props.showSidebar ?? true
  const showHeader = (): boolean => props.showHeader ?? true

  const uncoverChat = (): void => {
    if (window.matchMedia(BELOW_MD).matches) closeSidebar()
  }

  createEffect(() => {
    if (activeRoomId() !== null) uncoverChat()
  })

  return (
    <div class="flex flex-col h-screen w-screen overflow-hidden bg-black">
      <Show when={showHeader()}>
        <Header />
      </Show>

      <div class="relative flex flex-1 overflow-hidden">
        <Show when={showSidebar() && sidebarOpen()}>
          <button
            type="button"
            class="absolute inset-0 z-30 bg-black/80 border-0 cursor-default md:hidden"
            tabIndex={-1}
            aria-label="Close sidebar"
            onClick={closeSidebar}
          />
          <div class="absolute inset-y-0 left-0 z-40 w-72 border-r-2 border-orange overflow-hidden flex-shrink-0 md:static">
            <Sidebar onSelect={uncoverChat} />
          </div>
        </Show>

        <main class="flex-1 overflow-hidden bg-black">{props.children}</main>
      </div>
    </div>
  )
}

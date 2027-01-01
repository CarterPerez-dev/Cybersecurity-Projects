// ===================
// © AngelaMos | 2025
// ProtectedRoute.tsx
//
// Protected route wrapper that redirects unauthenticated users
//
// ProtectedRoute sends them to the login page and adds the path they wanted as
// ?redirect=. GuestRoute is the counterpart for the login and registration pages.
// As soon as somebody is signed in, it goes on to that path, or to /chat. Both
// show a spinner while they redirect.
//
// Key components:
//   ProtectedRoute - Takes children, and redirectTo if it is not /login
//   GuestRoute - Takes children
//
// Connects to:
//   Chat.tsx - is behind ProtectedRoute
//   Login.tsx, Register.tsx - are behind GuestRoute
//   auth.store.ts - $isAuthenticated
//   Spinner.tsx - shown while redirecting
// ===================

import { useLocation, useNavigate } from '@solidjs/router'
import type { JSX, ParentProps } from 'solid-js'
import { createEffect, Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import { $isAuthenticated } from '../../stores'
import { Spinner } from '../UI/Spinner'

interface ProtectedRouteProps extends ParentProps {
  redirectTo?: string
}

export function ProtectedRoute(props: ProtectedRouteProps): JSX.Element {
  const navigate = useNavigate()
  const location = useLocation()
  const isAuthenticated = useStore($isAuthenticated)

  const redirectPath = (): string => props.redirectTo ?? '/login'

  createEffect(() => {
    if (!isAuthenticated()) {
      const currentPath = location.pathname
      const redirectUrl =
        currentPath !== '/'
          ? `${redirectPath()}?redirect=${encodeURIComponent(currentPath)}`
          : redirectPath()

      navigate(redirectUrl, { replace: true })
    }
  })

  return (
    <Show
      when={isAuthenticated()}
      fallback={
        <div class="h-full flex items-center justify-center bg-black">
          <div class="flex flex-col items-center gap-4">
            <Spinner size="lg" />
            <span class="font-pixel text-[10px] text-orange">
              AUTHENTICATING...
            </span>
          </div>
        </div>
      }
    >
      {props.children}
    </Show>
  )
}

export function GuestRoute(props: ParentProps): JSX.Element {
  const navigate = useNavigate()
  const location = useLocation()
  const isAuthenticated = useStore($isAuthenticated)

  createEffect(() => {
    if (isAuthenticated()) {
      const params = new URLSearchParams(location.search)
      const redirectPath = params.get('redirect') ?? '/chat'
      navigate(redirectPath, { replace: true })
    }
  })

  return (
    <Show
      when={!isAuthenticated()}
      fallback={
        <div class="h-full flex items-center justify-center bg-black">
          <div class="flex flex-col items-center gap-4">
            <Spinner size="lg" />
            <span class="font-pixel text-[10px] text-orange">REDIRECTING...</span>
          </div>
        </div>
      }
    >
      {props.children}
    </Show>
  )
}

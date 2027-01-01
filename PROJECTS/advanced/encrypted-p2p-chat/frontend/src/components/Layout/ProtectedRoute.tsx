// ===================
// © AngelaMos | 2025
// ProtectedRoute.tsx
//
// Protected route wrapper that redirects unauthenticated users
//
// ProtectedRoute sends them to the login page and adds the path they wanted as
// ?redirect=. GuestRoute is the counterpart for the login and registration pages.
// As soon as somebody is signed in, it goes on to that path. It goes to /chat if
// there is none, if it leads to another site, or if the router would fail on the
// part after the #, because that cannot be decoded. Both show a spinner while
// they redirect.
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

const START_PAGE = '/chat'
const LEADING_SLASHES = /^\/+/

interface ProtectedRouteProps extends ParentProps {
  redirectTo?: string
}

function canBeDecoded(hash: string): boolean {
  try {
    decodeURIComponent(hash)
    return true
  } catch {
    return false
  }
}

function pathInThisApp(address: string | null): string {
  const { origin } = window.location
  if (!address || !URL.canParse(address, origin)) return START_PAGE

  const url = new URL(address, origin)
  if (url.origin !== origin || !canBeDecoded(url.hash)) return START_PAGE
  const path = url.pathname.replace(LEADING_SLASHES, '/')
  return `${path}${url.search}${url.hash}`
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
      navigate(pathInThisApp(params.get('redirect')), { replace: true })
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

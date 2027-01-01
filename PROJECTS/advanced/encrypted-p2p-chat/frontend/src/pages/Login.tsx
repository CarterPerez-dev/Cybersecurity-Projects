// ===================
// © AngelaMos | 2025
// Login.tsx
//
// Login page with WebAuthn passkey authentication
//
// Only guests see the form. As soon as somebody is signed in, GuestRoute goes on
// to the path in ?redirect=, or to /chat.
//
// Connects to:
//   App.tsx - the route /login
//   AuthForm.tsx - the form, with the mode login
//   ProtectedRoute.tsx - GuestRoute
// ===================

import type { JSX } from 'solid-js'
import { AuthForm } from '../components/Auth'
import { GuestRoute } from '../components/Layout'

export default function Login(): JSX.Element {
  return (
    <GuestRoute>
      <div class="min-h-screen flex items-center justify-center bg-black p-4">
        <AuthForm mode="login" />
      </div>
    </GuestRoute>
  )
}

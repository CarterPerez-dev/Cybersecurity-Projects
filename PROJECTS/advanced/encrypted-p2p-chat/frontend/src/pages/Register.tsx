// ===================
// © AngelaMos | 2025
// Register.tsx
//
// Registration page with WebAuthn passkey creation
//
// Only guests see the form. Once the account exists, its owner is signed in, and
// GuestRoute goes on to the path in ?redirect=, or to /chat.
//
// Connects to:
//   App.tsx - the route /register
//   AuthForm.tsx - the form, with the mode register
//   ProtectedRoute.tsx - GuestRoute
// ===================

import type { JSX } from 'solid-js'
import { AuthForm } from '../components/Auth'
import { GuestRoute } from '../components/Layout'

export default function Register(): JSX.Element {
  return (
    <GuestRoute>
      <div class="min-h-screen flex items-center justify-center bg-black p-4">
        <AuthForm mode="register" />
      </div>
    </GuestRoute>
  )
}

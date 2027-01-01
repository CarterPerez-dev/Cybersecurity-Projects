// ===================
// © AngelaMos | 2025
// AuthForm.tsx
//
// Form for registering and for signing in, both with a passkey
//
// Registering asks for a username and a display name and checks both before
// anything is sent. Signing in only has the username, and it is optional. Without
// it, the authenticator offers the passkeys that it has for this site. A toast
// says how it went.
//
// Key components:
//   AuthForm - Takes mode, either login or register
//
// Connects to:
//   auth.service.ts - register() and login() do the work
//   validators.ts - checks the two names before registering
//   AuthCard.tsx, PasskeyButton.tsx, Input.tsx - what the form is built from
//   Login.tsx, Register.tsx - render it with their mode
// ===================

import { A } from '@solidjs/router'
import type { JSX } from 'solid-js'
import { createSignal, Show } from 'solid-js'
import { validateDisplayName, validateUsername } from '../../lib/validators'
import { authService } from '../../services'
import { showToast } from '../../stores'
import { ApiError } from '../../types'
import { Input } from '../UI/Input'
import { AuthCard } from './AuthCard'
import { PasskeyButton } from './PasskeyButton'

type AuthMode = 'login' | 'register'

interface AuthFormProps {
  mode: AuthMode
}

export function AuthForm(props: AuthFormProps): JSX.Element {
  const [username, setUsername] = createSignal('')
  const [displayName, setDisplayName] = createSignal('')
  const [loading, setLoading] = createSignal(false)
  const [usernameError, setUsernameError] = createSignal<string | undefined>()
  const [displayNameError, setDisplayNameError] = createSignal<
    string | undefined
  >()

  const isRegister = (): boolean => props.mode === 'register'

  const title = (): string => (isRegister() ? 'CREATE ACCOUNT' : 'WELCOME BACK')

  const subtitle = (): string =>
    isRegister()
      ? 'REGISTER WITH A PASSKEY FOR SECURE, PASSWORDLESS AUTHENTICATION'
      : 'SIGN IN WITH YOUR PASSKEY TO CONTINUE'

  const validateForm = (): boolean => {
    let valid = true

    if (isRegister()) {
      const usernameResult = validateUsername(username())
      if (!usernameResult.valid) {
        setUsernameError(usernameResult.error)
        valid = false
      } else {
        setUsernameError(undefined)
      }

      const displayNameResult = validateDisplayName(displayName())
      if (!displayNameResult.valid) {
        setDisplayNameError(displayNameResult.error)
        valid = false
      } else {
        setDisplayNameError(undefined)
      }
    }

    return valid
  }

  const handleSubmit = async (): Promise<void> => {
    if (!validateForm()) {
      return
    }

    setLoading(true)

    try {
      if (isRegister()) {
        await authService.register(username(), displayName())
        showToast(
          'success',
          'REGISTRATION COMPLETE',
          'YOUR PASSKEY HAS BEEN CREATED'
        )
      } else {
        const trimmedUsername = username().trim()
        const usernameValue = trimmedUsername === '' ? undefined : trimmedUsername
        await authService.login(usernameValue)
        showToast('success', 'LOGIN SUCCESSFUL', 'WELCOME BACK')
      }
    } catch (error) {
      let message = 'AN UNEXPECTED ERROR OCCURRED'

      if (error instanceof ApiError) {
        message = error.message.toUpperCase()
      } else if (error instanceof Error) {
        if (error.name === 'NotAllowedError') {
          message = 'PASSKEY OPERATION CANCELLED'
        } else if (error.name === 'InvalidStateError') {
          message = 'PASSKEY ALREADY REGISTERED'
        } else {
          message = error.message.toUpperCase()
        }
      }

      showToast(
        'error',
        isRegister() ? 'REGISTRATION FAILED' : 'LOGIN FAILED',
        message
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthCard title={title()} subtitle={subtitle()}>
      <div class="space-y-4">
        <Show when={isRegister()}>
          <Input
            name="username"
            label="USERNAME"
            placeholder="ENTER USERNAME"
            value={username()}
            onInput={setUsername}
            error={usernameError()}
            required
            disabled={loading()}
            fullWidth
          />

          <Input
            name="displayName"
            label="DISPLAY NAME"
            placeholder="ENTER DISPLAY NAME"
            value={displayName()}
            onInput={setDisplayName}
            error={displayNameError()}
            required
            disabled={loading()}
            fullWidth
          />
        </Show>

        <Show when={!isRegister()}>
          <Input
            name="username"
            label="USERNAME (OPTIONAL)"
            placeholder="LEAVE BLANK FOR DISCOVERABLE"
            value={username()}
            onInput={setUsername}
            hint="LEAVE BLANK TO USE DISCOVERABLE CREDENTIALS"
            disabled={loading()}
            fullWidth
          />
        </Show>

        <div class="pt-2">
          <PasskeyButton
            mode={props.mode}
            onClick={handleSubmit}
            loading={loading()}
          />
        </div>
      </div>

      <div class="mt-6 pt-4 border-t-2 border-dark-gray">
        <p class="font-pixel text-[10px] text-center text-gray">
          <Show
            when={isRegister()}
            fallback={
              <>
                DON'T HAVE AN ACCOUNT?{' '}
                <A href="/register" class="text-orange hover:underline">
                  REGISTER
                </A>
              </>
            }
          >
            ALREADY HAVE AN ACCOUNT?{' '}
            <A href="/login" class="text-orange hover:underline">
              SIGN IN
            </A>
          </Show>
        </p>
      </div>
    </AuthCard>
  )
}

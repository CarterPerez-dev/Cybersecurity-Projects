// ===========================
// ©AngelaMos | 2025
// LoginForm.tsx
//
// Login form, with a check of both fields and the reason of a refusal
//
// uiStore.ts keeps the email, so it is still there after a reload. The password
// is only in the state of this component. A field is checked when the user
// leaves it, and while it has an error, with every change. If the API refuses
// the login, the reason appears in the form and in a toast.
//
// Connects to:
//   LoginPage.tsx - shows it
//   useAuth.ts - useLogin() sends the login
//   validation.ts - loginSchema has the rules, findErrors() the complaints
//   uiStore.ts - keeps the email until a login has worked
//   errors.ts - finds the reason in the answer
// ===========================

import { isAxiosError } from 'axios'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/common/Button'
import { Input } from '@/components/common/Input'
import { useLogin } from '@/hooks/useAuth'
import { describeApiError } from '@/lib/errors'
import { type FieldErrors, findErrors, loginSchema } from '@/lib/validation'
import { useUIStore } from '@/store/uiStore'
import './AuthForm.css'

type Field = 'email' | 'password'

export const LoginForm = (): React.ReactElement => {
  const loginFormState = useUIStore((state) => state.loginForm)
  const setLoginFormField = useUIStore((state) => state.setLoginFormField)
  const clearLoginForm = useUIStore((state) => state.clearLoginForm)
  const clearExpiredData = useUIStore((state) => state.clearExpiredData)

  const [email, setEmail] = useState<string>('')
  const [password, setPassword] = useState<string>('')
  const [errors, setErrors] = useState<FieldErrors<Field>>({})

  const { mutate: login, isPending, error } = useLogin()

  useEffect(() => {
    clearExpiredData()
    setEmail(loginFormState.email)
  }, [clearExpiredData, loginFormState.email])

  const checkField = (field: Field, value: string): void => {
    const values = { email, password, [field]: value }
    const found = findErrors<Field>(loginSchema, values)
    setErrors((previous) => ({ ...previous, [field]: found[field] }))
  }

  const handleEmailChange = (value: string): void => {
    setEmail(value)
    setLoginFormField('email', value)
    if (errors.email !== undefined) checkField('email', value)
  }

  const handlePasswordChange = (value: string): void => {
    setPassword(value)
    if (errors.password !== undefined) checkField('password', value)
  }

  const handleSubmit = (e: React.SubmitEvent<HTMLFormElement>): void => {
    e.preventDefault()

    const found = findErrors<Field>(loginSchema, { email, password })
    setErrors(found)
    if (Object.keys(found).length > 0) return

    login(
      { email, password },
      {
        onSuccess: () => {
          clearLoginForm()
        },
      }
    )
  }

  return (
    <form className="auth-form" onSubmit={handleSubmit}>
      <div className="auth-form__header">
        <h1 className="auth-form__title">Welcome Back</h1>
        <p className="auth-form__subtitle">Sign in to your account</p>
      </div>

      <div className="auth-form__fields">
        <Input
          label="Email"
          type="email"
          value={email}
          onChange={(e) => handleEmailChange(e.target.value)}
          onBlur={() => checkField('email', email)}
          error={errors.email}
          placeholder="you@example.com"
          autoComplete="email"
          required
        />

        <Input
          label="Password"
          type="password"
          value={password}
          onChange={(e) => handlePasswordChange(e.target.value)}
          onBlur={() => checkField('password', password)}
          error={errors.password}
          placeholder="Enter your password"
          autoComplete="current-password"
          required
        />
      </div>

      {error !== null && error !== undefined && isAxiosError(error) ? (
        <div className="auth-form__error-message" role="alert">
          {describeApiError(error, 'Login failed. Please try again.')}
        </div>
      ) : null}

      <Button type="submit" isLoading={isPending} disabled={isPending}>
        Sign In
      </Button>

      <p className="auth-form__link">
        Don&apos;t have an account?{' '}
        <Link to="/register" className="auth-form__link-text">
          Sign up
        </Link>
      </p>
    </form>
  )
}

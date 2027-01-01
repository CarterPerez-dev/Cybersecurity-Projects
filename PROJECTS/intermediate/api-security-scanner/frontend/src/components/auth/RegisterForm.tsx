// ===========================
// ©AngelaMos | 2025
// RegisterForm.tsx
//
// Sign-up form: email, password, and the password once more
//
// It works like LoginForm.tsx: uiStore.ts keeps the email, and both passwords
// are only in the state of this component. A new user still has to log in.
//
// Connects to:
//   RegisterPage.tsx - shows it
//   useAuth.ts - useRegister() sends the sign-up, then opens the login page
//   validation.ts - registerSchema has the rules, findErrors() the complaints
//   uiStore.ts - keeps the email until a sign-up has worked
//   errors.ts - finds the reason of a refusal in the answer
// ===========================

import { isAxiosError } from 'axios'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/common/Button'
import { Input } from '@/components/common/Input'
import { useRegister } from '@/hooks/useAuth'
import { describeApiError } from '@/lib/errors'
import { type FieldErrors, findErrors, registerSchema } from '@/lib/validation'
import { useUIStore } from '@/store/uiStore'
import './AuthForm.css'

type Field = 'email' | 'password' | 'confirmPassword'

export const RegisterForm = (): React.ReactElement => {
  const registerFormState = useUIStore((state) => state.registerForm)
  const setRegisterFormField = useUIStore((state) => state.setRegisterFormField)
  const clearRegisterForm = useUIStore((state) => state.clearRegisterForm)
  const clearExpiredData = useUIStore((state) => state.clearExpiredData)

  const [email, setEmail] = useState<string>('')
  const [password, setPassword] = useState<string>('')
  const [confirmPassword, setConfirmPassword] = useState<string>('')
  const [errors, setErrors] = useState<FieldErrors<Field>>({})

  const { mutate: register, isPending, error } = useRegister()

  useEffect(() => {
    clearExpiredData()
    setEmail(registerFormState.email)
  }, [clearExpiredData, registerFormState.email])

  const checkField = (field: Field, value: string): void => {
    const values = { email, password, confirmPassword, [field]: value }
    const found = findErrors<Field>(registerSchema, values)
    setErrors((previous) => ({ ...previous, [field]: found[field] }))
  }

  const handleEmailChange = (value: string): void => {
    setEmail(value)
    setRegisterFormField('email', value)
    if (errors.email !== undefined) checkField('email', value)
  }

  const handlePasswordChange = (value: string): void => {
    setPassword(value)
    if (errors.password !== undefined) checkField('password', value)
  }

  const handleConfirmPasswordChange = (value: string): void => {
    setConfirmPassword(value)
    if (errors.confirmPassword !== undefined) {
      checkField('confirmPassword', value)
    }
  }

  const handleSubmit = (e: React.SubmitEvent<HTMLFormElement>): void => {
    e.preventDefault()

    const values = { email, password, confirmPassword }
    const found = findErrors<Field>(registerSchema, values)
    setErrors(found)
    if (Object.keys(found).length > 0) return

    register(
      { email, password },
      {
        onSuccess: () => {
          clearRegisterForm()
        },
      }
    )
  }

  return (
    <form className="auth-form" onSubmit={handleSubmit}>
      <div className="auth-form__header">
        <h1 className="auth-form__title">Create Account</h1>
        <p className="auth-form__subtitle">
          Get started with API Security Scanner
        </p>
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
          autoComplete="new-password"
          required
        />

        <Input
          label="Confirm Password"
          type="password"
          value={confirmPassword}
          onChange={(e) => handleConfirmPasswordChange(e.target.value)}
          onBlur={() => checkField('confirmPassword', confirmPassword)}
          error={errors.confirmPassword}
          placeholder="Confirm your password"
          autoComplete="new-password"
          required
        />
      </div>

      {error !== null && error !== undefined && isAxiosError(error) ? (
        <div className="auth-form__error-message" role="alert">
          {describeApiError(error, 'Registration failed. Please try again.')}
        </div>
      ) : null}

      <Button type="submit" isLoading={isPending} disabled={isPending}>
        Create Account
      </Button>

      <p className="auth-form__link">
        Already have an account?{' '}
        <Link to="/login" className="auth-form__link-text">
          Sign in
        </Link>
      </p>
    </form>
  )
}

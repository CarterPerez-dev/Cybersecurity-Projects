// ===================
// ©AngelaMos | 2025
// index.tsx
//
// Login page
//
// The email address and the length of the password are checked before anything
// is sent, and the first mistake is shown as a toast. Until the login works, the
// address is kept, even across a reload. After it, the page opens that has asked
// for the login, if state.from is a path of this app, and else the dashboard.
//
// Key components:
//   Component - The page, under the name that lazy routes of the router expect
//
// Connects to:
//   useAuth.ts - useLogin() sends the form and begins the session
//   auth.types.ts - loginRequestSchema checks the form
//   auth.form.store.ts - keeps the email address
//   protected-route.tsx - leads here and sets state.from
//   routers.tsx - loads the page
// ===================

import { useState } from 'react'
import { FiArrowLeft } from 'react-icons/fi'
import { LuEye, LuEyeOff } from 'react-icons/lu'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { useLogin } from '@/api/hooks'
import { loginRequestSchema } from '@/api/types'
import { ROUTES } from '@/config'
import { useAuthFormStore } from '@/core/lib'
import styles from './login.module.scss'

const PATH_OF_THIS_APP = /^\/\w/

function pageAfterLogin(state: { from?: unknown } | null): string {
  const from = state?.from
  return typeof from === 'string' && PATH_OF_THIS_APP.test(from)
    ? from
    : ROUTES.DASHBOARD
}

export function Component(): React.ReactElement {
  const navigate = useNavigate()
  const location = useLocation()
  const login = useLogin()

  const { loginEmail, setLoginEmail, clearLoginForm } = useAuthFormStore()
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)

  const handleSubmit = (e: React.FormEvent): void => {
    e.preventDefault()

    const result = loginRequestSchema.safeParse({
      email: loginEmail,
      password,
    })

    if (!result.success) {
      const firstError = result.error.issues[0]
      toast.error(firstError.message)
      return
    }

    login.mutate(result.data, {
      onSuccess: () => {
        clearLoginForm()
        navigate(pageAfterLogin(location.state), { replace: true })
      },
    })
  }

  return (
    <div className={styles.page}>
      <button
        type="button"
        className={styles.backButton}
        onClick={() => navigate(-1)}
        aria-label="Go back"
      >
        <FiArrowLeft aria-hidden />
        Back
      </button>
      <div className={styles.card}>
        <div className={styles.header}>
          <h1 className={styles.title}>Login</h1>
          <p className={styles.subtitle}>Welcome back</p>
        </div>

        <form className={styles.form} onSubmit={handleSubmit}>
          <div className={styles.field}>
            <label className={styles.label} htmlFor="email">
              Email
            </label>
            <input
              id="email"
              type="email"
              className={styles.input}
              placeholder="xxx@example.com"
              value={loginEmail}
              onChange={(e) => setLoginEmail(e.target.value)}
              autoComplete="email"
            />
          </div>

          <div className={styles.field}>
            <label className={styles.label} htmlFor="password">
              Password
            </label>
            <div className={styles.inputWrapper}>
              <input
                id="password"
                type={showPassword ? 'text' : 'password'}
                className={styles.input}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
              />
              <button
                type="button"
                className={styles.eyeButton}
                onClick={() => setShowPassword(!showPassword)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? <LuEyeOff /> : <LuEye />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            className={styles.submit}
            disabled={login.isPending}
          >
            {login.isPending ? 'Logging in...' : 'Login'}
          </button>
        </form>

        <p className={styles.footer}>
          Don&apos;t have an account?{' '}
          <Link to={ROUTES.REGISTER} className={styles.link}>
            Sign up
          </Link>
        </p>
      </div>
    </div>
  )
}

Component.displayName = 'Login'

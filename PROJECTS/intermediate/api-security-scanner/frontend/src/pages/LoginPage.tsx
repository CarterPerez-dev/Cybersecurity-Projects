// ===========================
// ©AngelaMos | 2025
// LoginPage.tsx
//
// Page at /login, with the login form in the middle
// ===========================

import { LoginForm } from '@/components/auth/LoginForm'
import './AuthPage.css'

export const LoginPage = (): React.ReactElement => {
  return (
    <div className="auth-page">
      <div className="auth-page__container">
        <LoginForm />
      </div>
    </div>
  )
}

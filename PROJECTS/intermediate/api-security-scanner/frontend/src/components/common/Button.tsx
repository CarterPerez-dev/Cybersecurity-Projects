// ===========================
// ©AngelaMos | 2025
// Button.tsx
//
// Button in the three variants and three sizes of the design
//
// While isLoading is set, it says "Loading..." in place of its children and is
// disabled, unless the caller sets disabled to false. All other props go to the
// <button>, and a className among them replaces all classes of the design.
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx, NewScanForm.tsx - send their form with it
//   DashboardPage.tsx - logs out with it
//   Button.css - has a class for every variant and size
// ===========================

import type { ButtonHTMLAttributes } from 'react'
import './Button.css'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost'
  size?: 'sm' | 'md' | 'lg'
  isLoading?: boolean
  children: React.ReactNode
}

export const Button = ({
  variant = 'primary',
  size = 'md',
  isLoading = false,
  disabled,
  children,
  ...props
}: ButtonProps): React.ReactElement => {
  return (
    <button
      className={`button button--${variant} button--${size}`}
      disabled={disabled ?? isLoading}
      aria-busy={isLoading}
      {...props}
    >
      {isLoading ? 'Loading...' : children}
    </button>
  )
}

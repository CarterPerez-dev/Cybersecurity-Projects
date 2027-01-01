// ===========================
// ©AngelaMos | 2025
// Button.tsx
//
// Button in the three variants and three sizes of the design
//
// While isLoading is set, it shows loadingText in place of its children and is
// disabled, unless the caller sets disabled to false. All other props go to the
// <button>, and a className among them replaces all classes of the design.
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx, NewScanForm.tsx - send their form with it
//   DashboardPage.tsx, DeleteScan.tsx - log out and delete with it
//   ScansList.tsx, ScanResultsPage.tsx - try again with it
//   Button.css - has a class for every variant and size
// ===========================

import type { ButtonHTMLAttributes } from 'react'
import './Button.css'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost'
  size?: 'sm' | 'md' | 'lg'
  isLoading?: boolean
  loadingText?: string
  children: React.ReactNode
}

export const Button = ({
  variant = 'primary',
  size = 'md',
  isLoading = false,
  loadingText = 'Loading...',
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
      {isLoading ? loadingText : children}
    </button>
  )
}

// ===========================
// ©AngelaMos | 2025
// Input.tsx
//
// Text field with its label, and with an error message below it
//
// The id is made from the label if the caller passes none, so two fields with
// the same label on a page need ids of their own. The error is an alert and is
// linked to the field, which makes a screen reader say it. A ref and all other
// props go to the <input>.
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx - have only such fields
//   NewScanForm.tsx - uses it for everything but the checkboxes
//   Input.css - has the styles
// ===========================

import { forwardRef, type InputHTMLAttributes } from 'react'
import './Input.css'

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string
  error?: string | undefined
}

export const Input = forwardRef<HTMLInputElement, InputProps>(
  ({ label, error, id, ...props }, ref) => {
    const inputId = id ?? `input-${label.toLowerCase().replace(/\s+/g, '-')}`
    const errorId = `${inputId}-error`
    const hasError = error !== undefined

    return (
      <div className="input-wrapper">
        <label htmlFor={inputId} className="input-label">
          {label}
        </label>
        <input
          ref={ref}
          id={inputId}
          className={`input ${hasError ? 'input--error' : ''}`}
          aria-invalid={hasError}
          aria-describedby={hasError ? errorId : undefined}
          {...props}
        />
        {hasError ? (
          <p id={errorId} className="input-error" role="alert">
            {error}
          </p>
        ) : null}
      </div>
    )
  }
)

Input.displayName = 'Input'

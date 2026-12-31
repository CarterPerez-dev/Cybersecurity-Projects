// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Button in three variants and three sizes
//
// While it is busy it is disabled, and an ellipsis follows the label. In a form
// it only submits with type="submit". It takes every other attribute of a
// button, except className.
//
// Key components:
//   Button - Takes variant, size, fullWidth and busy
//
// Connects to:
//   index.tsx (landing), result.tsx, index.tsx (manage) - use it
//   Button.module.scss - has the variants and the sizes
// ===================

import type { ButtonHTMLAttributes, PropsWithChildren } from 'react'
import { forwardRef } from 'react'
import styles from './Button.module.scss'

type ButtonVariant = 'primary' | 'ghost' | 'alarm'
type ButtonSize = 'sm' | 'md' | 'lg'

type ButtonProps = PropsWithChildren<
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className'> & {
    variant?: ButtonVariant
    size?: ButtonSize
    fullWidth?: boolean
    busy?: boolean
  }
>

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  function Button(props, ref) {
    const {
      variant = 'primary',
      size = 'md',
      fullWidth = false,
      busy = false,
      type = 'button',
      children,
      disabled,
      ...rest
    } = props
    return (
      <button
        {...rest}
        ref={ref}
        type={type}
        disabled={disabled || busy}
        className={styles.button}
        data-variant={variant}
        data-size={size}
        data-full={fullWidth}
        data-busy={busy}
      >
        <span className={styles.label}>{children}</span>
      </button>
    )
  }
)

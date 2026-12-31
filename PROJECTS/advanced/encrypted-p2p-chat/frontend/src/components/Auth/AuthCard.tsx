// ===================
// © AngelaMos | 2025
// AuthCard.tsx
//
// 8-bit styled auth card container
//
// Frame around the forms for signing in and registering. It draws a lock, the
// title and the subtitle above the form, and below the frame a line that says
// that the chat is end-to-end encrypted.
//
// Key components:
//   AuthCard - Takes title, an optional subtitle, and the form as children
//
// Connects to:
//   AuthForm.tsx - puts its fields, its button and its link inside
// ===================

import type { JSX, ParentProps } from 'solid-js'
import { Show } from 'solid-js'

interface AuthCardProps extends ParentProps {
  title: string
  subtitle?: string
}

export function AuthCard(props: AuthCardProps): JSX.Element {
  return (
    <div class="w-full max-w-md">
      <div
        class="
          bg-black border-4 border-orange
          shadow-[8px_8px_0_var(--color-orange)]
          p-6
        "
      >
        <div class="mb-6">
          <div class="flex items-center gap-3 mb-4">
            <LockIcon />
            <h1 class="font-pixel text-lg text-orange uppercase">
              {props.title}
            </h1>
          </div>

          <Show when={props.subtitle}>
            <p class="font-pixel text-[10px] text-gray leading-relaxed">
              {props.subtitle}
            </p>
          </Show>
        </div>

        {props.children}
      </div>

      <div class="mt-4 flex justify-center">
        <span class="font-pixel text-[8px] text-gray">END-TO-END ENCRYPTED</span>
      </div>
    </div>
  )
}

function LockIcon(): JSX.Element {
  return (
    <svg
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="7"
        y="4"
        width="10"
        height="2"
        fill="currentColor"
        class="text-orange"
      />
      <rect
        x="5"
        y="6"
        width="2"
        height="5"
        fill="currentColor"
        class="text-orange"
      />
      <rect
        x="17"
        y="6"
        width="2"
        height="5"
        fill="currentColor"
        class="text-orange"
      />
      <rect
        x="4"
        y="11"
        width="16"
        height="2"
        fill="currentColor"
        class="text-orange"
      />
      <rect
        x="4"
        y="13"
        width="16"
        height="8"
        fill="currentColor"
        class="text-orange"
      />
      <rect
        x="11"
        y="15"
        width="2"
        height="4"
        fill="currentColor"
        class="text-black"
      />
    </svg>
  )
}

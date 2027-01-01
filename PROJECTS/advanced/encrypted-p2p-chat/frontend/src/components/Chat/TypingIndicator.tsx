// ===================
// © AngelaMos | 2025
// TypingIndicator.tsx
//
// Line with three moving dots that says who is typing
//
// Takes the names for the open room from the store, and draws nothing while
// nobody is typing.
//
// Key components:
//   TypingIndicator - Takes nothing but an optional class
//
// Connects to:
//   typing.store.ts - $activeRoomTypingUsernames
//   MessageList.tsx - shows it below the messages
// ===================

import type { JSX } from 'solid-js'
import { For, Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import { $activeRoomTypingUsernames } from '../../stores'

interface TypingIndicatorProps {
  class?: string
}

export function TypingIndicator(props: TypingIndicatorProps): JSX.Element {
  const typingUsernames = useStore($activeRoomTypingUsernames)

  const typingText = (): string => {
    const users = typingUsernames()
    if (users.length === 0) return ''
    if (users.length === 1) return `${users[0]} IS TYPING`
    if (users.length === 2) return `${users[0]} AND ${users[1]} ARE TYPING`
    return `${users[0]} AND ${users.length - 1} OTHERS ARE TYPING`
  }

  return (
    <Show when={typingUsernames().length > 0}>
      <div class={`flex items-center gap-2 ${props.class ?? ''}`}>
        <TypingDots />
        <span class="font-pixel text-[8px] text-gray">{typingText()}</span>
      </div>
    </Show>
  )
}

function TypingDots(): JSX.Element {
  return (
    <div class="flex items-center gap-1">
      <For each={[0, 1, 2]}>
        {(index) => (
          <div
            class="w-1 h-1 bg-orange animate-bounce-pixel"
            style={{ 'animation-delay': `${index * 150}ms` }}
          />
        )}
      </For>
    </div>
  )
}

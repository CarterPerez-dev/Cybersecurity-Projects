// ===================
// © AngelaMos | 2025
// MessageList.tsx
//
// Scrollable history of the open chat, grouped by day
//
// Stays at the newest message as long as the reader is there. Near the top it
// asks for older ones, and when they arrive the reader keeps the place. The
// name of the other person stands above the first of several messages in a row.
// What it shows is the active room of the store, and roomId is not used.
//
// Key components:
//   MessageList - Takes roomId, hasMore, loading, onLoadMore and onRetry
//
// Connects to:
//   Chat.tsx - loads older messages and sends failed ones again
//   messages.store.ts - $activeRoomMessages and $activeRoomCatchingUp
//   auth.store.ts - $userId, to tell own messages apart
//   MessageBubble.tsx, TypingIndicator.tsx - one message, and who is typing
// ===================

import type { JSX } from 'solid-js'
import { createEffect, createMemo, createSignal, For, on, Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import { $activeRoomCatchingUp, $activeRoomMessages, $userId } from '../../stores'
import type { Message } from '../../types'
import { Spinner } from '../UI/Spinner'
import { MessageBubble } from './MessageBubble'
import { TypingIndicator } from './TypingIndicator'

interface MessageListProps {
  roomId: string
  onLoadMore?: () => void
  onRetry?: (message: Message) => void
  hasMore?: boolean
  loading?: boolean
  class?: string
}

function dayLabel(createdAt: string): string {
  const date = new Date(createdAt)
  const isThisYear = date.getFullYear() === new Date().getFullYear()

  return date.toLocaleDateString('en-US', {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: isThisYear ? undefined : 'numeric',
  })
}

export function MessageList(props: MessageListProps): JSX.Element {
  let containerRef: HTMLDivElement | undefined
  let heightBefore = 0
  const [autoScroll, setAutoScroll] = createSignal(true)

  const messages = useStore($activeRoomMessages)
  const isCatchingUp = useStore($activeRoomCatchingUp)
  const userId = useStore($userId)

  const handleScroll = (): void => {
    if (containerRef === undefined) return

    const { scrollTop, scrollHeight, clientHeight } = containerRef
    const isAtBottom = scrollHeight - scrollTop - clientHeight < 50
    setAutoScroll(isAtBottom)

    if (
      scrollTop < 100 &&
      props.hasMore === true &&
      props.loading !== true &&
      props.onLoadMore !== undefined
    ) {
      props.onLoadMore()
    }
  }

  createEffect(
    on(messages, (current, previous) => {
      if (containerRef === undefined) return

      const height = containerRef.scrollHeight
      if (autoScroll()) {
        containerRef.scrollTop = height
      } else if (current[0]?.id !== previous?.[0]?.id) {
        containerRef.scrollTop += height - heightBefore
      }
      heightBefore = height
    })
  )

  const groupMessagesByDate = (msgs: Message[]): Map<string, Message[]> => {
    const groups = new Map<string, Message[]>()

    for (const msg of msgs) {
      const date = dayLabel(msg.created_at)
      const existing = groups.get(date) ?? []
      groups.set(date, [...existing, msg])
    }

    return groups
  }

  const messagesByDate = createMemo(() => groupMessagesByDate(messages()))

  return (
    <div
      ref={containerRef}
      class={`flex-1 overflow-y-auto scrollbar-pixel p-4 ${props.class ?? ''}`}
      onScroll={handleScroll}
    >
      <Show when={props.loading}>
        <div class="flex justify-center py-4">
          <Spinner size="sm" />
        </div>
      </Show>

      <Show
        when={messages().length > 0 || isCatchingUp()}
        fallback={<EmptyMessages />}
      >
        <For each={[...messagesByDate().keys()]}>
          {(date) => (
            <div class="mb-6">
              <DateSeparator date={date} />
              <div class="space-y-3">
                <For each={messagesByDate().get(date)}>
                  {(message, index) => {
                    const prevMessage = (): Message | undefined =>
                      messagesByDate().get(date)?.[index() - 1]
                    const showSender = (): boolean =>
                      prevMessage()?.sender_id !== message.sender_id

                    return (
                      <MessageBubble
                        message={message}
                        isOwnMessage={message.sender_id === userId()}
                        showSender={showSender()}
                        onRetry={() => props.onRetry?.(message)}
                      />
                    )
                  }}
                </For>
              </div>
            </div>
          )}
        </For>
      </Show>

      <Show when={isCatchingUp()}>
        <div class="flex items-center justify-center gap-3 py-4">
          <Spinner size="sm" />
          <span class="font-pixel text-[8px] text-gray">
            LOADING WHAT YOU MISSED
          </span>
        </div>
      </Show>

      <div class="h-6">
        <TypingIndicator />
      </div>
    </div>
  )
}

function EmptyMessages(): JSX.Element {
  return (
    <div class="h-full flex flex-col items-center justify-center py-12">
      <MessageIcon />
      <p class="font-pixel text-[10px] text-gray mt-4">NO MESSAGES YET</p>
      <p class="font-pixel text-[8px] text-gray mt-1">START THE CONVERSATION</p>
    </div>
  )
}

interface DateSeparatorProps {
  date: string
}

function DateSeparator(props: DateSeparatorProps): JSX.Element {
  return (
    <div class="flex items-center gap-4 my-4">
      <div class="flex-1 h-px bg-dark-gray" />
      <span class="font-pixel text-[8px] text-gray uppercase">{props.date}</span>
      <div class="flex-1 h-px bg-dark-gray" />
    </div>
  )
}

function MessageIcon(): JSX.Element {
  return (
    <svg
      width="48"
      height="48"
      viewBox="0 0 48 48"
      fill="currentColor"
      class="text-dark-gray"
      aria-hidden="true"
    >
      <rect x="8" y="8" width="32" height="4" />
      <rect x="4" y="12" width="4" height="24" />
      <rect x="40" y="12" width="4" height="24" />
      <rect x="8" y="36" width="12" height="4" />
      <rect x="28" y="36" width="12" height="4" />
      <rect x="20" y="40" width="4" height="4" />
      <rect x="16" y="44" width="4" height="4" />
      <rect x="12" y="18" width="24" height="2" />
      <rect x="12" y="24" width="16" height="2" />
      <rect x="12" y="30" width="20" height="2" />
    </svg>
  )
}

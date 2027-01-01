// ===================
// © AngelaMos | 2025
// MessageList.tsx
//
// Scrollable history of the open chat, grouped by day
//
// A message that is being sent belongs to the newest day, and one that failed to the
// day on which it was written, or to the nearest one that fits where it stands. The
// name of the other person stands above the first of several messages in a row.
//
// The list stays at the newest message as long as the reader is there. Whoever reads
// older ones keeps the place, whatever is added, taken away or resized around it.
// Scrolling up near the top asks for older messages. At the very top the list moves
// down by a pixel, so that somebody can scroll up again. The spinner lies over the
// list, because inside it would move the messages. "Keeping the Place" in learn/03
// explains how.
//
// Key components:
//   MessageList - Takes hasMore, loading, onLoadMore, onRetry and onDiscard
//
// Connects to:
//   Chat.tsx - loads older messages, and sends failed ones again or discards them
//   messages.store.ts - the messages, and how much of the history is loaded
//   auth.store.ts - $userId, to tell own messages apart
//   MessageBubble.tsx, TypingIndicator.tsx - one message, and who is typing
//   config.ts - the moment before it can ask again
// ===================

import type { JSX } from 'solid-js'
import {
  createComputed,
  createEffect,
  createMemo,
  createSignal,
  For,
  on,
  onCleanup,
  onMount,
  Show,
} from 'solid-js'
import { LOAD_OLDER_PAUSE } from '../../config'
import { useStore } from '../../lib/use-store'
import {
  $activeRoomCatchingUp,
  $activeRoomLoaded,
  $activeRoomMessages,
  $userId,
  UNCONFIRMED,
} from '../../stores'
import type { Message, MessageStatus } from '../../types'
import { Spinner } from '../UI/Spinner'
import { MessageBubble } from './MessageBubble'
import { TypingIndicator } from './TypingIndicator'

const NEAR_NEWEST = 50
const NEAR_TOP = 100
const ONE_PIXEL = 1

interface MessageListProps {
  onLoadMore?: () => void
  onRetry?: (message: Message) => void
  onDiscard?: (message: Message) => void
  hasMore?: boolean
  loading?: boolean
  class?: string
}

interface Place {
  messageId: string | undefined
  top: number
  height: number
}

interface Places {
  topmost: Place | undefined
  topmostArrived: Place | undefined
}

type TopFor = (place: Place, height: number) => number

function bubblesIn(list: HTMLElement): HTMLElement[] {
  return [...list.querySelectorAll<HTMLElement>('[data-message-id]')]
}

function isConfirmed({ dataset }: HTMLElement): boolean {
  return !UNCONFIRMED.has(dataset.messageStatus as MessageStatus)
}

function firstEndingBelow(edge: number, bubbles: HTMLElement[]): number {
  let first = 0
  let end = bubbles.length
  while (first < end) {
    const middle = Math.floor((first + end) / 2)
    if (bubbles[middle].getBoundingClientRect().bottom > edge) end = middle
    else first = middle + 1
  }
  return first
}

function placeOf(
  bubble: HTMLElement | undefined,
  edge: number
): Place | undefined {
  if (bubble === undefined) return undefined
  const { top, height } = bubble.getBoundingClientRect()
  return { messageId: bubble.dataset.messageId, top: top - edge, height }
}

function findPlaces(list: HTMLElement, distance: number): Places {
  const edge = list.getBoundingClientRect().top + distance
  const bubbles = bubblesIn(list)
  const inSight = bubbles.slice(firstEndingBelow(edge, bubbles))
  return {
    topmost: placeOf(inSight.at(0), edge),
    topmostArrived: placeOf(inSight.find(isConfirmed), edge),
  }
}

function withSameEnd(place: Place, height: number): number {
  return place.top + place.height - height
}

function withSameShareAbove(place: Place, height: number): number {
  return place.top < 0 ? (place.top / place.height) * height : place.top
}

function distanceTo(
  place: Place | undefined,
  list: HTMLElement,
  topFor: TopFor
): number {
  const bubbles = bubblesIn(list)
  const bubble =
    bubbles.find(({ dataset }) => dataset.messageId === place?.messageId) ??
    bubbles.at(0)
  if (place === undefined || bubble === undefined) return 0

  const edge = list.getBoundingClientRect().top
  const { top, height } = bubble.getBoundingClientRect()
  return top - edge - topFor(place, height)
}

function midnightBefore(moment: number): number {
  return new Date(moment).setHours(0, 0, 0, 0)
}

function dayLabel(midnight: number): string {
  const date = new Date(midnight)
  const isThisYear = date.getFullYear() === new Date().getFullYear()

  return date.toLocaleDateString('en-US', {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: isThisYear ? undefined : 'numeric',
  })
}

function dateFor(messages: Message[], n: number): number {
  const { status, created_at } = messages[n]
  if (status === 'sending') return Date.now()
  const date = Date.parse(created_at)
  if (status !== 'failed') return date

  const next = messages.slice(n).find((later) => !UNCONFIRMED.has(later.status))
  return next === undefined ? date : Math.min(date, Date.parse(next.created_at))
}

function groupByDay(messages: Message[]): Map<number, Message[]> {
  const days = new Map<number, Message[]>()
  let midnight = Number.NEGATIVE_INFINITY
  for (const [n, message] of messages.entries()) {
    midnight = Math.max(midnight, midnightBefore(dateFor(messages, n)))
    const day = days.get(midnight)
    if (day === undefined) days.set(midnight, [message])
    else day.push(message)
  }
  return days
}

export function MessageList(props: MessageListProps): JSX.Element {
  let containerRef: HTMLDivElement | undefined
  let scrolledTo = 0
  let places: Places | undefined
  const [autoScroll, setAutoScroll] = createSignal(true)

  const messages = useStore($activeRoomMessages)
  const isLoaded = useStore($activeRoomLoaded)
  const isCatchingUp = useStore($activeRoomCatchingUp)
  const userId = useStore($userId)

  const canLoadMore = (): boolean =>
    props.hasMore === true && props.loading !== true

  const handleScroll = (): void => {
    if (containerRef === undefined) return

    const { scrollTop, scrollHeight, clientHeight } = containerRef
    if (autoScroll() && scrollTop === scrolledTo) return
    const isGoingUp = scrollTop < scrolledTo
    scrolledTo = scrollTop
    setAutoScroll(scrollHeight - scrollTop - clientHeight < NEAR_NEWEST)
    rememberPlaces()

    if (isGoingUp && scrollTop < NEAR_TOP && canLoadMore()) props.onLoadMore?.()
  }

  const rememberPlaces = (distance = 0): void => {
    if (containerRef === undefined || autoScroll()) return
    places = findPlaces(containerRef, distance)
  }

  const keepPlace = (place: Place | undefined, topFor: TopFor): void => {
    if (containerRef === undefined) return
    if (autoScroll()) {
      containerRef.scrollTop = containerRef.scrollHeight
      scrolledTo = containerRef.scrollTop
      return
    }
    const distance = distanceTo(place, containerRef, topFor)
    rememberPlaces(distance)
    if (Math.abs(distance) >= ONE_PIXEL) containerRef.scrollTop += distance
  }

  createComputed(on(messages, () => rememberPlaces()))
  createEffect(on(messages, () => keepPlace(places?.topmostArrived, withSameEnd)))

  onMount(() => {
    const list = containerRef
    if (list === undefined) return
    const observer = new ResizeObserver(() => {
      keepPlace(places?.topmost, withSameShareAbove)
      scrolledTo = list.scrollTop
    })
    observer.observe(list)
    onCleanup(() => observer.disconnect())
  })

  const leaveRoomToScrollUp = (): void => {
    if (containerRef?.scrollTop === 0) containerRef.scrollTop = ONE_PIXEL
  }

  createEffect(() => {
    if (!canLoadMore()) return
    const pause = setTimeout(leaveRoomToScrollUp, LOAD_OLDER_PAUSE)
    onCleanup(() => clearTimeout(pause))
  })

  const messagesByDay = createMemo(() => groupByDay(messages()))

  return (
    <div class={`relative flex-1 min-h-0 flex flex-col ${props.class ?? ''}`}>
      <Show when={props.loading}>
        <div class="absolute top-4 inset-x-0 z-10 flex justify-center pointer-events-none">
          <div class="flex p-2 bg-black border-2 border-orange">
            <Spinner size="sm" />
          </div>
        </div>
      </Show>

      <div
        ref={containerRef}
        class="flex-1 overflow-y-auto scrollbar-pixel p-4"
        onScroll={handleScroll}
      >
        <Show
          when={messages().length > 0 || isCatchingUp()}
          fallback={
            <Show when={isLoaded()} fallback={<LoadingMessages />}>
              <EmptyMessages />
            </Show>
          }
        >
          <For each={[...messagesByDay().keys()]}>
            {(midnight) => (
              <div class="mb-6">
                <DateSeparator date={dayLabel(midnight)} />
                <div class="space-y-3">
                  <For each={messagesByDay().get(midnight)}>
                    {(message, index) => {
                      const prevMessage = (): Message | undefined =>
                        messagesByDay().get(midnight)?.[index() - 1]
                      const showSender = (): boolean =>
                        prevMessage()?.sender_id !== message.sender_id

                      return (
                        <MessageBubble
                          message={message}
                          isOwnMessage={message.sender_id === userId()}
                          showSender={showSender()}
                          onRetry={() => props.onRetry?.(message)}
                          onDiscard={() => props.onDiscard?.(message)}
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
    </div>
  )
}

function LoadingMessages(): JSX.Element {
  return (
    <div class="h-full flex flex-col items-center justify-center py-12">
      <Spinner size="lg" />
      <p class="font-pixel text-[10px] text-gray mt-4">LOADING MESSAGES</p>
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

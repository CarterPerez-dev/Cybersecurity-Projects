// ===================
// © AngelaMos | 2025
// ConversationItem.tsx
//
// One row of the conversation list
//
// Shows the initials, the display name, the username, how long ago the room was
// active and the number of unread messages, up to 99+. The presence dot keeps the
// status from the moment the row was drawn, since getUserStatus() does not follow
// the store.
//
// Key components:
//   ConversationItem - Takes room, isActive and onClick
//
// Connects to:
//   ConversationList.tsx - draws one for each room
//   rooms.store.ts, presence.store.ts - the other person and their status
//   date.ts - formatRelativeTime()
//   EncryptionBadge.tsx, OnlineStatus.tsx - the lock and the dot
// ===================

import type { JSX } from 'solid-js'
import { Show } from 'solid-js'
import { formatRelativeTime } from '../../lib/date'
import { getOtherParticipant, getUserStatus } from '../../stores'
import type { Participant, Room } from '../../types'
import { EncryptionBadge } from './EncryptionBadge'
import { OnlineStatus } from './OnlineStatus'

interface ConversationItemProps {
  room: Room
  isActive: boolean
  onClick: () => void
  class?: string
}

export function ConversationItem(props: ConversationItemProps): JSX.Element {
  const otherParticipant = (): Participant | null =>
    getOtherParticipant(props.room)

  const displayName = (): string => otherParticipant()?.display_name ?? 'CHAT'

  const initials = (): string => {
    const name = displayName()
    return name.slice(0, 2).toUpperCase()
  }

  const containerClasses = (): string => {
    const base = 'w-full p-3 border-2 transition-colors cursor-pointer'
    if (props.isActive) {
      return `${base} bg-orange text-black border-orange`
    }
    return `${base} bg-black text-white border-dark-gray hover:border-orange`
  }

  return (
    <button
      type="button"
      class={`${containerClasses()} ${props.class ?? ''}`}
      onClick={() => props.onClick()}
    >
      <div class="flex items-start gap-3">
        <div class="relative flex-shrink-0">
          <div
            class={`w-10 h-10 border-2 flex items-center justify-center ${props.isActive ? 'border-black' : 'border-orange'}`}
          >
            <span
              class={`font-pixel text-[10px] ${props.isActive ? 'text-black' : 'text-orange'}`}
            >
              {initials()}
            </span>
          </div>
          <Show when={otherParticipant()} keyed>
            {(participant) => (
              <div class="absolute -bottom-1 -right-1">
                <OnlineStatus
                  status={getUserStatus(participant.user_id)}
                  size="sm"
                />
              </div>
            )}
          </Show>
        </div>

        <div class="flex-1 min-w-0 text-left">
          <div class="flex items-center justify-between gap-2">
            <span
              class={`font-pixel text-[10px] truncate ${props.isActive ? 'text-black' : 'text-white'}`}
            >
              {displayName()}
            </span>
            <span
              class={`font-pixel text-[8px] flex-shrink-0 ${props.isActive ? 'text-black/60' : 'text-gray'}`}
            >
              {formatRelativeTime(props.room.updated_at)}
            </span>
          </div>

          <div class="flex items-center justify-between gap-2 mt-1">
            <span
              class={`font-pixel text-[8px] truncate ${props.isActive ? 'text-black/80' : 'text-gray'}`}
            >
              @{otherParticipant()?.username}
            </span>
            <div class="flex items-center gap-1 flex-shrink-0">
              <Show when={props.room.is_encrypted}>
                <EncryptionBadge isEncrypted size="sm" />
              </Show>
              <Show when={props.room.unread_count > 0}>
                <div class="min-w-[18px] h-[18px] bg-orange flex items-center justify-center">
                  <span class="font-pixel text-[8px] text-black">
                    {props.room.unread_count > 99
                      ? '99+'
                      : props.room.unread_count}
                  </span>
                </div>
              </Show>
            </div>
          </div>
        </div>
      </div>
    </button>
  )
}

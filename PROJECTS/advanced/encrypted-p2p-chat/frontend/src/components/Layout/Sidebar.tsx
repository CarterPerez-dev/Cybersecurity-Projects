// ===================
// © AngelaMos | 2025
// Sidebar.tsx
//
// Sidebar - Room list only
//
// The room that was active last comes first. Each row has the display name, the
// username and the number of unread messages. Above the list stand the total of
// unread messages and a button for a new chat. An empty list says that there are
// no conversations only once the server has answered.
//
// Key components:
//   Sidebar - Takes onSelect, which is called after a room was picked
//
// Connects to:
//   AppShell.tsx - renders it, and closes it on small screens in onSelect
//   room-list.store.ts - the rooms in their order, and what is unread in them
//   rooms.store.ts - whether they are loaded, and setActiveRoom()
//   ui.store.ts - openModal() for a new chat
//   Avatar.tsx, Badge.tsx, IconButton.tsx - what it is built from
// ===================

import type { JSX } from 'solid-js'
import { createMemo, Index, Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import {
  $activeRoomId,
  $roomList,
  $roomsLoaded,
  $totalUnreadCount,
  getOtherParticipant,
  openModal,
  setActiveRoom,
} from '../../stores'
import { Avatar } from '../UI/Avatar'
import { Badge } from '../UI/Badge'
import { IconButton } from '../UI/IconButton'

interface SidebarProps {
  onSelect: () => void
}

export function Sidebar(props: SidebarProps): JSX.Element {
  const sortedRooms = useStore($roomList)
  const isLoaded = useStore($roomsLoaded)
  const activeRoomId = useStore($activeRoomId)
  const totalUnread = useStore($totalUnreadCount)

  const select = (roomId: string): void => {
    setActiveRoom(roomId)
    props.onSelect()
  }

  return (
    <div class="flex flex-col h-full bg-black">
      <div class="p-4 border-b-2 border-orange">
        <div class="flex items-center justify-between">
          <h2 class="font-pixel text-[10px] text-orange uppercase">Messages</h2>
          <Show when={totalUnread() > 0}>
            <Badge variant="primary" size="xs">
              {totalUnread()}
            </Badge>
          </Show>
        </div>
      </div>

      <div class="p-2">
        <IconButton
          icon={<PlusIcon />}
          ariaLabel="New conversation"
          variant="subtle"
          size="sm"
          class="w-full justify-start gap-2 px-3"
          onClick={() => openModal('new-conversation')}
        />
      </div>

      <div class="flex-1 overflow-y-auto p-2">
        <Index each={sortedRooms()}>
          {(room, _idx) => {
            const isActive = createMemo(() => activeRoomId() === room().id)
            const peer = createMemo(() => getOtherParticipant(room()))
            const displayName = createMemo(() => peer()?.display_name ?? 'Chat')

            return (
              <button
                type="button"
                data-room-id={room().id}
                data-active={isActive()}
                onClick={() => select(room().id)}
                style={{
                  width: '100%',
                  display: 'flex',
                  'align-items': 'center',
                  gap: '12px',
                  padding: '12px',
                  'margin-bottom': '4px',
                  border: isActive()
                    ? '2px solid #FF5300'
                    : '2px solid transparent',
                  background: isActive() ? '#FF5300' : 'black',
                  color: isActive() ? 'black' : 'white',
                  cursor: 'pointer',
                  'text-align': 'left',
                }}
              >
                <Avatar
                  alt={displayName()}
                  size="sm"
                  fallback={displayName().slice(0, 2)}
                />
                <div style={{ flex: 1, 'min-width': 0 }}>
                  <span class="font-pixel text-[10px] truncate block">
                    {displayName()}
                  </span>
                  <Show when={peer()} keyed>
                    {({ username }) => (
                      <span class="font-pixel text-[8px] truncate block opacity-60">
                        @{username}
                      </span>
                    )}
                  </Show>
                </div>
                <Show when={room().unread_count > 0}>
                  <Badge variant="primary" size="xs">
                    {room().unread_count}
                  </Badge>
                </Show>
              </button>
            )
          }}
        </Index>
        <Show when={sortedRooms().length === 0}>
          <div class="p-4 text-center">
            <p class="font-pixel text-[8px] text-gray">
              {isLoaded() ? 'NO CONVERSATIONS YET' : 'LOADING CONVERSATIONS'}
            </p>
          </div>
        </Show>
      </div>
    </div>
  )
}

function PlusIcon(): JSX.Element {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
    >
      <rect x="7" y="2" width="2" height="12" />
      <rect x="2" y="7" width="12" height="2" />
    </svg>
  )
}

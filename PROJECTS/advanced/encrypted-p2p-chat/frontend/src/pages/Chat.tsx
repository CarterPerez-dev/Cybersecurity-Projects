// ===================
// © AngelaMos | 2026
// Chat.tsx
//
// Chat page with the open conversation and its dialogs
//
// Starts the connection when somebody is signed in, and stops it when the page
// is left or the session ends. Opening a room loads its newest messages. Older
// ones can be on their way for several rooms, and each waits only for its own.
// While no room is open, the page offers to start a new chat. While one is, and no
// dialog lies over it, the toasts are told to keep off the message field.
//
// Connects to:
//   App.tsx - the route /chat
//   chat.service.ts - startChat(), stopChat(), and what to do about a failure
//   message.service.ts, room.service.ts - load, send and discard messages, open a room
//   ChatHeader.tsx, MessageList.tsx, UnsentNotice.tsx, ChatInput.tsx - the open
//     conversation, from top to bottom
//   NewConversation.tsx, SafetyNumber.tsx, ConfirmLogout.tsx - the dialogs
//   AppShell.tsx, ProtectedRoute.tsx - the frame, and who may see the page
// ===================

import type { JSX } from 'solid-js'
import { createEffect, createSignal, onCleanup, Show } from 'solid-js'
import {
  ChatHeader,
  ChatInput,
  MessageList,
  NewConversation,
  SafetyNumber,
  UnsentNotice,
} from '../components/Chat'
import { AppShell, ConfirmLogout, ProtectedRoute } from '../components/Layout'
import { useStore } from '../lib/use-store'
import {
  discardMessage,
  loadLatestMessages,
  loadOlderMessages,
  openRoomWith,
  recoverFrom,
  reportFailure,
  retryFailedMessages,
  retryMessage,
  sendMessage,
  startChat,
  stopChat,
} from '../services'
import {
  $activeModal,
  $activeRoom,
  $activeRoomHasMore,
  $activeRoomId,
  $userId,
  closeModal,
  openModal,
  setActiveRoom,
  setFieldInSight,
} from '../stores'
import type { Message } from '../types'

export default function Chat(): JSX.Element {
  const activeRoom = useStore($activeRoom)
  const activeRoomId = useStore($activeRoomId)
  const hasMore = useStore($activeRoomHasMore)
  const userId = useStore($userId)
  const activeModal = useStore($activeModal)
  const [loadingOlderIn, setLoadingOlderIn] = createSignal<string[]>([])

  createEffect(() => {
    if (userId() === null) return
    startChat()
    onCleanup(stopChat)
  })

  createEffect(() => {
    const roomId = activeRoomId()
    if (roomId !== null) {
      loadLatestMessages(roomId).catch(recoverFrom('COULD NOT LOAD MESSAGES'))
    }
  })

  createEffect(() => {
    setFieldInSight(activeRoomId() !== null && activeModal() === null)
  })
  onCleanup(() => setFieldInSight(false))

  const handleLoadOlder = (roomId: string): void => {
    setLoadingOlderIn((roomIds) => [...roomIds, roomId])
    loadOlderMessages(roomId)
      .catch(reportFailure('COULD NOT LOAD OLDER MESSAGES'))
      .finally(() =>
        setLoadingOlderIn((roomIds) => roomIds.filter((id) => id !== roomId))
      )
  }

  const handleSend = async (
    roomId: string,
    content: string
  ): Promise<boolean> => {
    try {
      return await sendMessage(roomId, content)
    } catch (error) {
      reportFailure('SEND FAILED')(error)
      return true
    }
  }

  const handleRetry = (message: Message): void => {
    retryMessage(message).catch(reportFailure('SEND FAILED'))
  }

  const handleRetryAll = (roomId: string): void => {
    retryFailedMessages(roomId).catch(reportFailure('SEND FAILED'))
  }

  const handleDiscard = (message: Message): void => {
    discardMessage(message).catch(reportFailure('DISCARD FAILED'))
  }

  const handleCreateRoom = async (targetUserId: string): Promise<void> => {
    const room = await openRoomWith(targetUserId)
    setActiveRoom(room.id)
  }

  return (
    <ProtectedRoute>
      <AppShell>
        <div class="h-full flex flex-col bg-black">
          <Show
            when={activeRoomId()}
            fallback={
              <EmptyState onNewChat={() => openModal('new-conversation')} />
            }
            keyed
          >
            {(roomId) => (
              <>
                <ChatHeader
                  room={activeRoom()}
                  onInfoClick={() => openModal('encryption-info')}
                />
                <MessageList
                  hasMore={hasMore()}
                  loading={loadingOlderIn().includes(roomId)}
                  onLoadMore={() => handleLoadOlder(roomId)}
                  onRetry={handleRetry}
                  onDiscard={handleDiscard}
                />
                <UnsentNotice onRetry={() => handleRetryAll(roomId)} />
                <ChatInput
                  roomId={roomId}
                  onSend={(content) => handleSend(roomId, content)}
                />
              </>
            )}
          </Show>
        </div>

        <NewConversation
          isOpen={activeModal() === 'new-conversation'}
          onClose={closeModal}
          onCreateRoom={handleCreateRoom}
        />
        <SafetyNumber
          isOpen={activeModal() === 'encryption-info'}
          onClose={closeModal}
          room={activeRoom()}
        />
        <ConfirmLogout
          isOpen={activeModal() === 'confirm-logout'}
          onClose={closeModal}
        />
      </AppShell>
    </ProtectedRoute>
  )
}

interface EmptyStateProps {
  onNewChat: () => void
}

function EmptyState(props: EmptyStateProps): JSX.Element {
  return (
    <div class="h-full flex flex-col items-center justify-center p-4">
      <div class="text-center">
        <ChatIcon />
        <h2 class="font-pixel text-sm text-orange mt-4 mb-2">
          SELECT A CONVERSATION
        </h2>
        <p class="font-pixel text-[10px] text-gray mb-6">
          CHOOSE A CHAT FROM THE SIDEBAR OR START A NEW ONE
        </p>
        <button
          type="button"
          onClick={() => props.onNewChat()}
          class="px-6 py-3 border-2 border-orange text-orange font-pixel text-[10px] hover:bg-orange hover:text-black transition-colors"
        >
          START NEW CHAT
        </button>
      </div>
    </div>
  )
}

function ChatIcon(): JSX.Element {
  return (
    <svg
      width="48"
      height="48"
      viewBox="0 0 48 48"
      fill="currentColor"
      class="text-orange mx-auto"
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

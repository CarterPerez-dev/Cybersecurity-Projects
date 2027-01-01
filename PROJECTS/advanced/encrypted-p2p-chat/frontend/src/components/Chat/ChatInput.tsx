// ===================
// © AngelaMos | 2025
// ChatInput.tsx
//
// Line for writing a message, with a send button and a character counter
//
// Enter or the button sends the text without the blanks around it. The other
// person is told when somebody starts typing, and again every two seconds, since
// their screen forgets a notice after five. They are told that it stopped after
// two seconds without input, after sending, or when the chat is left. A text over
// the limit cannot be sent. One that could not be kept comes back into the line, in
// front of what was typed since.
//
// Key components:
//   ChatInput - Takes roomId, and optionally onSend and disabled
//
// Connects to:
//   Chat.tsx - hands the text from onSend to sendMessage()
//   websocket-manager.ts - wsManager sends the typing messages
//   config.ts - MESSAGE_MAX_LENGTH, and the times for typing
//   Button.tsx - the send button
// ===================

import type { JSX } from 'solid-js'
import { createSignal, onCleanup, Show } from 'solid-js'
import { MESSAGE_MAX_LENGTH, TYPING_PAUSE, TYPING_REPEAT } from '../../config'
import { wsManager } from '../../websocket'
import { Button } from '../UI/Button'

interface ChatInputProps {
  roomId: string
  disabled?: boolean
  onSend?: (content: string) => Promise<boolean>
  class?: string
}

export function ChatInput(props: ChatInputProps): JSX.Element {
  const [message, setMessage] = createSignal('')
  let typingPause: ReturnType<typeof setTimeout> | undefined
  let typingNotices: ReturnType<typeof setInterval> | undefined
  let inputRef: HTMLInputElement | undefined

  const charCount = (): number => message().length
  const isOverLimit = (): boolean => charCount() > MESSAGE_MAX_LENGTH
  const canSend = (): boolean =>
    message().trim().length > 0 && !isOverLimit() && props.disabled !== true

  const notify = (typing: boolean): void => {
    wsManager.send({
      type: 'typing',
      room_id: props.roomId,
      is_typing: typing,
    })
  }

  const reportTyping = (typing: boolean): void => {
    const isReported = typingNotices !== undefined
    if (isReported === typing) return
    clearInterval(typingNotices)
    typingNotices = typing
      ? setInterval(() => notify(true), TYPING_REPEAT)
      : undefined
    notify(typing)
  }

  const handleInput = (e: Event): void => {
    const target = e.target as HTMLInputElement
    setMessage(target.value)
    reportTyping(true)
    clearTimeout(typingPause)
    typingPause = setTimeout(() => reportTyping(false), TYPING_PAUSE)
  }

  const handleSend = async (): Promise<void> => {
    if (!canSend()) return

    const content = message().trim()
    const answer = props.onSend?.(content)
    setMessage('')
    reportTyping(false)
    inputRef?.focus()
    if ((await answer) === false) {
      setMessage((typed) => `${content} ${typed}`.trim())
    }
  }

  const handleKeyDown = (e: KeyboardEvent): void => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      void handleSend()
    }
  }

  onCleanup(() => {
    clearTimeout(typingPause)
    reportTyping(false)
  })

  return (
    <div
      class={`flex-shrink-0 p-4 border-t-2 border-orange ${props.class ?? ''}`}
    >
      <div class="flex gap-2">
        <div class="flex-1 flex items-center bg-black border-2 border-orange">
          <span class="font-pixel text-[10px] text-orange px-2">
            &gt;&gt;&gt;
          </span>
          <input
            ref={inputRef}
            type="text"
            value={message()}
            onInput={handleInput}
            onKeyDown={handleKeyDown}
            placeholder="TYPE YOUR MESSAGE..."
            disabled={props.disabled}
            maxLength={MESSAGE_MAX_LENGTH + 100}
            class="flex-1 bg-transparent font-pixel text-[10px] text-white py-2 pr-3 focus:outline-none placeholder:text-gray disabled:opacity-50"
          />
        </div>
        <Button
          variant="primary"
          size="md"
          onClick={() => void handleSend()}
          disabled={!canSend()}
          leftIcon={<SendIcon />}
        >
          SEND
        </Button>
      </div>

      <div class="flex items-center justify-between mt-2">
        <Show when={isOverLimit()}>
          <span class="font-pixel text-[8px] text-error">MESSAGE TOO LONG</span>
        </Show>
        <span
          class={`font-pixel text-[8px] ml-auto ${isOverLimit() ? 'text-error' : 'text-gray'}`}
        >
          {charCount()}/{MESSAGE_MAX_LENGTH}
        </span>
      </div>
    </div>
  )
}

function SendIcon(): JSX.Element {
  return (
    <svg
      width="12"
      height="12"
      viewBox="0 0 12 12"
      fill="currentColor"
      aria-hidden="true"
    >
      <rect x="0" y="5" width="8" height="2" />
      <rect x="6" y="3" width="2" height="2" />
      <rect x="6" y="7" width="2" height="2" />
      <rect x="8" y="1" width="2" height="4" />
      <rect x="8" y="7" width="2" height="4" />
      <rect x="10" y="3" width="2" height="6" />
    </svg>
  )
}

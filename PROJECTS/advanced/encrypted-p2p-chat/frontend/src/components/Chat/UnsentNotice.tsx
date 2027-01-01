// ===================
// © AngelaMos | 2026
// UnsentNotice.tsx
//
// Line above the message field that says how many messages were not sent
//
// A message that failed stands where it was written and may be far away from what
// somebody is reading. This line is always in sight, and its button sends all of them
// again.
// It is not there while the open chat has none.
//
// Key components:
//   UnsentNotice - Takes onRetry, which sends all of them again
//
// Connects to:
//   Chat.tsx - puts it between the messages and the field
//   messages.store.ts - $activeRoomMessages, to count those that failed
//   Button.tsx - the button to try again
// ===================

import type { JSX } from 'solid-js'
import { Show } from 'solid-js'
import { useStore } from '../../lib/use-store'
import { $activeRoomMessages } from '../../stores'
import { Button } from '../UI/Button'

interface UnsentNoticeProps {
  onRetry: () => void
}

export function UnsentNotice(props: UnsentNoticeProps): JSX.Element {
  const messages = useStore($activeRoomMessages)

  const count = (): number =>
    messages().filter(({ status }) => status === 'failed').length

  return (
    <Show when={count() > 0}>
      <div class="flex-shrink-0 flex items-center gap-4 px-4 py-2 border-t-2 border-orange">
        <span class="font-pixel text-orange">
          {count()} {count() === 1 ? 'MESSAGE' : 'MESSAGES'} NOT SENT
        </span>
        <Button
          variant="secondary"
          size="xs"
          class="whitespace-nowrap"
          onClick={() => props.onRetry()}
        >
          TRY AGAIN
        </Button>
      </div>
    </Show>
  )
}

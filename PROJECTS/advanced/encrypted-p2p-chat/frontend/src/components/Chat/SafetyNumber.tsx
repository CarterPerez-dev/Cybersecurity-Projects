// ===================
// © AngelaMos | 2026
// SafetyNumber.tsx
//
// Dialog with the safety number that two people compare
//
// Computes the number each time it is opened and shows its 12 groups of digits.
// Two people read them to each other over a call or in person. If both see the
// same ones, nobody sits in between. Before the first message there is no number
// yet, and the dialog says so.
//
// Key components:
//   SafetyNumber - Takes isOpen, onClose and room
//
// Connects to:
//   crypto-service.ts - getSafetyNumber()
//   rooms.store.ts, people.ts - who the other person is, and the name to show
//   Modal.tsx - the dialog around it
//   Chat.tsx - opens it from the button in ChatHeader.tsx
// ===================

import type { JSX } from 'solid-js'
import { createResource, For, Show } from 'solid-js'
import { cryptoService } from '../../crypto'
import { fullName } from '../../lib/people'
import { getOtherParticipant } from '../../stores'
import type { Participant, Room } from '../../types'
import { Modal } from '../UI/Modal'

interface SafetyNumberProps {
  isOpen: boolean
  onClose: () => void
  room: Room | null
}

export function SafetyNumber(props: SafetyNumberProps): JSX.Element {
  const peer = (): Participant | null =>
    props.isOpen ? getOtherParticipant(props.room) : null

  const peerName = (): string => {
    const participant = peer()
    return participant === null ? '' : fullName(participant).toUpperCase()
  }

  const [computed] = createResource(
    () => peer()?.user_id,
    (peerId) => cryptoService.getSafetyNumber(peerId)
  )

  const safetyNumber = (): string | null | undefined =>
    computed.loading ? undefined : computed()

  return (
    <Modal
      isOpen={props.isOpen}
      onClose={() => props.onClose()}
      title="VERIFY ENCRYPTION"
      size="md"
    >
      <div class="space-y-4 font-pixel text-[10px] text-white">
        <Show
          when={safetyNumber()}
          fallback={
            <p class="text-gray">
              {computed.loading
                ? 'COMPUTING...'
                : 'A SAFETY NUMBER APPEARS AFTER THE FIRST MESSAGE'}
            </p>
          }
        >
          {(number) => (
            <>
              <p>READ THIS NUMBER TO {peerName()} OVER A CALL OR IN PERSON</p>
              <div
                class="grid grid-cols-4 gap-3 p-4 border-2 border-orange text-center"
                data-safety-number={number()}
              >
                <For each={number().split(' ')}>
                  {(group) => <span class="text-orange text-xs">{group}</span>}
                </For>
              </div>
              <p class="text-gray">
                IF BOTH SCREENS SHOW THE SAME NUMBER, NOBODY IS READING YOUR
                MESSAGES IN BETWEEN, NOT EVEN THIS SERVER. IF THEY DIFFER, STOP
                AND FIND OUT WHY
              </p>
            </>
          )}
        </Show>
      </div>
    </Modal>
  )
}

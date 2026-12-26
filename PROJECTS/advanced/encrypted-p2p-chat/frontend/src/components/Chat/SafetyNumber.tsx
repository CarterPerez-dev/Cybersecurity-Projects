// ===================
// © AngelaMos | 2026
// SafetyNumber.tsx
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

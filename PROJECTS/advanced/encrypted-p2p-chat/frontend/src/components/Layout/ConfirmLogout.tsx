// ===================
// © AngelaMos | 2026
// ConfirmLogout.tsx
// ===================

import type { JSX } from 'solid-js'
import { createSignal } from 'solid-js'
import { authService } from '../../services'
import { showToast } from '../../stores'
import { Button } from '../UI/Button'
import { Modal } from '../UI/Modal'

interface ConfirmLogoutProps {
  isOpen: boolean
  onClose: () => void
}

export function ConfirmLogout(props: ConfirmLogoutProps): JSX.Element {
  const [loading, setLoading] = createSignal(false)

  const handleLogout = async (): Promise<void> => {
    setLoading(true)
    try {
      const { endedOnServer } = await authService.logout()
      if (!endedOnServer) {
        showToast(
          'warning',
          'SIGNED OUT ON THIS DEVICE ONLY',
          'THE SERVER COULD NOT BE REACHED. THE SESSION ENDS WITHIN A DAY'
        )
      }
      props.onClose()
    } catch (error) {
      console.warn('Sign-out failed', error)
      showToast('error', 'SIGN OUT FAILED', 'CLOSE YOUR OTHER TABS AND TRY AGAIN')
    } finally {
      setLoading(false)
    }
  }

  return (
    <Modal
      isOpen={props.isOpen}
      onClose={() => props.onClose()}
      title="SIGN OUT"
      size="md"
    >
      <div class="space-y-4">
        <p class="font-pixel text-[10px] text-white">
          THIS REMOVES YOUR ENCRYPTION KEYS AND YOUR MESSAGES FROM THIS BROWSER.
          THE SERVER ONLY HAS CIPHERTEXT, SO THEY CANNOT BE BROUGHT BACK
        </p>
        <div class="flex items-center gap-3 pt-4 border-t-2 border-dark-gray">
          <Button
            variant="secondary"
            size="md"
            onClick={() => props.onClose()}
            fullWidth
          >
            CANCEL
          </Button>
          <Button
            variant="danger"
            size="md"
            onClick={() => void handleLogout()}
            loading={loading()}
            disabled={loading()}
            fullWidth
          >
            SIGN OUT
          </Button>
        </div>
      </div>
    </Modal>
  )
}

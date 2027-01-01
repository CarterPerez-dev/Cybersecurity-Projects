// ===================
// © AngelaMos | 2026
// ConfirmLogout.tsx
//
// Dialog that says what signing out erases, and then does it
//
// Signing out removes the keys and the messages of the account from this browser.
// If the server does not end the session, that happens all the same, and a toast
// says that it ends by itself within a day. If erasing fails, the dialog stays
// open and a toast asks to close the other tabs.
//
// Key components:
//   ConfirmLogout - Takes isOpen and onClose
//
// Connects to:
//   auth.service.ts - logout()
//   ui.store.ts - showToast()
//   Modal.tsx, Button.tsx - what the dialog is built from
//   Chat.tsx - renders it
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
          'THE SERVER DID NOT END THE SESSION. IT ENDS BY ITSELF WITHIN A DAY'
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
          THE SERVER CANNOT READ THEM, SO THEY CANNOT BE BROUGHT BACK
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

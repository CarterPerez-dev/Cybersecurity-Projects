// ===================
// © AngelaMos | 2026
// modal.test.tsx
//
// Tests for the frame that all dialogs of the admin panel share
//
// jsdom does not know that a locked field loses the focus, so the tests take it
// away, as a browser does.
//
// Tests:
//   It hands over what is in the fields, and does nothing by itself
//   While it is saved only the fields are locked, and it can be closed
//   After a refusal the focus is back where it was
//
// Connects to:
//   modal.tsx - under test
//   admin/index.test.tsx - tests what the pages do with it
// ===================
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Modal } from './modal'

const LOCKED = ':disabled, [inert], [inert] *'

const onSubmit = vi.fn<(data: FormData) => void>()
const onClose = vi.fn()

const createModal = (isPending: boolean): React.ReactElement => (
  <Modal
    title="Edit User"
    submitLabel="Save"
    pendingLabel="Saving..."
    isPending={isPending}
    onSubmit={onSubmit}
    onClose={onClose}
  >
    <input name="email" aria-label="Email" defaultValue="ann@example.com" />
    <select name="role" aria-label="Role" defaultValue="user">
      <option value="user">User</option>
    </select>
  </Modal>
)

const button = (name: string): HTMLElement => screen.getByRole('button', { name })

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('modal', () => {
  it('hands over what is in the fields, and stays open', () => {
    render(createModal(false))

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'ann.smith@example.com' },
    })
    fireEvent.click(button('Save'))

    expect(onSubmit).toHaveBeenCalledOnce()
    expect(Object.fromEntries(onSubmit.mock.calls[0][0])).toEqual({
      email: 'ann.smith@example.com',
      role: 'user',
    })
    expect(onClose).not.toHaveBeenCalled()
  })

  it.each([
    [false, 'Cancel'],
    [true, 'Close'],
  ])('that is saved: %s, can be closed in three ways', (isPending, label) => {
    render(createModal(isPending))

    for (const name of [label, 'Close dialog', 'Close modal']) {
      expect(button(name).matches(LOCKED)).toBe(false)
      fireEvent.click(button(name))
    }

    expect(onClose).toHaveBeenCalledTimes(3)
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('locks its fields as long as it is saved', () => {
    const fields = ['Email', 'Role'].map(
      (label) => () => screen.getByLabelText(label).matches(LOCKED)
    )
    const { rerender } = render(createModal(true))
    expect(fields.map((isLocked) => isLocked())).toEqual([true, true])
    expect(button('Saving...').matches(LOCKED)).toBe(true)

    rerender(createModal(false))

    expect(fields.map((isLocked) => isLocked())).toEqual([false, false])
    expect(button('Save').matches(LOCKED)).toBe(false)
  })

  it.each(['Email', 'Role', 'Save'])(
    'gives the focus back to "%s" after a refusal',
    (label) => {
      const { rerender } = render(createModal(false))
      const element = screen.queryByLabelText(label) ?? button(label)
      element.focus()

      rerender(createModal(true))
      element.blur()
      expect(document.activeElement).toBe(document.body)
      rerender(createModal(false))

      expect(document.activeElement).toBe(element)
    }
  )

  it('takes the focus from nobody when it opens', () => {
    render(
      <>
        <button type="button">Edit user</button>
        <div id="place" />
      </>
    )
    button('Edit user').focus()

    render(createModal(false))

    expect(document.activeElement).toBe(button('Edit user'))
  })
})

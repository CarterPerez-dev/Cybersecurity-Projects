// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests for an upload on the landing page, from the picked file to the outcome
//
// Only the server is replaced, so its answers pass through the app as usual. The
// proxy in front of it refuses a large file with a web page instead of JSON, and
// then the app shows a text of its own.
//
// Tests:
//   The analysis opens under the name of the file, also if it was cached
//   A new analysis replaces an outdated one that was open before
//   A second drop cannot change the name of an upload in progress
//   A refusal is explained, and only once
//
// Connects to:
//   index.tsx - the page under test
//   testing/app.tsx - has serve, openPage, and the sample analysis
// ===================
// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { toast } from 'sonner'
import { describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, HTTP_STATUS, ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import {
  type ApiReply,
  createAnalysis,
  openPage,
  PROXY_ERROR_PAGE,
  refusal,
  SLUG,
  serve,
} from '@/testing/app'

const FILE_NAME = 'sample.bin'

const submitFile = async (): Promise<void> => {
  await screen.findByText('AWAITING SUBJECT')
  const picker = document.querySelector('input[type=file]') as HTMLInputElement
  fireEvent.change(picker, { target: { files: [new File(['x'], FILE_NAME)] } })
  fireEvent.click(await screen.findByRole('button', { name: 'SUBMIT SUBJECT' }))
}

const upload = async (answer: ApiReply): Promise<void> => {
  serve(({ url }) =>
    url === API_ENDPOINTS.UPLOAD ? answer : { data: createAnalysis() }
  )
  await openPage(ROUTES.HOME)
  await submitFile()
}

describe('upload', () => {
  it.each([true, false])(
    'opens the analysis under the name of the file here, cached: %s',
    async (cached) => {
      await upload({ data: { slug: SLUG, cached } })

      await screen.findByRole('heading', { name: FILE_NAME })
    }
  )

  it('keeps the submitted file on screen if another is dropped while waiting', async () => {
    let finish!: () => void
    const pending = new Promise<void>((resolve) => {
      finish = resolve
    })
    serve(async ({ url }) => {
      if (url !== API_ENDPOINTS.UPLOAD) return { data: createAnalysis() }
      await pending
      return { data: { slug: SLUG, cached: false } }
    })
    await openPage(ROUTES.HOME)
    const zone = await screen.findByLabelText('File drop zone')
    const drop = (name: string) =>
      fireEvent.drop(zone, { dataTransfer: { files: [new File(['x'], name)] } })
    drop(FILE_NAME)
    fireEvent.click(await screen.findByRole('button', { name: 'SUBMIT SUBJECT' }))

    try {
      await screen.findByRole('button', { name: 'ANALYZING…' })
      drop('other.bin')
      expect(screen.queryByText(FILE_NAME)).not.toBeNull()
      expect(screen.queryByText('other.bin')).toBeNull()
    } finally {
      finish()
    }
    await screen.findByRole('heading', { name: FILE_NAME })
  })

  it('replaces an outdated analysis that was open before', async () => {
    let is_outdated = true
    serve(({ url }) => {
      if (url !== API_ENDPOINTS.UPLOAD) {
        return { data: createAnalysis({ is_outdated }) }
      }
      is_outdated = false
      return { data: { slug: SLUG, cached: false } }
    })
    await openPage(`/analysis/${SLUG}`)
    await screen.findByText('OUTDATED ANALYSIS')
    fireEvent.click(screen.getByRole('link', { name: 'AXUMORTEM' }))
    await submitFile()

    await screen.findByRole('heading', { name: FILE_NAME })
    expect(screen.queryByText('OUTDATED ANALYSIS')).toBeNull()
  })

  it.each([
    [
      'a file in another format',
      refusal(
        HTTP_STATUS.BAD_REQUEST,
        'INVALID_BINARY',
        'The file is not an ELF, PE, or Mach-O executable'
      ),
      'The file is not an ELF, PE, or Mach-O executable',
    ],
    [
      'a file that takes too long',
      refusal(
        HTTP_STATUS.INTERNAL_SERVER,
        'ANALYSIS_FAILED',
        'The analysis took longer than 60 seconds'
      ),
      'The analysis took longer than 60 seconds',
    ],
    [
      'a file above the limit of the server',
      refusal(
        HTTP_STATUS.PAYLOAD_TOO_LARGE,
        'FILE_TOO_LARGE',
        'The upload is larger than the limit of 4096 bytes'
      ),
      'The upload is larger than the limit of 4096 bytes',
    ],
    [
      'a file above the limit of the proxy',
      { status: HTTP_STATUS.PAYLOAD_TOO_LARGE, data: PROXY_ERROR_PAGE },
      'The file is larger than the server accepts.',
    ],
    [
      'a file while the server has a problem of its own',
      refusal(
        HTTP_STATUS.INTERNAL_SERVER,
        'INTERNAL',
        'Something went wrong on the server. Please try again later.'
      ),
      'Something went wrong on the server. Please try again later.',
    ],
  ])('says once why it refuses %s', async (_, answer, reason) => {
    await upload(answer)
    await vi.waitFor(() => expect(queryClient.isMutating()).toBe(0))

    await screen.findByText(reason)
    expect(toast.getToasts()).toHaveLength(1)
  })
})

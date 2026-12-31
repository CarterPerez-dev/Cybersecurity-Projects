// ===================
// ©AngelaMos | 2026
// settings.test.tsx
//
// Tests for the alert rules and the notification channels on the settings page
//
// Tests:
//   Without an encryption key on the server, the reason replaces the sections
//   Channels that could not be loaded are not reported as missing
//   A test message shows whether a channel or the bot still accepts any
//   The page shows the command that links a bot, until the bot is linked
//   Default rules can be restored, and a refusal is shown with its reason
//
// Connects to:
//   index.tsx - the settings page, under test
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { act } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { toast } from 'sonner'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fakeBackend, render, settle } from '@/test/harness'
import { Component as Settings } from '.'

const CHANNELS = 'get /v1/notifications/channels'
const RULES = 'get /v1/me/alerts/'
const RESTORE = 'post /v1/me/alerts/defaults'

const renderSettings = (): Promise<HTMLElement> =>
  render(
    <MemoryRouter>
      <Settings />
    </MemoryRouter>
  )

const section = (page: HTMLElement, title: string): HTMLElement => {
  const sections = page.querySelectorAll<HTMLElement>('[class*=section_]')
  const found = [...sections].find((element) =>
    element.textContent?.startsWith(title)
  )
  if (!found) throw new Error(`the page has no section ${title}`)
  return found
}

async function press(within: HTMLElement, label: string): Promise<void> {
  const button = [...within.querySelectorAll('button')].find(
    ({ textContent }) => textContent === label
  )
  if (!button) throw new Error(`there is no button ${label}`)
  await act(async () => button.click())
  await settle()
}

const rule = (name: string): object => ({
  id: name,
  name,
  topic: 'kev_added',
  predicate: '',
  cooldown_sec: 0,
  enabled: true,
})

beforeEach(() => {
  vi.useFakeTimers()
})

const bot = (fields: object): object => ({
  configured: true,
  linked: false,
  pending_link: false,
  invalid: false,
  webhook_registered: true,
  ...fields,
})

describe('notification channels', () => {
  it('are replaced by the reason when the server cannot send alerts', async () => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === CHANNELS
        ? { status: 503, data: { code: 'NOTIFICATIONS_DISABLED', message: '' } }
        : { data: [] }
    )
    const page = await renderSettings()
    expect(page.textContent).toContain('NOTIFICATION_ENCRYPTION_KEY')
    for (const title of ['Alert rules', 'Telegram', 'Slack & Discord']) {
      expect(() => section(page, title)).toThrow('has no section')
    }
  })

  it('are not reported as missing when they could not be loaded', async () => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === CHANNELS ? { status: 503 } : { data: [] }
    )
    const page = await renderSettings()
    expect(page.textContent).toContain('Failed to load notification channels')
    expect(page.textContent).not.toContain('No channels configured')
    expect(page.textContent).not.toContain('Register bot')
    expect(section(page, 'Alert rules')).toBeDefined()
  })

  it.each(['Slack & Discord', 'Telegram'])(
    'show whether %s still accepts messages after a test',
    async (title) => {
      const refusal = { status: 502, data: { message: 'status 404' } }
      let refused = false
      fakeBackend(({ url, method }) => {
        const request = `${method} ${url}`
        if (request.startsWith('post')) return refused ? refusal : {}
        if (request !== CHANNELS) return { data: [] }
        return {
          data: {
            channels: [
              {
                id: 'c1',
                type: 'slack',
                label: 'mine',
                invalid: refused,
                created_at: '',
              },
            ],
            telegram: bot({ linked: true, invalid: refused }),
          },
        }
      })
      const page = await renderSettings()
      const test = async (): Promise<string | null> => {
        await press(section(page, title), 'Send test')
        return section(page, title).textContent
      }

      expect(await test()).not.toContain('invalid')
      refused = true
      expect(await test()).toMatch(/invalid.*no alerts/)
      refused = false
      expect(await test()).not.toContain('invalid')
    }
  )
})

describe('telegram bot', () => {
  const telegram = (fields: object): void => {
    fakeBackend(({ method, url }) => ({
      data:
        `${method} ${url}` === CHANNELS
          ? { channels: [], telegram: bot(fields) }
          : [],
    }))
  }

  it('names the command that links the bot to its owner', async () => {
    telegram({ pending_link: true, link_code: '9f86d081' })
    const writeText = vi.fn(async () => undefined)
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } })

    const bot = section(await renderSettings(), 'Telegram')
    expect(bot.textContent).toContain('/start 9f86d081')
    await press(bot, 'Copy')
    expect(writeText).toHaveBeenCalledWith('/start 9f86d081')
  })

  it('asks for nothing more once the bot is linked', async () => {
    telegram({ linked: true })
    const bot = section(await renderSettings(), 'Telegram')
    expect(bot.textContent).toContain('linked')
    expect(bot.textContent).not.toContain('/start')
  })
})

describe('alert rules', () => {
  it('brings back the default rules on request', async () => {
    let rules = [rule('my own rule')]
    const requests = fakeBackend(({ method, url }) => {
      const request = `${method} ${url}`
      if (request === RESTORE) rules = [...rules, rule('KEV')]
      return { data: [RULES, RESTORE].includes(request) ? rules : null }
    })
    const page = await renderSettings()
    expect(section(page, 'Alert rules').textContent).not.toContain('KEV')

    await press(section(page, 'Alert rules'), 'Restore defaults')
    expect(requests).toContain(RESTORE)
    expect(section(page, 'Alert rules').textContent).toMatch(/my own rule.*KEV/)
  })

  it('says why the default rules cannot be added', async () => {
    vi.spyOn(toast, 'error')
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === RESTORE
        ? { status: 409, data: { message: 'an account can have 50 rules' } }
        : { data: [] }
    )
    const page = await renderSettings()
    await press(section(page, 'Alert rules'), 'Restore defaults')
    expect(toast.error).toHaveBeenLastCalledWith(
      'Failed to restore the default rules: an account can have 50 rules'
    )
  })
})

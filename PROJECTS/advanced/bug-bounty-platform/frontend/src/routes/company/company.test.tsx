// ===================
// © AngelaMos | 2026
// company.test.tsx
//
// Tests for the pages on which a company manages its programs and reports
//
// The whole app runs in jsdom, and serve answers in place of the backend. Some
// tests change the data behind an open page, as an admin or another tab would.
//
// Tests:
//   Both lists lead to the oldest entry, and one page alone has no buttons
//   A new program needs a name and a valid slug, and a refusal is explained
//   Rewards and bounties are read to the cent, and nothing is dropped silently
//   A response time and an original that cannot be read are named at the field
//   Edit and triage can clear a field, and send nothing that was not changed
//   What others save over an unsaved change is shown, and an own text waits
//   An old value that others go back to is one of those as well
//   An own save is told from one of others, if it is answered, lost or refused
//   What is typed on a change by others gives way to their next one as well
//   A slow answer does not take the place of something newer
//   Unsaved changes to a program are named, and can be discarded
//   What is typed while a form is being saved stays, whenever a copy arrives
//   Only a status gives way, if it cannot follow the one that was just saved
//   An old copy is not shown again, also on a page that was left and opened again
//   Triage offers what can follow the current status, and links a duplicate
//   A form stays open with its text when the page cannot be loaded again
//   A program is deleted once it is confirmed, and gone from every page
//
// Connects to:
//   inbox/index.tsx, company/programs/index.tsx - the two lists
//   new.tsx, edit.tsx, company/reports/[id].tsx - the three forms
//   edits.ts, query.config.ts - what the forms keep, and which copies they show
//   money.ts, program.types.ts - read amounts and response times
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  AssetType,
  type ProgramDetail,
  ProgramStatus,
  ProgramVisibility,
  REPORT_STATUS_LABELS,
  type ReportDetail,
  ReportStatus,
  Severity,
} from '@/api/types'
import {
  API_ENDPOINTS,
  HTTP_STATUS,
  PAGINATION,
  QUERY_KEYS,
  ROUTES,
  SLA_HINT,
} from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import { MONEY_HINT } from '@/core/lib'
import {
  type ApiReply,
  createProgram,
  createProgramSummary,
  createReport,
  createReportSummary,
  holdAnswer,
  listPage,
  openPage,
  serve,
  signIn,
  storeInOtherTab,
} from '@/testing/app'

const TOTAL = PAGINATION.DEFAULT_SIZE + 3

const type = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const textIn = (label: string): string =>
  screen.getByLabelText<HTMLInputElement>(label).value

const messageAt = (label: string): string | null => {
  const field = screen.getByLabelText(label)
  if (field.getAttribute('aria-invalid') !== 'true') return null
  const id = field.getAttribute('aria-describedby') ?? ''
  return document.getElementById(id)?.textContent ?? null
}

const overtaken = (): string | null | undefined =>
  screen.queryByText(/^Changed in the meantime/)?.textContent

const reports = Array.from({ length: TOTAL }, (_, i) =>
  createReportSummary(i + 1)
)
const programs = Array.from({ length: TOTAL }, (_, i) =>
  createProgramSummary(i + 1)
)

const pageButton = (name: string): HTMLButtonElement =>
  screen.getByRole('button', { name })

const WRONG_HOURS = ['', '0', '721', '1.5', '-5', 'soon']

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('company lists', () => {
  it.each([
    [ROUTES.COMPANY.INBOX, reports, 'Report'],
    [ROUTES.COMPANY.PROGRAMS, programs, 'Program'],
  ])('%s reaches the oldest entry', async (path, entries, label) => {
    signIn()
    serve(({ params }) => listPage<unknown>(entries, params))
    await openPage(path)
    await screen.findByText(`${label} 1`)
    expect(pageButton('Previous').disabled).toBe(true)

    fireEvent.click(pageButton('Next'))

    await screen.findByText(`${label} ${TOTAL}`)
    expect(screen.queryByText(`${label} 1`)).toBeNull()
    expect(screen.getByText('Page 2 of 2')).toBeDefined()
    expect(pageButton('Next').disabled).toBe(true)
  })

  it.each([
    [ROUTES.COMPANY.INBOX, reports, 'Report 1'],
    [ROUTES.COMPANY.PROGRAMS, programs, 'Program 1'],
  ])('%s has no paging for a single page', async (path, entries, first) => {
    signIn()
    serve(({ params }) => listPage<unknown>(entries.slice(0, 2), params))

    await openPage(path)

    await screen.findByText(first)
    expect(screen.queryByRole('button', { name: 'Next' })).toBeNull()
  })
})

describe('new program page', () => {
  const openForm = async (reply: ApiReply = {}): Promise<unknown[]> => {
    const sent: unknown[] = []
    signIn()
    serve(({ method, body }) => {
      if (method === 'POST') sent.push(body)
      return reply
    })
    await openPage(ROUTES.COMPANY.NEW_PROGRAM)
    await screen.findByLabelText('URL Slug')
    return sent
  }

  it.each([
    ['my-company-2', true],
    ['My_Company', false],
    ['my company', false],
  ])('checks the slug %s before it is sent', async (slug, isValid) => {
    await openForm()

    type('URL Slug', slug)

    const field = screen.getByLabelText<HTMLInputElement>('URL Slug')
    expect(field.checkValidity()).toBe(isValid)
  })

  it('says why the server refuses a slug', async () => {
    const reason = "'mine' is reserved, choose another slug"
    await openForm({
      status: HTTP_STATUS.UNPROCESSABLE,
      data: { detail: [{ msg: reason, type: 'value_error' }] },
    })

    type('Program Name', 'Mine')
    press('Create Program')

    await screen.findByText(`Failed to create program: ${reason}`)
  })

  it('needs a name that is more than spaces', async () => {
    await openForm()

    type('Program Name', '   ')
    type('URL Slug', 'acme')

    expect(pageButton('Create Program').disabled).toBe(true)
  })

  it.each(WRONG_HOURS)(
    'says what a response time of "%s" should be, and waits with the program',
    async (hours) => {
      const sent = await openForm({ data: createProgram(1) })
      type('Program Name', 'Acme')
      type('Response SLA (hours)', hours)
      expect(messageAt('Response SLA (hours)')).toBeNull()

      press('Create Program')
      expect(messageAt('Response SLA (hours)')).toBe(SLA_HINT)
      expect(textIn('Response SLA (hours)')).toBe(hours)
      type('Response SLA (hours)', '720')
      expect(messageAt('Response SLA (hours)')).toBeNull()
      press('Create Program')

      await screen.findByText('Program "Program 1" created successfully')
      expect(sent).toMatchObject([{ response_sla_hours: 720 }])
    }
  )
})

const REWARD = {
  severity: Severity.CRITICAL,
  min_bounty: 100000,
  max_bounty: 500000,
}

const tier = {
  ...REWARD,
  id: '019b0000-0000-7000-8000-000000000050',
  created_at: '2026-01-06T01:01:22.847036Z',
  updated_at: null,
  program_id: createProgram(1).id,
  currency: 'USD',
}

const asset = {
  id: '019b0000-0000-7000-8000-000000000060',
  created_at: tier.created_at,
  updated_at: null,
  program_id: createProgram(1).id,
  asset_type: AssetType.DOMAIN,
  identifier: 'legacy.example.com',
  in_scope: false,
  description: 'Switched off in May',
}

describe('edit program page', () => {
  const openProgram = async (
    current: () => ProgramDetail,
    sent: unknown[] = []
  ): Promise<void> => {
    signIn()
    serve(({ method, body }) => {
      if (method === 'GET') return { data: current() }
      sent.push(body)
      return { data: method === 'PUT' ? body : current() }
    })
    await openPage(ROUTES.COMPANY.EDIT_PROGRAM(current().slug))
    await screen.findByText(`Edit: ${current().name}`)
  }

  const unsaved = (): string | null | undefined =>
    screen.queryByText(/^Unsaved changes/)?.textContent

  const openStored = async (
    fields: Partial<ProgramDetail>
  ): Promise<{
    sent: unknown[]
    saveElsewhere: (changes: Partial<ProgramDetail>) => void
  }> => {
    let program = createProgram(1, fields)
    const sent: unknown[] = []
    signIn()
    serve(({ method, body }) => {
      if (method === 'GET') return { data: program }
      sent.push(body)
      if (method === 'PUT') return { data: body }
      program = { ...program, ...body }
      return { data: program }
    })
    await openPage(ROUTES.COMPANY.EDIT_PROGRAM(program.slug))
    await screen.findByText(`Edit: ${program.name}`)
    return {
      sent,
      saveElsewhere: (changes) => {
        program = { ...program, ...changes }
      },
    }
  }

  const comeBack = async (visit: string): Promise<void> => {
    if (visit === 'the next visit') {
      cleanup()
      queryClient.clear()
      await openPage(ROUTES.COMPANY.EDIT_PROGRAM('program-1'))
      await screen.findByText(/^Edit:/)
    } else {
      await queryClient.invalidateQueries()
    }
  }

  const firstReward = (): string[] =>
    ['Min', 'Max'].map(
      (label) => screen.getAllByPlaceholderText<HTMLInputElement>(label)[0].value
    )

  it('can empty the description and the rules', async () => {
    const program = createProgram(1, {
      description: 'All our domains',
      rules: 'No denial of service',
    })
    const sent: unknown[] = []
    await openProgram(() => program, sent)

    type('Description', '')
    type('Rules', '  ')
    press('Save Changes')

    await screen.findByText('Program "Program 1" updated successfully')
    expect(sent).toEqual([{ description: null, rules: null }])
  })

  it('does not reopen a program that an admin has closed meanwhile', async () => {
    let program = createProgram(1)
    const sent: unknown[] = []
    await openProgram(() => program, sent)

    program = { ...program, name: 'Moderated', status: ProgramStatus.CLOSED }
    queryClient.invalidateQueries()
    await screen.findByText('Edit: Moderated')
    type('Description', 'All our domains')
    press('Save Changes')

    await screen.findByText('Program "Moderated" updated successfully')
    expect(sent).toEqual([{ description: 'All our domains' }])
  })

  it('adds a text from an earlier visit to what others have saved since', async () => {
    let program = createProgram(1)
    const sent: unknown[] = []
    await openProgram(() => program)
    type('Description', 'All our domains')
    cleanup()
    queryClient.clear()

    program = { ...program, name: 'Moderated', status: ProgramStatus.CLOSED }
    await openProgram(() => program, sent)
    expect(textIn('Description')).toBe('All our domains')
    expect(textIn('Status')).toBe(ProgramStatus.CLOSED)
    press('Save Changes')

    await screen.findByText('Program "Moderated" updated successfully')
    expect(sent).toEqual([{ description: 'All our domains' }])
  })

  it('has a text of its own for each program', async () => {
    const first = createProgram(1)
    const second = createProgram(2)
    signIn()
    serve(({ url }) => ({
      data: url === API_ENDPOINTS.PROGRAMS.BY_SLUG(first.slug) ? first : second,
    }))
    await openPage(ROUTES.COMPANY.EDIT_PROGRAM(second.slug))
    await screen.findByText('Edit: Program 2')
    await router.navigate(ROUTES.COMPANY.EDIT_PROGRAM(first.slug))
    await screen.findByText('Edit: Program 1')
    type('Rules', 'For the first program')
    type('Low maximum', '500')

    await router.navigate(ROUTES.COMPANY.EDIT_PROGRAM(second.slug))
    await screen.findByText('Edit: Program 2')
    expect([textIn('Rules'), textIn('Low maximum')]).toEqual(['', ''])

    await router.navigate(ROUTES.COMPANY.EDIT_PROGRAM(first.slug))
    await screen.findByText('Edit: Program 1')
    expect(textIn('Rules')).toBe('For the first program')
  })

  it('says that a change is not saved yet, and can drop it', async () => {
    const answers = [false, true]
    vi.stubGlobal(
      'confirm',
      vi.fn(() => answers.shift())
    )
    await openProgram(() => createProgram(1, { rules: 'No denial of service' }))
    expect(unsaved()).toBeUndefined()
    type('Rules', 'Anything goes')
    type('Status', ProgramStatus.PAUSED)
    expect(unsaved()).toBe('Unsaved changes: Status, Rules')

    press('Discard Changes')
    expect(textIn('Rules')).toBe('Anything goes')
    press('Discard Changes')

    expect(textIn('Rules')).toBe('No denial of service')
    expect(textIn('Status')).toBe(ProgramStatus.ACTIVE)
    expect(unsaved()).toBeUndefined()
  })

  it('has nothing to save once the old text is back', async () => {
    await openProgram(() => createProgram(1, { rules: 'No denial of service' }))

    type('Rules', 'Anything goes')
    type('Rules', 'No denial of service')

    expect(unsaved()).toBeUndefined()
    expect(screen.queryByRole('button', { name: 'Discard Changes' })).toBeNull()
  })

  const CHOICES = [
    {
      field: 'Status',
      choice: ProgramStatus.ACTIVE,
      ofOthers: ProgramStatus.CLOSED,
      stored: { status: ProgramStatus.CLOSED },
    },
    {
      field: 'Visibility',
      choice: ProgramVisibility.PUBLIC,
      ofOthers: ProgramVisibility.INVITE_ONLY,
      stored: { visibility: ProgramVisibility.INVITE_ONLY },
    },
    {
      field: 'Response SLA (hours)',
      choice: '24',
      ofOthers: '48',
      stored: { response_sla_hours: 48 },
    },
  ]
  const PAUSED = {
    status: ProgramStatus.PAUSED,
    visibility: ProgramVisibility.PRIVATE,
  }

  it.each(CHOICES)(
    'forgets a choice for $field that was not saved when the page is left',
    async ({ field, choice }) => {
      await openStored(PAUSED)
      const inForce = textIn(field)
      type(field, choice)
      expect(unsaved()).toBe(`Unsaved changes: ${field}`)

      await comeBack('the next visit')

      expect(textIn(field)).toBe(inForce)
      expect(unsaved()).toBeUndefined()
    }
  )

  it.each(CHOICES)(
    'shows and keeps what others have set for $field meanwhile, and says so',
    async ({ field, choice, ofOthers, stored }) => {
      const { sent, saveElsewhere } = await openStored(PAUSED)
      type(field, choice)
      saveElsewhere(stored)

      await comeBack('the open page')
      await waitFor(() => expect(textIn(field)).toBe(ofOthers))
      expect(overtaken()).toContain(`Changed in the meantime: ${field}.`)
      type('Description', 'All our domains')
      press('Save Changes')

      await screen.findByText('Program "Program 1" updated successfully')
      expect(sent).toEqual([{ description: 'All our domains' }])
      await waitFor(() => expect(overtaken()).toBeUndefined())
    }
  )

  describe.each(['the next visit', 'the open page'])(
    'text that others have changed by %s',
    (visit) => {
      const OLD = 'No denial of service'
      const OWN = 'No denial of service, no spam'
      const NEW = 'Written over a whole day in the other browser'

      const openOvertaken = async (): Promise<unknown[]> => {
        const { sent, saveElsewhere } = await openStored({ rules: OLD })
        type('Rules', OWN)
        saveElsewhere({ rules: NEW })
        await comeBack(visit)
        await screen.findByText(OWN)
        return sent
      }

      it('is shown and stays, next to the own one', async () => {
        const sent = await openOvertaken()
        const field = screen.getByLabelText<HTMLTextAreaElement>('Rules')
        expect(field.value).toBe(NEW)
        expect(field.readOnly).toBe(true)
        expect(unsaved()).toBe('Unsaved changes: Rules')
        expect(overtaken()).toBeUndefined()

        type('Name', 'Acme')
        press('Save Changes')

        await screen.findByText('Program "Acme" updated successfully')
        expect(sent).toEqual([{ name: 'Acme' }])
        expect(screen.getByText(OWN)).toBeDefined()
        expect(unsaved()).toBe('Unsaved changes: Rules')
      })

      it('can be replaced with the own one', async () => {
        const sent = await openOvertaken()

        press('Use My Text')
        const field = screen.getByLabelText<HTMLTextAreaElement>('Rules')
        expect(field.value).toBe(OWN)
        expect(field.readOnly).toBe(false)
        expect(document.activeElement).toBe(field)
        press('Save Changes')

        await screen.findByText('Program "Program 1" updated successfully')
        expect(sent).toEqual([{ rules: OWN }])
      })

      it('can be kept for good', async () => {
        await openOvertaken()

        press('Discard My Text')

        expect(textIn('Rules')).toBe(NEW)
        expect(document.activeElement).toBe(screen.getByLabelText('Rules'))
        expect(screen.queryByText(OWN)).toBeNull()
        expect(unsaved()).toBeUndefined()
        await comeBack('the next visit')
        expect(textIn('Rules')).toBe(NEW)
        expect(screen.queryByText(OWN)).toBeNull()
      })
    }
  )

  it('leaves an own text aside that waits when another tab writes its drafts', async () => {
    const { sent, saveElsewhere } = await openStored({ rules: 'No spam' })
    type('Rules', 'No spam, no phishing')
    for (const rules of ['Ask before you scan', 'No spam']) {
      saveElsewhere({ rules })
      await comeBack('the open page')
      await waitFor(() => expect(textIn('Rules')).toBe(rules))
    }

    storeInOtherTab({ ...localStorage })

    expect(textIn('Rules')).toBe('No spam')
    expect(screen.getByText('No spam, no phishing')).toBeDefined()
    type('Name', 'Acme')
    press('Save Changes')
    await screen.findByText('Program "Acme" updated successfully')
    expect(sent).toEqual([{ name: 'Acme' }])
  })

  it('can still be emptied when others have changed the text meanwhile', async () => {
    const { sent, saveElsewhere } = await openStored({ rules: 'No spam' })
    type('Rules', '')
    saveElsewhere({ rules: 'No spam at all' })
    await comeBack('the next visit')

    await screen.findByText('(empty)')
    press('Use My Text')
    press('Save Changes')

    await screen.findByText('Program "Program 1" updated successfully')
    expect(sent).toEqual([{ rules: null }])
  })

  it('shows and keeps a reward that others have saved meanwhile, and says so', async () => {
    const { sent, saveElsewhere } = await openStored({ reward_tiers: [tier] })
    type('Critical maximum', '7500')
    saveElsewhere({ reward_tiers: [{ ...tier, max_bounty: 600000 }] })

    await comeBack('the open page')
    await waitFor(() => expect(textIn('Critical maximum')).toBe('6000'))
    expect(overtaken()).toContain('Changed in the meantime: Critical maximum.')
    type('Low maximum', '50')
    press('Save Rewards')

    await screen.findByText('Reward tiers updated successfully')
    expect(sent).toEqual([
      [
        { ...REWARD, max_bounty: 600000 },
        { severity: Severity.LOW, min_bounty: 0, max_bounty: 5000 },
      ],
    ])
  })

  it.each(WRONG_HOURS)(
    'does not save a response time of "%s", and says what it should be',
    async (hours) => {
      const sent: unknown[] = []
      await openProgram(() => createProgram(1), sent)

      type('Response SLA (hours)', hours)
      press('Save Changes')
      expect(messageAt('Response SLA (hours)')).toBe(SLA_HINT)
      expect(textIn('Response SLA (hours)')).toBe(hours)
      type('Response SLA (hours)', '24')
      press('Save Changes')

      await screen.findByText('Program "Program 1" updated successfully')
      expect(sent).toEqual([{ response_sla_hours: 24 }])
    }
  )

  it('shows the description of each asset', async () => {
    await openProgram(() => createProgram(1, { assets: [asset] }))

    expect(screen.getByText('Switched off in May')).toBeDefined()
  })

  it('shows the rewards of the server after an earlier visit', async () => {
    let program = createProgram(1)
    const sent: unknown[] = []
    await openProgram(() => program)
    cleanup()
    queryClient.clear()
    program = { ...program, reward_tiers: [tier] }

    await openProgram(() => program, sent)
    const shown = firstReward()
    press('Save Rewards')

    await screen.findByText('Reward tiers updated successfully')
    expect(shown).toEqual(['1000', '5000'])
    expect(sent).toEqual([[REWARD]])
  })

  it('shows rewards that are saved elsewhere while it is open', async () => {
    let program = createProgram(1)
    await openProgram(() => program)

    program = { ...program, reward_tiers: [tier] }
    queryClient.invalidateQueries()

    await waitFor(() => expect(firstReward()).toEqual(['1000', '5000']))
  })

  it.each([
    ['99.50', '1000', 9950, 100000],
    ['99,50', '1000,5', 9950, 100050],
    ['0.01', '0.29', 1, 29],
    ['', '500', 0, 50000],
    ['0', '0', 0, 0],
  ])(
    'saves a reward from "%s" to "%s" to the cent',
    async (min, max, low, high) => {
      const sent: unknown[] = []
      await openProgram(() => createProgram(1), sent)

      type('High minimum', min)
      type('High maximum', max)
      press('Save Rewards')

      await screen.findByText('Reward tiers updated successfully')
      expect(sent).toEqual([
        [{ severity: Severity.HIGH, min_bounty: low, max_bounty: high }],
      ])
    }
  )

  it('shows cents, and sends them back as they were', async () => {
    const cents = { ...REWARD, min_bounty: 9950, max_bounty: 10005 }
    const sent: unknown[] = []
    await openProgram(
      () => createProgram(1, { reward_tiers: [{ ...tier, ...cents }] }),
      sent
    )
    const shown = firstReward()

    press('Save Rewards')

    await screen.findByText('Reward tiers updated successfully')
    expect(shown).toEqual(['99.50', '100.05'])
    expect(sent).toEqual([[cents]])
  })

  it.each([
    ['1,000', '5000', 'Low minimum', MONEY_HINT],
    ['100', 'five', 'Low maximum', MONEY_HINT],
    ['100', '-500', 'Low maximum', MONEY_HINT],
    ['500', '', 'Low maximum', 'A minimum needs a maximum'],
    ['500', '0', 'Low maximum', 'The maximum is below the minimum'],
    ['500', '499.99', 'Low maximum', 'The maximum is below the minimum'],
  ])(
    'sends nothing for a reward from "%s" to "%s", and says why at the %s',
    async (min, max, field, message) => {
      const sent: unknown[] = []
      await openProgram(() => createProgram(1, { reward_tiers: [tier] }), sent)
      type('Low minimum', min)
      type('Low maximum', max)

      press('Save Rewards')

      expect(messageAt(field)).toBe(message)
      expect([textIn('Low minimum'), textIn('Low maximum')]).toEqual([min, max])

      type('Low minimum', '')
      type('Low maximum', '')
      press('Save Rewards')
      await screen.findByText('Reward tiers updated successfully')
      expect(sent).toEqual([[REWARD]])
    }
  )

  it('keeps what is typed when the same rewards arrive in another order', async () => {
    const other = { ...tier, id: createProgram(2).id, severity: Severity.LOW }
    let program = createProgram(1, { reward_tiers: [tier, other] })
    await openProgram(() => program)
    type('Medium maximum', '750')

    program = { ...program, name: 'Renamed', reward_tiers: [other, tier] }
    queryClient.invalidateQueries()

    await screen.findByText('Edit: Renamed')
    expect(textIn('Medium maximum')).toBe('750')
  })

  describe('form for a new asset', () => {
    let line: Promise<void> | undefined

    const openAssetForm = async (): Promise<() => void> => {
      const answer = holdAnswer()
      let program = createProgram(1)
      line = undefined
      signIn()
      serve(async ({ method, body }) => {
        if (method === 'GET') {
          await line
          return { data: program }
        }
        const added = { ...asset, ...body, description: null }
        program = { ...program, assets: [added] }
        await answer.isGiven
        return { data: added }
      })
      await openPage(ROUTES.COMPANY.EDIT_PROGRAM('program-1'))
      await screen.findByText('Edit: Program 1')
      press('Add Asset')
      type('Identifier', 'first.example.com')
      return answer.give
    }

    it('is closed and empty once the asset is added', async () => {
      const giveAnswer = await openAssetForm()

      press('Add Asset')
      giveAnswer()

      await screen.findByText('first.example.com')
      await waitFor(() =>
        expect(screen.queryByLabelText('Identifier')).toBeNull()
      )
      press('Add Asset')
      expect(textIn('Identifier')).toBe('')
    })

    it.each([
      ['the open page', AssetType.API, false],
      ['the next visit', AssetType.DOMAIN, true],
    ])(
      'starts on %s with the type %s, after one for an API out of scope',
      async (visit, assetType, isInScope) => {
        const giveAnswer = await openAssetForm()
        type('Type', AssetType.API)
        fireEvent.click(screen.getByLabelText('In Scope'))
        press('Add Asset')
        giveAnswer()
        await waitFor(() =>
          expect(screen.queryByLabelText('Identifier')).toBeNull()
        )

        await comeBack(visit)
        press('Add Asset')

        const scope = screen.getByLabelText<HTMLInputElement>('In Scope')
        expect([textIn('Type'), scope.checked]).toEqual([assetType, isInScope])
      }
    )

    it('adds an asset once, also if the new list overtakes the answer', async () => {
      const slowLine = holdAnswer()
      const giveAnswer = await openAssetForm()
      press('Add Asset')
      await screen.findByRole('button', { name: 'Adding...' })
      await queryClient.invalidateQueries()
      await screen.findByText('first.example.com')

      line = slowLine.isGiven
      giveAnswer()
      await screen.findByText('Asset added successfully')

      const queryKey = QUERY_KEYS.PROGRAMS.BY_SLUG('program-1')
      expect(queryClient.isFetching({ queryKey })).toBe(1)
      expect(screen.getAllByText('first.example.com')).toHaveLength(1)
      slowLine.give()
    })

    it.each([
      ['Identifier', 'second.example.com'],
      ['Description (optional)', 'Belongs to a customer'],
    ])('keeps the %s that is typed while it is added', async (field, text) => {
      const giveAnswer = await openAssetForm()

      press('Add Asset')
      await screen.findByRole('button', { name: 'Adding...' })
      type(field, text)
      giveAnswer()

      await screen.findByText('first.example.com')
      await screen.findByRole('button', { name: 'Add Asset' })
      expect(textIn(field)).toBe(text)
    })
  })

  describe('deletion of a program', () => {
    const openOwnProgram = async (isConfirmed: boolean): Promise<string[]> => {
      const program = createProgram(1)
      const deleted: string[] = []
      vi.stubGlobal(
        'confirm',
        vi.fn(() => isConfirmed)
      )
      signIn()
      serve(({ method, url, params }) => {
        if (method === 'DELETE') {
          deleted.push(url)
          return { status: HTTP_STATUS.NO_CONTENT }
        }
        const isGone = deleted.length > 0
        if (url === API_ENDPOINTS.PROGRAMS.MINE) {
          return listPage(isGone ? [] : [createProgramSummary(1)], params)
        }
        return isGone ? { status: HTTP_STATUS.NOT_FOUND } : { data: program }
      })
      await openPage(ROUTES.COMPANY.EDIT_PROGRAM(program.slug))
      await screen.findByText('Edit: Program 1')
      type('Rules', 'Half a sentence')
      press('Add Asset')
      type('Identifier', 'Half an address')
      press('Delete Program')
      return deleted
    }

    it('leads back to the list, and no page shows it any more', async () => {
      const deleted = await openOwnProgram(true)

      await screen.findByText("You haven't created any programs yet")
      expect(deleted).toEqual([API_ENDPOINTS.PROGRAMS.BY_ID(programs[0].id)])
      expect(JSON.stringify({ ...localStorage })).not.toContain('Half ')

      await router.navigate(ROUTES.COMPANY.EDIT_PROGRAM('program-1'))
      await screen.findByText('Program not found')
    })

    it('does not happen before it is confirmed', async () => {
      const deleted = await openOwnProgram(false)

      type('Description', 'Still here')
      press('Save Changes')

      await screen.findByText(/updated successfully$/)
      expect(deleted).toEqual([])
    })
  })
})

describe('triage page', () => {
  const openReport = async (
    status: ReportStatus,
    triage: () => ApiReply = () => ({})
  ): Promise<HTMLSelectElement> => {
    const report = createReport(1, { status })
    signIn()
    serve(({ method }) => (method === 'PATCH' ? triage() : { data: report }))
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    return screen.findByLabelText<HTMLSelectElement>('Status')
  }

  it.each([
    [ReportStatus.NEW, ['New', 'Triaging']],
    [
      ReportStatus.TRIAGING,
      [
        'Triaging',
        'Needs More Info',
        'Accepted',
        'Duplicate',
        'Informative',
        'N/A',
      ],
    ],
    [ReportStatus.ACCEPTED, ['Accepted', 'Resolved']],
    [ReportStatus.DISCLOSED, ['Disclosed']],
  ])('offers what can follow %s', async (status, labels) => {
    const select = await openReport(status)

    expect(Array.from(select.options, (option) => option.text)).toEqual(labels)
  })

  it('forgets the chosen status once the report has moved on', async () => {
    const report = createReport(1, { status: ReportStatus.TRIAGING })
    const sent: unknown[] = []
    let current = report
    signIn()
    serve(({ method, body }) => {
      if (method === 'PATCH') sent.push(body)
      return { data: current }
    })
    await openPage(ROUTES.COMPANY.REPORT(report.id))
    fireEvent.change(await screen.findByLabelText('Status'), {
      target: { value: ReportStatus.DUPLICATE },
    })

    current = { ...report, status: ReportStatus.ACCEPTED }
    queryClient.invalidateQueries()
    await screen.findByRole('option', { name: 'Resolved' })
    fireEvent.click(screen.getByRole('button', { name: 'Update Triage' }))

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{}])
  })

  const openTriage = async (
    current: () => ReportDetail,
    save: (changes: Partial<ReportDetail>) => void
  ): Promise<void> => {
    signIn()
    serve(({ method, body }) => {
      if (method === 'PATCH') save(body)
      return { data: current() }
    })
    await openPage(ROUTES.COMPANY.REPORT(current().id))
    await screen.findByLabelText('Final Severity')
  }

  it('forgets only the status when the report moves on step by step', async () => {
    let report = createReport(1)
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => sent.push(changes)
    )
    type('Status', ReportStatus.TRIAGING)
    type('CWE ID', 'CWE-79')

    for (const status of [
      ReportStatus.TRIAGING,
      ReportStatus.NEEDS_MORE_INFO,
    ] as const) {
      report = { ...report, status }
      queryClient.invalidateQueries()
      await screen.findByText(REPORT_STATUS_LABELS[status], {
        selector: '[data-status]',
      })
    }

    expect(textIn('Status')).toBe(ReportStatus.NEEDS_MORE_INFO)
    press('Update Triage')
    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{ cwe_id: 'CWE-79' }])
  })

  it('can take back an assessment', async () => {
    const report = createReport(1, {
      status: ReportStatus.TRIAGING,
      severity_final: Severity.CRITICAL,
      cvss_score: 9.8,
      cwe_id: 'CWE-79',
      bounty_amount: 0,
    })
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => sent.push(changes)
    )

    type('Final Severity', '')
    type('CVSS Score', '')
    type('CWE ID', ' ')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([
      { severity_final: null, cvss_score: null, cwe_id: null },
    ])
  })

  it('can take back what was saved a moment ago', async () => {
    let report = createReport(1)
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => {
        sent.push(changes)
        report = { ...report, ...changes }
      }
    )

    for (const [cwe, stored] of [
      ['CWE-79', 'CWE-79'],
      ['', null],
    ]) {
      type('CWE ID', cwe ?? '')
      press('Update Triage')
      await waitFor(() => expect(report.cwe_id).toBe(stored))
      await waitFor(() =>
        expect(pageButton('Update Triage').disabled).toBe(false)
      )
    }

    expect(sent).toEqual([{ cwe_id: 'CWE-79' }, { cwe_id: null }])
  })

  it('keeps the severity that an admin has set meanwhile', async () => {
    let report = createReport(1)
    const sent: unknown[] = []
    await openTriage(
      () => report,
      (changes) => sent.push(changes)
    )

    report = { ...report, severity_final: Severity.CRITICAL }
    queryClient.invalidateQueries()
    await screen.findByText('Critical', { selector: '[data-severity]' })
    type('CWE ID', 'CWE-79')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{ cwe_id: 'CWE-79' }])
  })

  it.each([
    ['Bounty Amount ($)', '750', { bounty_amount: 50000 }, '500'],
    ['Final Severity', Severity.HIGH, { severity_final: Severity.LOW }, 'low'],
    ['CVSS Score', '9.8', { cvss_score: 4.2 }, '4.2'],
  ])(
    'shows and keeps the %s that an admin has set over an unsaved one',
    async (field, own, changes, ofTheAdmin) => {
      let report = createReport(1)
      const sent: unknown[] = []
      await openTriage(
        () => report,
        (body) => sent.push(body)
      )
      type(field, own)

      report = { ...report, ...changes }
      queryClient.invalidateQueries()
      await waitFor(() => expect(textIn(field)).toBe(ofTheAdmin))
      expect(overtaken()).toContain(`Changed in the meantime: ${field}.`)
      type('CWE ID', 'CWE-79')
      press('Update Triage')

      await screen.findByText('Report triaged successfully')
      expect(sent).toEqual([{ cwe_id: 'CWE-79' }])
    }
  )

  it('says why the server refuses a change', async () => {
    const reason = "Cannot transition from 'new' to 'triaging'"
    const select = await openReport(ReportStatus.NEW, () => ({
      status: HTTP_STATUS.UNPROCESSABLE,
      data: { detail: reason },
    }))

    fireEvent.change(select, { target: { value: ReportStatus.TRIAGING } })
    fireEvent.click(screen.getByRole('button', { name: 'Update Triage' }))

    await screen.findByText(`Failed to triage report: ${reason}`)
  })

  it('shows and reads the cents of a bounty', async () => {
    const sent: unknown[] = []
    await openTriage(
      () => createReport(1, { bounty_amount: 9950 }),
      (changes) => sent.push(changes)
    )
    expect(screen.getByText('$99.50')).toBeDefined()
    expect(textIn('Bounty Amount ($)')).toBe('99.50')

    type('Bounty Amount ($)', '1,15')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{ bounty_amount: 115 }])
  })

  it.each(['1,000', '5k', '-5'])(
    'does not send a bounty of "%s", and says what it should be',
    async (amount) => {
      const sent: unknown[] = []
      await openTriage(
        () => createReport(1),
        (changes) => sent.push(changes)
      )

      type('Bounty Amount ($)', amount)
      press('Update Triage')
      expect(messageAt('Bounty Amount ($)')).toBe(MONEY_HINT)
      type('Bounty Amount ($)', '1000')
      press('Update Triage')

      await screen.findByText('Report triaged successfully')
      expect(sent).toEqual([{ bounty_amount: 100000 }])
    }
  )

  it('waits with a CVSS score that is out of range', async () => {
    const sent: unknown[] = []
    await openTriage(
      () => createReport(1),
      (changes) => sent.push(changes)
    )

    type('CVSS Score', '11')
    press('Update Triage')
    type('CVSS Score', '9.8')
    press('Update Triage')

    await screen.findByText('Report triaged successfully')
    expect(sent).toEqual([{ cvss_score: 9.8 }])
  })

  describe('duplicate', () => {
    const original = createReport(2)
    const address = `https://example.com${ROUTES.COMPANY.REPORT(original.id)}`

    const openDuplicate = async (): Promise<unknown[]> => {
      let report = createReport(1, { status: ReportStatus.TRIAGING })
      const sent: unknown[] = []
      signIn()
      serve(({ method, url, body }) => {
        if (url === API_ENDPOINTS.REPORTS.BY_ID(original.id)) {
          return { data: original }
        }
        if (method === 'PATCH') {
          sent.push(body)
          report = { ...report, ...body }
        }
        return { data: report }
      })
      await openPage(ROUTES.COMPANY.REPORT(report.id))
      await screen.findByLabelText('Status')
      expect(screen.queryByLabelText('Duplicate Of')).toBeNull()
      type('Status', ReportStatus.DUPLICATE)
      return sent
    }

    it.each([address, original.id.toUpperCase()])(
      'is linked to the original behind %s',
      async (text) => {
        const sent = await openDuplicate()

        type('Duplicate Of', text)
        press('Update Triage')

        const link = await screen.findByRole('link', { name: 'Original report' })
        expect(sent).toEqual([
          { status: ReportStatus.DUPLICATE, duplicate_of_id: original.id },
        ])
        fireEvent.click(link)
        await screen.findByRole('heading', { name: 'Report 2' })
        expect(screen.queryByLabelText('Duplicate Of')).toBeNull()
      }
    )

    it('needs an original that can be found, or none', async () => {
      const sent = await openDuplicate()

      type('Duplicate Of', 'the one from May')
      press('Update Triage')
      expect(messageAt('Duplicate Of')).toBe(
        'Enter the address or the ID of the original report'
      )
      type('Duplicate Of', '')
      press('Update Triage')

      await screen.findByText('Report triaged successfully')
      expect(sent).toEqual([{ status: ReportStatus.DUPLICATE }])
    })

    it('leads to the original with the assessment of that one', async () => {
      const known = createReport(2, { cwe_id: 'CWE-79' })
      const repeated = createReport(1, { duplicate_of_id: known.id })
      signIn()
      serve(({ url }) => ({
        data: url === API_ENDPOINTS.REPORTS.BY_ID(known.id) ? known : repeated,
      }))
      await openPage(ROUTES.COMPANY.REPORT(known.id))
      await screen.findByDisplayValue('CWE-79')
      await router.navigate(ROUTES.COMPANY.REPORT(repeated.id))

      fireEvent.click(
        await screen.findByRole('link', { name: 'Original report' })
      )

      await screen.findByRole('heading', { name: 'Report 2' })
      expect(textIn('CWE ID')).toBe('CWE-79')
    })

    it('is not sent with another status', async () => {
      const sent = await openDuplicate()
      type('Duplicate Of', address)

      type('Status', ReportStatus.ACCEPTED)
      press('Update Triage')

      await screen.findByText('Report triaged successfully')
      expect(sent).toEqual([{ status: ReportStatus.ACCEPTED }])
    })
  })
})

describe('form that is being saved', () => {
  const program = createProgram(1)
  const report = createReport(1)
  const reward = { severity: Severity.HIGH, min_bounty: 0 }

  const saveRewards = (): void => {
    type('High maximum', '500')
    press('Save Rewards')
  }

  const FORMS = [
    {
      name: 'details of a program',
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'Name',
      isTextKept: true,
      button: 'Save Changes',
      before: { name: 'Program 1' },
      oldText: 'Program 1',
      respelled: ' Acme ',
      texts: ['Acme', 'Acme Corporation'],
      sent: [{ name: 'Acme' }, { name: 'Acme Corporation' }],
      others: { name: 'Moderated' },
      textOfOthers: 'Moderated',
      saveAnother: saveRewards,
    },
    {
      name: 'response time of a program',
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'Response SLA (hours)',
      button: 'Save Changes',
      before: { response_sla_hours: 72 },
      oldText: '72',
      respelled: '024',
      texts: ['24', '48'],
      sent: [{ response_sla_hours: 24 }, { response_sla_hours: 48 }],
      others: { response_sla_hours: 12 },
      textOfOthers: '12',
      saveAnother: saveRewards,
    },
    {
      name: 'rewards of a program',
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'High maximum',
      button: 'Save Rewards',
      before: { reward_tiers: [] },
      oldText: '',
      respelled: '500.0',
      texts: ['500', '99.50'],
      sent: [
        [{ ...reward, max_bounty: 50000 }],
        [{ ...reward, max_bounty: 9950 }],
      ],
      others: { reward_tiers: [{ ...tier, ...reward, max_bounty: 90000 }] },
      textOfOthers: '900',
      saveAnother: () => {
        type('Name', 'Acme')
        press('Save Changes')
      },
    },
    {
      name: 'triage with a new status',
      path: ROUTES.COMPANY.REPORT(report.id),
      loaded: report,
      field: 'Bounty Amount ($)',
      button: 'Update Triage',
      before: { bounty_amount: null },
      oldText: '',
      respelled: '500.0',
      texts: ['500', '99.50'],
      sent: [
        { status: ReportStatus.TRIAGING, bounty_amount: 50000 },
        { bounty_amount: 9950 },
      ],
      others: { bounty_amount: 90000 },
      textOfOthers: '900',
      saveAnother: () => {
        type('CWE ID', 'CWE-79')
        press('Update Triage')
      },
      prepare: () => type('Status', ReportStatus.TRIAGING),
    },
  ]

  const FAILURES = {
    stored: { status: HTTP_STATUS.UNAVAILABLE },
    missing: { status: HTTP_STATUS.UNAVAILABLE },
    refused: { status: HTTP_STATUS.CONFLICT, data: { detail: 'Not now' } },
  }

  let current: object
  let sent: unknown[]
  let lineOfNextCopy: Promise<void> | undefined
  let failure: keyof typeof FAILURES | undefined

  const store = (changes: object): void => {
    const reward_tiers = Object.values(changes).map((one) => ({
      ...tier,
      ...Object(one),
    }))
    current = {
      ...current,
      ...(Array.isArray(changes) ? { reward_tiers } : changes),
    }
  }

  const saveElsewhere = async (changes: object): Promise<void> => {
    store(changes)
    await queryClient.invalidateQueries()
  }

  const openForm = async ({
    path,
    loaded,
    field,
  }: {
    path: string
    loaded: object
    field: string
  }): Promise<() => void> => {
    const answer = holdAnswer()
    current = loaded
    sent = []
    lineOfNextCopy = undefined
    failure = undefined
    signIn()
    serve(async ({ method, body }) => {
      if (method === 'GET') {
        const copy = current
        const line = lineOfNextCopy
        lineOfNextCopy = undefined
        await line
        return { data: copy }
      }
      sent.push(body)
      if (failure === undefined || failure === 'stored') store(body)
      const stored = current as Partial<ProgramDetail>
      await answer.isGiven
      if (failure) return FAILURES[failure]
      return { data: method === 'PUT' ? stored.reward_tiers : stored }
    })
    await openPage(path)
    await screen.findByLabelText(field)
    return answer.give
  }

  const save = async (button: string): Promise<void> => {
    press(button)
    await screen.findByRole('button', { name: 'Saving...' })
  }

  describe.each(FORMS)('$name', (form) => {
    const startToSave = async (
      beforeSaving?: () => Promise<void>
    ): Promise<() => void> => {
      const giveAnswer = await openForm(form)
      form.prepare?.()
      await beforeSaving?.()
      type(form.field, form.texts[0])
      await save(form.button)
      return giveAnswer
    }

    const isOfForm = ({ queryKey }: { queryKey: readonly unknown[] }): boolean =>
      queryKey.includes('detail')

    const loadSlowly = (line: Promise<void>) => async (): Promise<void> => {
      lineOfNextCopy = line
      queryClient.invalidateQueries({ predicate: isOfForm })
      await waitFor(() => expect(lineOfNextCopy).toBeUndefined())
    }

    const leavePage = async (): Promise<void> => {
      const cache = queryClient.getQueryCache()
      await act(() => router.navigate(ROUTES.SETTINGS))
      await waitFor(() =>
        expect(cache.findAll({ type: 'active', predicate: isOfForm })).toEqual([])
      )
    }

    it('keeps what is typed until that is saved too', async () => {
      const giveAnswer = await startToSave()

      type(form.field, form.texts[1])
      giveAnswer()
      await screen.findByRole('button', { name: form.button })
      expect(textIn(form.field)).toBe(form.texts[1])
      press(form.button)

      await waitFor(() => expect(sent).toEqual(form.sent))
    })

    it('has the old text if somebody types that again before the answer', async () => {
      const giveAnswer = await startToSave()

      type(form.field, form.oldText)
      giveAnswer()

      await screen.findByRole('button', { name: form.button })
      expect(textIn(form.field)).toBe(form.oldText)
    })

    it('does not go back to the old text for a moment', async () => {
      const setText = vi.spyOn(HTMLInputElement.prototype, 'value', 'set')
      const giveAnswer = await startToSave()
      const field = screen.getByLabelText(form.field)
      setText.mockClear()

      giveAnswer()

      await screen.findByRole('button', { name: form.button })
      expect(textIn(form.field)).toBe(form.texts[0])
      expect(setText.mock.contexts).not.toContain(field)
    })

    it('keeps what is typed if the new copy overtakes the answer', async () => {
      const giveAnswer = await startToSave()
      type(form.field, form.texts[1])

      await queryClient.invalidateQueries()
      expect(textIn(form.field)).toBe(form.texts[1])
      expect(overtaken()).toBeUndefined()
      giveAnswer()

      await screen.findByRole('button', { name: form.button })
      expect(textIn(form.field)).toBe(form.texts[1])
    })

    it('does not go back to a copy that was read before the save', async () => {
      const slowLine = holdAnswer()
      const giveAnswer = await startToSave(loadSlowly(slowLine.isGiven))
      giveAnswer()
      await screen.findByRole('button', { name: form.button })

      slowLine.give()

      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(textIn(form.field)).toBe(form.texts[0])
    })

    it('does not go back to it on a page that is left and opened again', async () => {
      const slowLine = holdAnswer()
      const giveAnswer = await startToSave(loadSlowly(slowLine.isGiven))
      await leavePage()
      giveAnswer()
      await screen.findByText(/successfully$/)
      await act(() => router.navigate(form.path))
      await screen.findByLabelText(form.field)

      slowLine.give()

      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(textIn(form.field)).toBe(form.texts[0])
    })

    const expectNoNotice = (): void => {
      expect(overtaken()).toBeUndefined()
      expect(screen.queryByText(/Your text is not saved/)).toBeNull()
    }

    const expectNotice = (own: string): void => {
      if (form.isTextKept) {
        expect(screen.getByText(own)).toBeDefined()
      } else {
        expect(overtaken()).toContain(`Changed in the meantime: ${form.field}.`)
      }
    }

    const expectToShowWhatOthersSave = async (): Promise<void> => {
      await saveElsewhere(form.others)

      expect(textIn(form.field)).toBe(form.textOfOthers)
      expectNoNotice()
    }

    const fail = async (
      giveAnswer: () => void,
      kind: keyof typeof FAILURES
    ): Promise<void> => {
      failure = kind
      giveAnswer()
      await screen.findByText(/went wrong on our end|Not now/)
      await screen.findByRole('button', { name: form.button })
      await queryClient.invalidateQueries()
      failure = undefined
    }

    it('shows what others save after that', async () => {
      const giveAnswer = await startToSave()
      giveAnswer()
      await screen.findByRole('button', { name: form.button })

      await expectToShowWhatOthersSave()
    })

    it('shows a value as it is stored, and knows that this is its own', async () => {
      const giveAnswer = await openForm(form)
      form.prepare?.()
      type(form.field, form.respelled)
      await save(form.button)
      expect(textIn(form.field)).toBe(form.texts[0])
      giveAnswer()
      await screen.findByRole('button', { name: form.button })

      await expectToShowWhatOthersSave()
    })

    it('shows what others save after that, also if an answer was lost', async () => {
      const giveAnswer = await startToSave()
      type(form.field, form.texts[1])
      await fail(giveAnswer, 'stored')
      expect(textIn(form.field)).toBe(form.texts[1])

      press(form.button)
      await screen.findByText(/successfully$/)

      await expectToShowWhatOthersSave()
    })

    it('shows the old text if others go back to it after a lost answer', async () => {
      const giveAnswer = await startToSave()
      await fail(giveAnswer, 'stored')
      expect(textIn(form.field)).toBe(form.texts[0])

      await saveElsewhere(form.before)

      expect(textIn(form.field)).toBe(form.oldText)
      expectNoNotice()
    })

    const ENDS = [
      ['an answer', (giveAnswer: () => void) => Promise.resolve(giveAnswer())],
      ['a lost answer', (giveAnswer: () => void) => fail(giveAnswer, 'stored')],
    ] as const

    it.each(ENDS)(
      'says that others went back to the old text after %s, and does not send what was typed meanwhile',
      async (_, end) => {
        const giveAnswer = await startToSave()
        type(form.field, form.texts[1])
        await end(giveAnswer)
        await screen.findByRole('button', { name: form.button })
        expect(textIn(form.field)).toBe(form.texts[1])

        await saveElsewhere(form.before)

        expect(textIn(form.field)).toBe(form.oldText)
        expectNotice(form.texts[1])
      }
    )

    const typeOverOthers = async (): Promise<void> => {
      await saveElsewhere(form.others)
      expect(textIn(form.field)).toBe(form.textOfOthers)
      if (form.isTextKept) press('Use My Text')
      type(form.field, form.texts[1])
    }

    const expectToKeepWhatIsTyped = async (): Promise<void> => {
      await screen.findByRole('button', { name: form.button })
      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(textIn(form.field)).toBe(form.texts[1])
      expectNoNotice()
    }

    it.each(ENDS)(
      'gives way to others who go back to their text after the save and %s',
      async (_, end) => {
        const giveAnswer = await startToSave()
        await typeOverOthers()
        store(form.sent[0])
        await end(giveAnswer)
        await expectToKeepWhatIsTyped()

        await saveElsewhere(form.others)

        expect(textIn(form.field)).toBe(form.textOfOthers)
        expectNotice(form.texts[1])
      }
    )

    it('gives way to others who save what was sent after they had replaced it', async () => {
      const giveAnswer = await startToSave()
      await typeOverOthers()
      giveAnswer()
      await expectToKeepWhatIsTyped()

      await saveElsewhere(form.sent[0])

      expect(textIn(form.field)).toBe(form.texts[0])
      expectNotice(form.texts[1])
    })

    it('keeps what is typed on a newer copy when the answer comes after that', async () => {
      const setText = vi.spyOn(HTMLInputElement.prototype, 'value', 'set')
      const giveAnswer = await startToSave()
      const field = screen.getByLabelText(form.field)
      await queryClient.invalidateQueries()
      await saveElsewhere(form.others)
      type(form.field, form.texts[1])
      setText.mockClear()

      giveAnswer()

      await expectToKeepWhatIsTyped()
      expect(setText.mock.contexts).not.toContain(field)
    })

    it('says that others have changed the old text that was typed again', async () => {
      const giveAnswer = await startToSave()
      type(form.field, form.oldText)
      giveAnswer()
      await screen.findByRole('button', { name: form.button })

      await saveElsewhere(form.others)

      expect(textIn(form.field)).toBe(form.textOfOthers)
      expectNotice(form.oldText || '(empty)')
    })

    it('does not take its first save for one of others if the second gets lost', async () => {
      const giveAnswer = await startToSave()
      lineOfNextCopy = holdAnswer().isGiven
      failure = 'stored'
      giveAnswer()
      await screen.findByText(/went wrong on our end/)
      type(form.field, form.texts[1])
      failure = 'missing'
      press(form.button)
      await waitFor(() => expect(sent).toHaveLength(2))
      await screen.findByRole('button', { name: form.button })
      lineOfNextCopy = undefined

      await queryClient.invalidateQueries()

      expect(textIn(form.field)).toBe(form.texts[1])
      expectNoNotice()
    })

    const saveWithoutSuccess = async (
      kind: keyof typeof FAILURES
    ): Promise<void> => {
      const giveAnswer = await startToSave(async () => {
        failure = kind
      })
      await fail(giveAnswer, kind)
    }

    it('gives way to others who save what was refused before', async () => {
      await saveWithoutSuccess('refused')
      type(form.field, form.texts[1])

      await saveElsewhere(form.sent[0])

      expect(textIn(form.field)).toBe(form.texts[0])
      expectNotice(form.texts[1])
    })

    it('gives way to others who save what did not reach the server', async () => {
      await saveWithoutSuccess('missing')
      type(form.field, form.oldText)

      await saveElsewhere(form.sent[0])

      expect(textIn(form.field)).toBe(form.texts[0])
      expectNoNotice()
    })

    it('knows its own save if something else is saved before that is loaded', async () => {
      const giveAnswer = await startToSave()
      lineOfNextCopy = holdAnswer().isGiven
      failure = 'stored'
      giveAnswer()
      await screen.findByText(/went wrong on our end/)
      failure = undefined
      type(form.field, form.oldText)

      form.saveAnother()

      await screen.findByText(/successfully$/)
      await waitFor(() => expect(queryClient.isFetching()).toBe(0))
      expect(textIn(form.field)).toBe(form.oldText)
      expectNoNotice()
    })
  })

  const OVERTAKEN = [
    {
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'Status',
      own: ProgramStatus.PAUSED,
      others: { status: ProgramStatus.DRAFT },
      before: { status: ProgramStatus.ACTIVE },
      oldText: ProgramStatus.ACTIVE,
      button: 'Save Changes',
      changeAnother: () => type('Name', 'Acme'),
      sentAlone: { name: 'Acme' },
      sentAtLast: { status: ProgramStatus.PAUSED },
    },
    {
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: { ...program, reward_tiers: [tier] },
      field: 'Critical maximum',
      own: '7500',
      others: { reward_tiers: [{ ...tier, max_bounty: 200000 }] },
      before: { reward_tiers: [tier] },
      oldText: '5000',
      button: 'Save Rewards',
      changeAnother: () => type('High maximum', '500'),
      sentAlone: [REWARD, { ...reward, max_bounty: 50000 }],
      sentAtLast: [
        { ...REWARD, max_bounty: 750000 },
        { ...reward, max_bounty: 50000 },
      ],
    },
    {
      path: ROUTES.COMPANY.REPORT(report.id),
      loaded: report,
      field: 'Bounty Amount ($)',
      own: '750',
      others: { bounty_amount: 50000 },
      before: { bounty_amount: null },
      oldText: '',
      button: 'Update Triage',
      changeAnother: () => type('CWE ID', 'CWE-79'),
      sentAlone: { cwe_id: 'CWE-79' },
      sentAtLast: { bounty_amount: 75000 },
    },
  ]

  describe.each(OVERTAKEN)('$field that others have changed', (form) => {
    const expectNotice = (): void =>
      expect(overtaken()).toContain(`Changed in the meantime: ${form.field}.`)

    const overtake = async (): Promise<() => void> => {
      const giveAnswer = await openForm(form)
      type(form.field, form.own)
      await saveElsewhere(form.others)
      expectNotice()
      return giveAnswer
    }

    const saveAnother = async (): Promise<() => void> => {
      const giveAnswer = await overtake()
      form.changeAnother()
      await save(form.button)
      return giveAnswer
    }

    it('does not come back when others go back to the old value', async () => {
      const giveAnswer = await overtake()

      await saveElsewhere(form.before)

      expect(textIn(form.field)).toBe(form.oldText)
      expectNotice()
      form.changeAnother()
      giveAnswer()
      press(form.button)
      await waitFor(() => expect(sent).toEqual([form.sentAlone]))
    })

    it('is kept if it is entered again while another field is saved', async () => {
      const giveAnswer = await saveAnother()

      type(form.field, form.own)
      giveAnswer()

      await screen.findByRole('button', { name: form.button })
      expect(textIn(form.field)).toBe(form.own)
      expect(overtaken()).toBeUndefined()
      press(form.button)
      await waitFor(() => expect(sent.at(-1)).toEqual(form.sentAtLast))
    })

    it('is not named any more after the next save', async () => {
      const giveAnswer = await saveAnother()
      expectNotice()

      giveAnswer()

      await screen.findByRole('button', { name: form.button })
      await waitFor(() => expect(overtaken()).toBeUndefined())
    })

    it('is still named after a save that has failed', async () => {
      const giveAnswer = await saveAnother()
      failure = 'stored'

      giveAnswer()

      await screen.findByText(/went wrong on our end/)
      expectNotice()
    })
  })

  it.each([
    {
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'Response SLA (hours)',
      button: 'Save Changes',
      wrong: 'soon',
      hint: SLA_HINT,
    },
    {
      path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
      loaded: program,
      field: 'High maximum',
      button: 'Save Rewards',
      wrong: '5k',
      hint: MONEY_HINT,
    },
    {
      path: ROUTES.COMPANY.REPORT(report.id),
      loaded: report,
      field: 'Bounty Amount ($)',
      button: 'Update Triage',
      wrong: '5k',
      hint: MONEY_HINT,
    },
  ])('says nothing about a wrong $field before the next save', async (form) => {
    const giveAnswer = await openForm(form)
    type(form.field, '24')
    await save(form.button)
    giveAnswer()
    await screen.findByRole('button', { name: form.button })

    type(form.field, form.wrong)
    expect(messageAt(form.field)).toBeNull()
    press(form.button)

    expect(messageAt(form.field)).toBe(form.hint)
  })

  it('does not send a bounty that an admin has replaced twice', async () => {
    const giveAnswer = await openForm({
      path: ROUTES.COMPANY.REPORT(report.id),
      loaded: { ...report, bounty_amount: 50000 },
      field: 'Bounty Amount ($)',
    })
    type('Bounty Amount ($)', '750')
    await save('Update Triage')
    await saveElsewhere({ bounty_amount: 60000 })
    type('Bounty Amount ($)', '800')
    store({ bounty_amount: 75000 })
    giveAnswer()
    await waitFor(() => expect(screen.getByText('$750')).toBeDefined())
    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    await saveElsewhere({ bounty_amount: 60000 })

    type('CWE ID', 'CWE-79')
    press('Update Triage')

    await waitFor(() => expect(sent).toHaveLength(2))
    expect(sent).toEqual([{ bounty_amount: 75000 }, { cwe_id: 'CWE-79' }])
  })

  describe('minimum of a reward that is saved without one', () => {
    const saveMaximum = async (): Promise<() => void> => {
      const giveAnswer = await openForm({
        path: ROUTES.COMPANY.EDIT_PROGRAM(program.slug),
        loaded: program,
        field: 'High maximum',
      })
      type('High maximum', '5000')
      await save('Save Rewards')
      return giveAnswer
    }

    it('says 0 after that', async () => {
      const giveAnswer = await saveMaximum()

      giveAnswer()

      await screen.findByText('Reward tiers updated successfully')
      await waitFor(() => expect(textIn('High minimum')).toBe('0'))
    })

    it.each([
      ['the answer', () => Promise.resolve()],
      ['a copy that overtakes the answer', () => queryClient.invalidateQueries()],
    ])('stays as it is typed meanwhile when %s says 0', async (_, loadCopy) => {
      const giveAnswer = await saveMaximum()

      type('High minimum', '1000')
      await loadCopy()
      expect(textIn('High minimum')).toBe('1000')
      expect(overtaken()).toBeUndefined()
      giveAnswer()

      await screen.findByRole('button', { name: 'Save Rewards' })
      expect(textIn('High minimum')).toBe('1000')
      expect(overtaken()).toBeUndefined()
      press('Save Rewards')
      await waitFor(() =>
        expect(sent.at(-1)).toEqual([
          { ...reward, min_bounty: 100000, max_bounty: 500000 },
        ])
      )
    })
  })

  describe('name of a program on a page that is left during the save', () => {
    const path = ROUTES.COMPANY.EDIT_PROGRAM(program.slug)

    const saveAndLeave = async (typedMeanwhile?: string): Promise<void> => {
      const giveAnswer = await openForm({ path, loaded: program, field: 'Name' })
      type('Name', 'Acme')
      await save('Save Changes')
      if (typedMeanwhile) type('Name', typedMeanwhile)
      await act(() => router.navigate(ROUTES.SETTINGS))
      giveAnswer()
      await screen.findByText(/successfully$/)
      queryClient.clear()
    }

    const returnAfter = async (changes: object): Promise<void> => {
      store(changes)
      await act(() => router.navigate(path))
      await screen.findByLabelText('Name')
    }

    it('is not kept for later once it is saved', async () => {
      await saveAndLeave()

      await returnAfter({ name: 'Moderated' })

      expect(textIn('Name')).toBe('Moderated')
      expect(screen.queryByText(/Your text is not saved/)).toBeNull()
    })

    it('waits if more was typed and others have gone back to the old one', async () => {
      await saveAndLeave('Acme Corporation')

      await returnAfter({ name: program.name })

      expect(textIn('Name')).toBe(program.name)
      expect(screen.getByText('Acme Corporation')).toBeDefined()
    })
  })

  describe('CWE ID with a space behind it', () => {
    it('is nothing unsaved if only the space is removed during the save', async () => {
      const giveAnswer = await openForm({
        path: ROUTES.COMPANY.REPORT(report.id),
        loaded: report,
        field: 'CWE ID',
      })
      type('CWE ID', 'CWE-79 ')
      await save('Update Triage')
      type('CWE ID', 'CWE-79')
      giveAnswer()
      await screen.findByRole('button', { name: 'Update Triage' })

      await saveElsewhere({ cwe_id: 'CWE-89' })

      expect(sent).toEqual([{ cwe_id: 'CWE-79' }])
      expect(textIn('CWE ID')).toBe('CWE-89')
      expect(overtaken()).toBeUndefined()
    })
  })

  describe('status that is chosen again before the answer', () => {
    const { ACCEPTED, INFORMATIVE, NEEDS_MORE_INFO, NEW, RESOLVED, TRIAGING } =
      ReportStatus

    const startToMove = async (
      from: ReportStatus,
      to: ReportStatus
    ): Promise<() => void> => {
      const giveAnswer = await openForm({
        path: ROUTES.COMPANY.REPORT(report.id),
        loaded: { ...report, status: from },
        field: 'Status',
      })
      type('Status', to)
      await save('Update Triage')
      return giveAnswer
    }

    const expectOnlyTheBountyToBeSent = async (): Promise<void> => {
      type('Bounty Amount ($)', '750')
      press('Update Triage')
      await waitFor(() => expect(sent.at(-1)).toEqual({ bounty_amount: 75000 }))
      await waitFor(() => expect(overtaken()).toBeUndefined())
    }

    it.each([
      [NEW, TRIAGING, NEW],
      [TRIAGING, ACCEPTED, INFORMATIVE],
    ])(
      'gives way after a move from %s to %s, which %s cannot follow',
      async (from, to, again) => {
        const giveAnswer = await startToMove(from, to)

        type('Status', again)
        giveAnswer()

        await screen.findByText('Report triaged successfully')
        await waitFor(() =>
          expect(overtaken()).toContain('Changed in the meantime: Status.')
        )
        expect(textIn('Status')).toBe(to)
        await expectOnlyTheBountyToBeSent()
      }
    )

    it('gives way as well if a copy tells of the move and the answer is lost', async () => {
      const giveAnswer = await startToMove(TRIAGING, ACCEPTED)
      failure = 'stored'

      type('Status', INFORMATIVE)
      type('CVSS Score', '9.8')
      store({ cvss_score: 4.2 })
      giveAnswer()
      await screen.findByText(/went wrong on our end/)
      failure = undefined

      await waitFor(() => expect(textIn('CVSS Score')).toBe('4.2'))
      expect(textIn('Status')).toBe(ACCEPTED)
      expect(overtaken()).toContain(
        'Changed in the meantime: Status, CVSS Score.'
      )
      await expectOnlyTheBountyToBeSent()
    })

    it('is still named after a save that has failed', async () => {
      const giveAnswer = await startToMove(TRIAGING, ACCEPTED)
      type('Status', INFORMATIVE)
      giveAnswer()
      await waitFor(() =>
        expect(overtaken()).toContain('Changed in the meantime: Status.')
      )

      failure = 'missing'
      type('Bounty Amount ($)', '750')
      press('Update Triage')

      await screen.findByText(/went wrong on our end/)
      expect(textIn('Status')).toBe(ACCEPTED)
      expect(overtaken()).toContain('Changed in the meantime: Status.')
    })

    it('can be replaced by one that can follow once it has given way', async () => {
      const giveAnswer = await startToMove(TRIAGING, ACCEPTED)
      failure = 'stored'
      type('Status', INFORMATIVE)
      giveAnswer()
      await waitFor(() =>
        expect(overtaken()).toContain('Changed in the meantime: Status.')
      )
      await screen.findByRole('button', { name: 'Update Triage' })
      failure = undefined

      type('Status', RESOLVED)

      expect(textIn('Status')).toBe(RESOLVED)
      expect(overtaken()).toBeUndefined()
      press('Update Triage')
      await waitFor(() => expect(sent.at(-1)).toEqual({ status: RESOLVED }))
    })

    it('stays if it can follow the first one', async () => {
      const giveAnswer = await startToMove(TRIAGING, NEEDS_MORE_INFO)

      type('Status', TRIAGING)
      giveAnswer()

      await screen.findByRole('button', { name: 'Update Triage' })
      expect(textIn('Status')).toBe(TRIAGING)
      expect(overtaken()).toBeUndefined()
      press('Update Triage')
      await waitFor(() => expect(sent.at(-1)).toEqual({ status: TRIAGING }))
    })
  })
})

describe('form on a page that cannot be loaded again', () => {
  const program = createProgram(1)
  const report = createReport(1)

  it.each([
    [ROUTES.COMPANY.EDIT_PROGRAM(program.slug), program, 'Description'],
    [ROUTES.COMPANY.REPORT(report.id), report, 'CWE ID'],
  ])('%s keeps its text', async (path, data, field) => {
    signIn()
    serve(() => ({ data }))
    await openPage(path)
    await screen.findByLabelText(field)
    type(field, 'half a sentence')

    serve(() => ({ status: HTTP_STATUS.TOO_MANY_REQUESTS }))
    queryClient.invalidateQueries()

    await screen.findAllByText(/^Too many requests/)
    expect(textIn(field)).toBe('half a sentence')
  })
})

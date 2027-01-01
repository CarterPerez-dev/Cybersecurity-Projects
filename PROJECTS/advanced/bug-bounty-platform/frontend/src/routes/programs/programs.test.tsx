// ===================
// © AngelaMos | 2026
// programs.test.tsx
//
// Test for the page that lists the programs
//
// The whole app runs in jsdom, and serve answers in place of the backend.
//
// Tests:
//   A card shows how the description starts, or says that there is none
//
// Connects to:
//   programs/index.tsx - the page under test
//   testing/app.tsx - renders the app, and has serve and the test data
// ===================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ROUTES } from '@/config'
import {
  createProgramSummary,
  listPage,
  openPage,
  serve,
  signIn,
} from '@/testing/app'

describe('program list', () => {
  it('shows how each description starts', async () => {
    const programs = [
      createProgramSummary(1, { excerpt: 'All our domains' }),
      createProgramSummary(2),
    ]
    signIn()
    serve(({ params }) => listPage(programs, params))

    await openPage(ROUTES.PROGRAMS.LIST)

    await screen.findByText('All our domains')
    expect(screen.getByText('No description provided')).toBeDefined()
  })
})

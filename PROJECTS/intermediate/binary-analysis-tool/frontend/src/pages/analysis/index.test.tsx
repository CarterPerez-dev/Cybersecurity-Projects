// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests for the analysis page and its tabs
//
// Each test opens the page in the whole app and replaces only the server, so the
// Zod schemas and the retries run as in a browser. The retries use a fake clock.
//
// Tests:
//   The score card, the findings, and the passes that failed
//   The disassembly, or the reason why a file has none
//   An analysis of an earlier engine, which can be read in every tab
//   An unknown analysis, a broken server, and an answer it cannot read
//   A database that is away, and the way back once it answers
//
// Connects to:
//   index.tsx - the page under test
//   testing/app.tsx - has serve, openPage, and the sample analyses
// ===================
// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { AnalysisResponse } from '@/api'
import { HTTP_STATUS } from '@/config'
import {
  BAD_GATEWAY,
  createAnalysis,
  createEarlierAnalysis,
  createFormat,
  openPage,
  PROXY_ERROR_PAGE,
  refusal,
  SLUG,
  serve,
  TITLE_WITHOUT_A_NAME,
} from '@/testing/app'

const PATH = `/analysis/${SLUG}`
const LONGER_THAN_ALL_RETRIES_MS = 10_000
const NOTHING_IMPORTED = {
  imports: [],
  exports: [],
  libraries: [],
  suspicious_combinations: [],
  mitre_mappings: [],
  statistics: {
    total_imports: 0,
    total_exports: 0,
    suspicious_count: 0,
    library_count: 0,
  },
}

afterEach(() => {
  vi.restoreAllMocks()
})

const openAnalysis = async (analysis: AnalysisResponse): Promise<void> => {
  serve(() => ({ data: analysis }))
  await openPage(PATH)
  await screen.findByRole('heading', { name: TITLE_WITHOUT_A_NAME })
}

const openTab = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

const createDisassembly = (addresses: string[]) => ({
  functions: addresses.slice(0, 1).map((entry) => ({
    address: entry,
    name: null,
    size: addresses.length,
    instruction_count: addresses.length,
    basic_blocks: addresses.map((address) => ({
      start_address: address,
      end_address: address,
      instruction_count: 1,
      instructions: [
        {
          address,
          bytes: [0x90],
          mnemonic: 'nop',
          operands: '',
          size: 1,
          flow_control: 'Next' as const,
        },
      ],
      successors: [],
      predecessors: [],
    })),
    is_entry_point: true,
    cfg: {
      nodes: addresses.map((id) => ({
        id,
        label: id,
        instruction_count: 1,
        instructions_preview: 'nop',
      })),
      edges: [],
    },
  })),
  total_instructions: addresses.length,
  total_functions: Math.min(addresses.length, 1),
  architecture_bits: 64,
  entry_function_address: addresses[0] ?? '0x0',
})

describe('verdict', () => {
  it.each([
    ['BENIGN', 'rgb(34, 197, 94)'],
    ['LOW', 'rgb(132, 204, 22)'],
    ['MEDIUM', 'rgb(234, 179, 8)'],
    ['HIGH', 'rgb(249, 115, 22)'],
    ['CRITICAL', 'rgb(239, 68, 68)'],
  ] as const)('%s has a color of its own', async (level, color) => {
    await openAnalysis(createAnalysis({ risk_level: level, threat_score: 50 }))

    expect(screen.getByText(level).style.color).toBe(color)
    expect(screen.getByText('50').style.color).toBe(color)
  })

  it('is UNKNOWN and gray when an input to the score is missing', async () => {
    await openAnalysis(createAnalysis({ risk_level: null }))

    expect(screen.getByText('UNKNOWN').style.color).toBe('rgb(136, 136, 136)')
  })

  it('does not need the details that led to it', async () => {
    await openAnalysis(
      createAnalysis({
        threat_score: 25,
        risk_level: 'LOW',
        failed_passes: [{ pass: 'threat', error: 'result too large to store' }],
        passes: { format: createFormat() },
      })
    )

    screen.getByText('25')
    screen.getByText('LOW')
  })

  it('is left out when there is no score', async () => {
    await openAnalysis(
      createAnalysis({ threat_score: null, risk_level: null, passes: {} })
    )

    expect(screen.queryByText('/ 100 THREAT SCORE')).toBeNull()
    expect(screen.queryByText('UNKNOWN')).toBeNull()
  })

  it('of an earlier engine is marked as outdated', async () => {
    await openAnalysis(createAnalysis({ is_outdated: true }))

    screen.getByText('OUTDATED ANALYSIS')
  })

  it('of the current engine has no such mark', async () => {
    await openAnalysis(createAnalysis())

    expect(screen.queryByText('OUTDATED ANALYSIS')).toBeNull()
  })
})

describe('failed passes', () => {
  it('are listed with their reasons', async () => {
    await openAnalysis(
      createAnalysis({
        failed_passes: [
          { pass: 'imports', error: 'invalid binary: bad import table' },
          { pass: 'strings', error: 'result too large to store' },
        ],
      })
    )

    screen.getByText('INCOMPLETE ANALYSIS')
    screen.getByText('imports: invalid binary: bad import table')
    screen.getByText('strings: result too large to store')
  })

  it('are not mentioned when there are none', async () => {
    await openAnalysis(createAnalysis())

    expect(screen.queryByText('INCOMPLETE ANALYSIS')).toBeNull()
  })
})

describe('findings', () => {
  it('lists anomalies with their evidence', async () => {
    const format = createFormat({
      anomalies: [
        'StrippedBinary',
        { EntryPointOutsideText: { ep: '0x1134', section: '.fini' } },
      ],
    })
    await openAnalysis(createAnalysis({ passes: { format } }))

    screen.getByText('StrippedBinary')
    screen.getByText('EntryPointOutsideText: ep=0x00001134 section=.fini')
  })

  it.each([
    [true, true, 'FULL'],
    [true, false, 'PARTIAL'],
    [false, true, 'NO'],
    [false, false, 'NO'],
  ])('RELRO %s with bind now %s is %s', async (gnu_relro, bind_now, label) => {
    const elf_info = {
      os_abi: 'SysV',
      elf_type: 'DYN',
      interpreter: null,
      gnu_relro,
      bind_now,
      stack_executable: false,
      needed_libraries: [],
    }
    await openAnalysis(
      createAnalysis({ passes: { format: createFormat({ elf_info }) } })
    )
    openTab('HEADERS')

    expect(screen.getByText('RELRO').nextSibling?.textContent).toBe(label)
  })

  it('names a technique only for combinations that have one', async () => {
    const combination = { description: '', apis: [], severity: 'Medium' as const }
    const imports = {
      ...NOTHING_IMPORTED,
      suspicious_combinations: [
        { ...combination, name: 'Dynamic Loading', mitre_id: 'T1129' },
        { ...combination, name: 'RWX Memory', mitre_id: '' },
      ],
    }
    await openAnalysis(createAnalysis({ passes: { imports } }))
    openTab('IMPORTS')

    const labels = (name: string) =>
      Array.from(
        screen.getByText(name).parentElement?.children ?? [],
        (label) => label.textContent
      )
    expect(labels('Dynamic Loading')).toEqual([
      'Dynamic Loading',
      'T1129',
      'Medium',
    ])
    expect(labels('RWX Memory')).toEqual(['RWX Memory', 'Medium'])
  })

  it('says how many exports there are when only some are listed', async () => {
    const start = {
      name: 'start',
      address: '0x1050',
      ordinal: null,
      is_forwarded: false,
      forward_target: null,
    }
    const imports = {
      ...NOTHING_IMPORTED,
      exports: [start],
      statistics: { ...NOTHING_IMPORTED.statistics, total_exports: 20_001 },
    }
    await openAnalysis(createAnalysis({ passes: { imports } }))
    openTab('IMPORTS')

    screen.getByText('EXPORTS (1 / 20001)')
  })

  it('has a heading for imports that name no library', async () => {
    const symbol = {
      address: null,
      ordinal: null,
      is_suspicious: false,
      threat_tags: [],
    }
    const imports = {
      ...NOTHING_IMPORTED,
      imports: [
        { ...symbol, library: '', function: 'puts' },
        { ...symbol, library: 'libc.so.6', function: 'printf' },
      ],
    }
    await openAnalysis(createAnalysis({ passes: { imports } }))
    openTab('IMPORTS')

    fireEvent.click(screen.getByRole('button', { name: /^ANY LIBRARY/ }))
    screen.getByText('puts')
    expect(screen.queryByText('printf')).toBeNull()
  })
})

describe('disassembly', () => {
  it('tells instructions at kernel addresses apart', async () => {
    const complaints = vi.spyOn(console, 'error')
    const format = createFormat({ entry_point: '0xffffffff8100129c' })
    const disassembly = createDisassembly([
      '0xffffffff8100129c',
      '0xffffffff8100129f',
    ])
    await openAnalysis(
      createAnalysis({
        entry_point: '0xffffffff8100129c',
        passes: { format, disassembly },
      })
    )
    screen.getByText('0xFFFFFFFF8100129C')
    openTab('DISASM')

    screen.getAllByText('sub_ffffffff8100129c')
    screen.getByRole('cell', { name: '0xFFFFFFFF8100129C' })
    screen.getByRole('cell', { name: '0xFFFFFFFF8100129F' })
    expect(complaints).not.toHaveBeenCalled()
  })

  it.each(['Aarch64' as const, { Other: 'elf-machine-243' }])(
    'says why there is none for %j',
    async (architecture) => {
      const format = createFormat({ architecture })
      const disassembly = createDisassembly([])
      await openAnalysis(createAnalysis({ passes: { format, disassembly } }))

      expect(screen.queryByText('0 functions')).toBeNull()
      openTab('DISASM')
      screen.getByText(/only available for x86 and x86_64/)
      expect(screen.queryByText('No functions found')).toBeNull()
    }
  )

  it('does not blame the architecture for a pass that failed', async () => {
    await openAnalysis(createAnalysis({ passes: { format: createFormat() } }))
    openTab('DISASM')

    screen.getByText('No disassembly data available')
  })
})

describe('analysis of an earlier engine', () => {
  it('can still be read in every tab', async () => {
    const complaints = vi.spyOn(console, 'error')
    serve(() => ({ data: createEarlierAnalysis() }))
    await openPage(PATH)
    await screen.findByText('OUTDATED ANALYSIS')
    screen.getByText('EntryPointInLastSection: ep=0x00401000 section=.text')

    openTab('HEADERS')
    expect(screen.getAllByText('0x00401000')).toHaveLength(2)
    openTab('IMPORTS')
    fireEvent.click(screen.getByRole('button', { name: /^ANY LIBRARY/ }))
    screen.getByRole('cell', { name: '0x00404018' })
    screen.getByRole('cell', { name: '0x00401000' })
    openTab('STRINGS')
    screen.getByText('hello, world')
    openTab('ENTROPY')
    screen.getByText('.text')
    openTab('DISASM')
    screen.getAllByText('sub_401000')
    screen.getByRole('cell', { name: '0x00401003' })
    const graph = screen.getByRole('img', { name: 'Control flow graph' })
    expect(graph.querySelectorAll('line')).toHaveLength(1)
    expect(complaints).not.toHaveBeenCalled()
  })
})

describe('loading', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('shows a real ellipsis while it waits', async () => {
    serve(() => ({ status: BAD_GATEWAY, data: PROXY_ERROR_PAGE }))
    await openPage(PATH)

    await screen.findByText('ANALYZING SUBJECT\u2026')
  })

  it('asks once for an analysis that does not exist', async () => {
    let requests = 0
    serve(() => {
      requests += 1
      return refusal(HTTP_STATUS.NOT_FOUND, 'NOT_FOUND', 'not found')
    })
    await openPage(PATH)

    await screen.findByText('SUBJECT NOT FOUND')
    screen.getByText('404')
    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
    expect(requests).toBe(1)
  })

  it('recovers when the server is back after a moment', async () => {
    let requests = 0
    serve(() => {
      requests += 1
      return requests < 3
        ? { status: BAD_GATEWAY, data: PROXY_ERROR_PAGE }
        : { data: createAnalysis() }
    })
    await openPage(PATH)

    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
    await screen.findByRole('heading', { name: TITLE_WITHOUT_A_NAME })
  })

  it('does not call a broken server a missing analysis', async () => {
    serve(() => ({ status: BAD_GATEWAY, data: PROXY_ERROR_PAGE }))
    await openPage(PATH)

    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
    await screen.findByText(/^Something went wrong/)
    expect(screen.queryByText('404')).toBeNull()
  })

  it('says that the database is away and loads again on demand', async () => {
    const reason = 'The database does not answer right now.'
    let isAway = true
    serve(() =>
      isAway
        ? refusal(HTTP_STATUS.SERVICE_UNAVAILABLE, 'UNAVAILABLE', reason)
        : { data: createAnalysis() }
    )
    await openPage(PATH)
    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
    await screen.findByText(reason)

    isAway = false
    fireEvent.click(screen.getByRole('button', { name: 'TRY AGAIN' }))

    await screen.findByRole('heading', { name: TITLE_WITHOUT_A_NAME })
  })

  it('says so when it cannot read the answer', async () => {
    let requests = 0
    serve(() => {
      requests += 1
      return { data: { ...createAnalysis(), passes: { format: {} } } }
    })
    await openPage(PATH)

    await screen.findByText(/cannot read/)
    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
    expect(requests).toBe(1)
  })
})

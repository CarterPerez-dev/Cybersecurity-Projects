// ===================
// © AngelaMos | 2026
// app.tsx
//
// Helpers for tests that run the whole app against a
// stubbed server
//
// serve replaces the network below the Axios client with a
// function that answers each request, so interceptors, Zod
// schemas, and retries run as in production. openPage
// renders the app at a path. createAnalysis builds a valid
// answer of GET /analysis/{slug} for a small ELF file.
// createEarlierAnalysis builds one with all six results in
// the shape that the first engine stored: every address is a
// number, and a section has no virtual_size in the entropy.
// The app is reset after every test
//
// Connects to:
//   App.tsx          - rendered by openPage
//   core/api         - apiClient, queryClient
//   core/app/routers - router
//   api/types        - AnalysisResponse, FormatResult
// ===================

import { cleanup, render } from '@testing-library/react'
import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { toast } from 'sonner'
import { afterEach } from 'vitest'
import App from '@/App'
import type { AnalysisResponse, FormatResult } from '@/api'
import { HTTP_STATUS } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { router } from '@/core/app/routers'

export const SLUG =
  'bef23df43f6d9a93d13d13c53fc423aa7b8de0636688bfe9f531eb623b2c7161'
export const TITLE_WITHOUT_A_NAME = 'bef23df43f6d9a93\u2026'
export const BAD_GATEWAY = 502
export const PROXY_ERROR_PAGE = '<html><h1>Error of the proxy</h1></html>'

export interface ApiReply {
  status?: number
  data: unknown
}

export const serve = (
  answer: (request: InternalAxiosRequestConfig) => ApiReply | Promise<ApiReply>
): void => {
  apiClient.defaults.adapter = async (config) => {
    const { status = HTTP_STATUS.OK, data } = await answer(config)
    const response = { config, status, data, statusText: '', headers: {} }
    if (status < HTTP_STATUS.BAD_REQUEST) return response
    throw new AxiosError('refused', undefined, config, null, response)
  }
}

export const refusal = (
  status: number,
  code: string,
  message: string
): ApiReply => ({ status, data: { error: { code, message } } })

export const openPage = async (path: string): Promise<void> => {
  await router.navigate(path)
  render(<App />)
}

export const createFormat = (
  fields: Partial<FormatResult> = {}
): FormatResult => ({
  format: 'Elf',
  architecture: 'X86_64',
  bits: 64,
  endianness: 'Little',
  entry_point: '0x1050',
  is_stripped: false,
  is_pie: true,
  has_debug_info: false,
  sections: [],
  segments: [],
  anomalies: [],
  pe_info: null,
  elf_info: null,
  macho_info: null,
  function_hints: [],
  ...fields,
})

export const createAnalysis = (
  fields: Partial<AnalysisResponse> = {}
): AnalysisResponse => ({
  id: '019b0000-0000-7000-8000-000000000001',
  sha256: SLUG,
  file_size: 15_832,
  format: 'ELF',
  architecture: 'x86_64',
  entry_point: '0x1050',
  threat_score: 0,
  risk_level: 'BENIGN',
  slug: SLUG,
  created_at: '2026-01-06T01:01:22.847036Z',
  failed_passes: [],
  is_outdated: false,
  passes: {
    format: createFormat(),
    threat: {
      total_score: 0,
      risk_level: 'Benign',
      categories: [],
      mitre_techniques: [],
      yara_matches: [],
      summary: 'BENIGN risk (score 0/100)',
    },
  },
  ...fields,
})

const CODE = { read: true, write: false, execute: true }

export const createEarlierAnalysis = (): unknown => ({
  ...createAnalysis({ is_outdated: true }),
  passes: {
    format: {
      ...createFormat(),
      entry_point: 0x401000,
      sections: [
        {
          name: '.text',
          virtual_address: 0x401000,
          virtual_size: 4,
          raw_offset: 0x1000,
          raw_size: 4,
          permissions: CODE,
          sha256: SLUG,
        },
      ],
      segments: [
        {
          name: 'LOAD',
          virtual_address: 0x401000,
          virtual_size: 4,
          file_offset: 0x1000,
          file_size: 4,
          permissions: CODE,
        },
      ],
      anomalies: [
        { EntryPointInLastSection: { ep: 0x401000, section: '.text' } },
      ],
      function_hints: [0x401003],
    },
    imports: {
      imports: [
        {
          library: '',
          function: 'puts',
          address: 0x404018,
          ordinal: null,
          is_suspicious: false,
          threat_tags: [],
        },
      ],
      exports: [
        {
          name: 'start',
          address: 0x401000,
          ordinal: null,
          is_forwarded: false,
          forward_target: null,
        },
      ],
      libraries: ['libc.so.6'],
      suspicious_combinations: [],
      mitre_mappings: [],
      statistics: {
        total_imports: 1,
        total_exports: 1,
        suspicious_count: 0,
        library_count: 1,
      },
    },
    strings: {
      strings: [
        {
          value: 'hello, world',
          offset: 0x2004,
          encoding: 'Ascii',
          length: 12,
          category: 'Generic',
          is_suspicious: false,
          section: null,
        },
      ],
      statistics: {
        total: 1,
        by_encoding: { Ascii: 1 },
        by_category: { Generic: 1 },
        suspicious_count: 0,
      },
    },
    entropy: {
      overall_entropy: 3.65,
      sections: [
        {
          name: '.text',
          entropy: 2,
          size: 4,
          classification: 'Plaintext',
          virtual_to_raw_ratio: 1,
          is_anomalous: false,
          flags: [],
        },
      ],
      packing_detected: false,
      packer_name: null,
      packing_indicators: [],
    },
    disassembly: {
      functions: [
        {
          address: 0x401000,
          name: null,
          size: 4,
          instruction_count: 2,
          basic_blocks: [
            {
              start_address: 0x401000,
              end_address: 0x401002,
              instruction_count: 1,
              instructions: [
                {
                  address: 0x401000,
                  bytes: [0xeb, 0x01],
                  mnemonic: 'jmp',
                  operands: '401003h',
                  size: 2,
                  flow_control: 'Branch',
                },
              ],
              successors: [0x401003],
              predecessors: [],
            },
            {
              start_address: 0x401003,
              end_address: 0x401003,
              instruction_count: 1,
              instructions: [
                {
                  address: 0x401003,
                  bytes: [0xc3],
                  mnemonic: 'ret',
                  operands: '',
                  size: 1,
                  flow_control: 'Return',
                },
              ],
              successors: [],
              predecessors: [0x401000],
            },
          ],
          is_entry_point: true,
          cfg: {
            nodes: [0x401000, 0x401003].map((id) => ({
              id,
              label: `0x${id.toString(16)}`,
              instruction_count: 1,
              instructions_preview: '',
            })),
            edges: [{ from: 0x401000, to: 0x401003, edge_type: 'Unconditional' }],
          },
        },
      ],
      total_instructions: 2,
      total_functions: 1,
      architecture_bits: 64,
      entry_function_address: 0x401000,
    },
    threat: createAnalysis().passes.threat,
  },
})

afterEach(() => {
  cleanup()
  toast.dismiss()
  queryClient.clear()
})

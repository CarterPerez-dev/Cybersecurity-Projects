// ===================
// © AngelaMos | 2026
// format.test.ts
// ===================

import { describe, expect, it } from 'vitest'
import { formatAnomaly, formatHex } from './format'

describe('formatHex', () => {
  it.each([
    ['0x1050', '0x00001050'],
    ['0xffffffff8100129c', '0xFFFFFFFF8100129C'],
    [0x600, '0x00000600'],
  ])('writes %s as %s', (value, text) => {
    expect(formatHex(value)).toBe(text)
  })
})

describe('formatAnomaly', () => {
  it.each([
    ['NoImportTable', 'NoImportTable'],
    [
      { EntryPointInLastSection: { ep: '0x4040', section: '.bss' } },
      'EntryPointInLastSection: ep=0x00004040 section=.bss',
    ],
    [{ RwxSection: { name: 'UPX0' } }, 'RwxSection: name=UPX0'],
    [
      {
        VirtualRawSizeMismatch: {
          name: '.data',
          virtual_size: 184_320,
          raw_size: 512,
          ratio: 360.125,
        },
      },
      'VirtualRawSizeMismatch: name=.data virtual_size=184320 raw_size=512 ratio=360.13',
    ],
    [
      { OverlayData: { offset: 0x600, size: 12 } },
      'OverlayData: offset=0x00000600 size=12',
    ],
    [{ TlsCallbacksPresent: { count: 2 } }, 'TlsCallbacksPresent: count=2'],
  ])('writes out the evidence of %j', (anomaly, text) => {
    expect(formatAnomaly(anomaly)).toBe(text)
  })
})

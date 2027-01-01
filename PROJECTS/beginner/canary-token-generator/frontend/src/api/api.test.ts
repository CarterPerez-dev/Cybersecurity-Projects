// ===================
// ©AngelaMos | 2026
// api.test.ts
//
// Tests for what the frontend accepts as an answer
//
// Tests:
//   A token type has to say whether it can be made
//   No schema is compiled to code, which the policy of the pages forbids
//
// Connects to:
//   token.ts, zod.ts - the code under test
//   prod.nginx - has the policy
// ===================

import { afterEach, describe, expect, it, vi } from 'vitest'

const MYSQL = {
  type: 'mysql',
  name: 'MySQL Connection String',
  description: '',
  artifact_kind: 'connection_string',
  enabled: false,
  disabled_reason: 'nothing listens',
}

afterEach(() => vi.unstubAllGlobals())

describe('a token type', () => {
  it('is refused if it does not say whether it is enabled', async () => {
    const { typeDescriptorListSchema } = await import('@/api')
    const { enabled, ...rest } = MYSQL

    expect(typeDescriptorListSchema.parse([MYSQL])[0]?.enabled).toBe(enabled)
    expect(
      typeDescriptorListSchema.safeParse([{ ...rest, is_enabled: false }]).success
    ).toBe(false)
  })
})

describe('the schemas', () => {
  it('work without a function that is made from text', async () => {
    const made: unknown[] = []
    vi.stubGlobal(
      'Function',
      new Proxy(Function, {
        construct(target, parts) {
          made.push(parts)
          return Reflect.construct(target, parts)
        },
      })
    )
    vi.resetModules()
    const { typeDescriptorListSchema } = await import('@/api')

    typeDescriptorListSchema.parse([MYSQL])

    expect(made).toEqual([])
  })
})

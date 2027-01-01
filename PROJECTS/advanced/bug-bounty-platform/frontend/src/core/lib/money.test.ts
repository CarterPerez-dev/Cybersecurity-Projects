// ===================
// © AngelaMos | 2026
// money.test.ts
//
// Tests for reading, writing and showing amounts of money
//
// Tests:
//   What people type is read to the cent, with a point as well as a comma
//   An empty field and a text that is no amount can be told apart
//   A field starts with a text that is read as the same amount again
//   Pages show the cents of an amount that has some
//
// Connects to:
//   money.ts - under test
// ===================

import { describe, expect, it } from 'vitest'
import { MONEY_CONSTRAINTS } from '@/config'
import { formatMoney, moneyText, parseMoney } from './money'

const { MAX_CENTS } = MONEY_CONSTRAINTS

describe('typed amount', () => {
  it.each([
    ['0', 0],
    ['500', 50000],
    ['99.50', 9950],
    ['99,50', 9950],
    ['99.5', 9950],
    ['1.15', 115],
    ['19.99', 1999],
    ['0.01', 1],
    [' 250 ', 25000],
    ['007', 700],
    ['21474836.47', MAX_CENTS],
  ])('%s is read to the cent', (text, amount) => {
    expect(parseMoney(text)).toBe(amount)
  })

  it.each(['', '   '])('is missing in "%s"', (text) => {
    expect(parseMoney(text)).toBeNull()
  })

  it.each([
    'abc',
    '$5',
    '-5',
    '+5',
    '1e3',
    '1,000',
    '1.000,00',
    '1 000',
    '0.005',
    '5.',
    '.5',
    '.',
    '٥',
    'Infinity',
    '21474836.48',
    '9'.repeat(400),
  ])('is not what "%s" says', (text) => {
    expect(parseMoney(text)).toBeUndefined()
  })
})

describe('text of a field', () => {
  it.each([
    [null, ''],
    [0, '0'],
    [1, '0.01'],
    [9950, '99.50'],
    [500000, '5000'],
    [MAX_CENTS, '21474836.47'],
  ])('for %s is read as the same amount again', (amount, text) => {
    expect(moneyText(amount)).toBe(text)
    expect(parseMoney(text)).toBe(amount)
  })
})

describe('shown amount', () => {
  it.each([
    [0, '$0'],
    [5, '$0.05'],
    [1250, '$12.50'],
    [9950, '$99.50'],
    [500000, '$5,000'],
    [MAX_CENTS, '$21,474,836.47'],
  ])('of %i cents is %s', (amount, text) => {
    expect(formatMoney(amount)).toBe(text)
  })
})

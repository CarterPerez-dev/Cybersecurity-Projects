// ===================
// © AngelaMos | 2026
// money.ts
//
// Amounts of money, which are whole cents everywhere but on the screen
//
// People type dollars, with a point or a comma before the cents. The digits are
// put together as integers, because a computer that calculates 1.15 * 100 gets
// 114.99999999999999. What could mean two things, such as 1,000, is no amount.
//
// Key exports:
//   parseMoney - cents, null for an empty field, undefined for no amount
//   moneyText - the text that a field starts with
//   formatMoney - an amount as the pages show it
//   MONEY_HINT - what to say about a field with no amount in it
//
// Connects to:
//   config.ts - MONEY_CONSTRAINTS, the largest amount that can be stored
//   edit.tsx, company/reports/[id].tsx, admin/reports/index.tsx - read amounts
//   dashboard/index.tsx, reports/index.tsx and five more pages - show them
// ===================

import { MONEY_CONSTRAINTS } from '@/config'

const CENTS_PER_DOLLAR = 100
const CENT_DIGITS = 2
const AMOUNT = /^(\d+)(?:[.,](\d{1,2}))?$/

export function parseMoney(text: string): number | null | undefined {
  if (text.trim() === '') return null

  const match = AMOUNT.exec(text.trim())
  if (match === null) return undefined

  const [, dollars, cents = ''] = match
  const amount =
    Number(dollars) * CENTS_PER_DOLLAR + Number(cents.padEnd(CENT_DIGITS, '0'))
  return amount <= MONEY_CONSTRAINTS.MAX_CENTS ? amount : undefined
}

export function moneyText(amount: number | null): string {
  if (amount === null) return ''

  const dollars = String(Math.trunc(amount / CENTS_PER_DOLLAR))
  const cents = amount % CENTS_PER_DOLLAR
  if (cents === 0) return dollars
  return `${dollars}.${String(cents).padStart(CENT_DIGITS, '0')}`
}

export function formatMoney(amount: number): string {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: amount % CENTS_PER_DOLLAR === 0 ? 0 : CENT_DIGITS,
  }).format(amount / CENTS_PER_DOLLAR)
}

export const MONEY_HINT = `Enter an amount such as 99.50, up to ${formatMoney(MONEY_CONSTRAINTS.MAX_CENTS)}`

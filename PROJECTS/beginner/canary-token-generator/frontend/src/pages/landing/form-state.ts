// ===================
// ©AngelaMos | 2026
// form-state.ts
//
// State of the form for a new token, and how it becomes a request
//
// The form keeps what was typed for another type or channel, in case somebody
// goes back to it. buildPayload leaves that out. validateForm checks the result
// with the schema of the request. What only the backend can find wrong, such as
// a webhook on a private address, comes back from there with its field.
//
// Key exports:
//   FormState, INITIAL_FORM - What the form holds, and what it starts with
//   validateForm, buildPayload - Make the request, or say what is wrong
//   refusalOf, FieldErrors - What the backend found wrong, by field
//   DEFAULT_FILENAME - The types whose artifact is a file, and its usual name
//
// Connects to:
//   index.tsx - holds the state and calls these functions
//   token.ts - has createTokenRequestSchema
//   errors.ts - ApiError brings the messages of the backend
//   registry_test.go - compares DEFAULT_FILENAME with the generators
// ===================

import {
  type CreateTokenInput,
  createTokenRequestSchema,
  type EnvfileIncludeKey,
  type TokenType,
} from '@/api'
import { ApiError } from '@/core/api'

export type FormState = {
  type: TokenType | ''
  memo: string
  filename: string
  alertChannel: 'telegram' | 'webhook'
  telegramBot: string
  telegramChat: string
  webhookUrl: string
  slowredirectDestination: string
  envfileIncludeKeys: EnvfileIncludeKey[]
}

export const INITIAL_FORM: FormState = {
  type: '',
  memo: '',
  filename: '',
  alertChannel: 'telegram',
  telegramBot: '',
  telegramChat: '',
  webhookUrl: '',
  slowredirectDestination: '',
  envfileIncludeKeys: ['aws', 'stripe', 'db'],
}

export const DEFAULT_FILENAME: Partial<Record<TokenType | '', string>> = {
  docx: 'Document.docx',
  pdf: 'Document.pdf',
  kubeconfig: 'kubeconfig',
  envfile: '.env',
}

export function buildPayload(
  form: FormState & { type: TokenType }
): CreateTokenInput {
  const payload: CreateTokenInput = {
    type: form.type,
    memo: form.memo,
    alert_channel: form.alertChannel,
  }
  if (form.type in DEFAULT_FILENAME && form.filename.length > 0) {
    payload.filename = form.filename
  }
  if (form.alertChannel === 'telegram') {
    payload.telegram_bot = form.telegramBot
    payload.telegram_chat = form.telegramChat
  } else {
    payload.webhook_url = form.webhookUrl
  }
  if (form.type === 'slowredirect') {
    payload.metadata = { destination_url: form.slowredirectDestination }
  } else if (form.type === 'envfile') {
    payload.metadata = { include_keys: form.envfileIncludeKeys }
  }
  return payload
}

export type FieldErrors = Partial<Record<string, string>>

export function refusalOf(error: Error): FieldErrors {
  if (!(error instanceof ApiError)) {
    return { form: 'submission failed, try again' }
  }
  return error.answer?.fields ?? { form: error.getUserMessage() }
}

export function validateForm(form: FormState): {
  errors: FieldErrors
  payload: CreateTokenInput | null
} {
  const { type } = form
  if (type === '') {
    return { errors: { type: 'select a species' }, payload: null }
  }
  const payload = buildPayload({ ...form, type })
  const parsed = createTokenRequestSchema.safeParse(payload)
  if (parsed.success) {
    return { errors: {}, payload }
  }
  const errors: FieldErrors = {}
  for (const issue of parsed.error.issues) {
    errors[issue.path.join('.')] ??= issue.message
  }
  return { errors, payload: null }
}

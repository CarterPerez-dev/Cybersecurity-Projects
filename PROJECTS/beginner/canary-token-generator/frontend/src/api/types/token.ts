// ===================
// ©AngelaMos | 2026
// token.ts
//
// Schemas for a token, its type and its artifact, and for the request for one
//
// They describe what the backend has in dto.go, types.go and, for the artifact,
// handler.go (ArtifactJSON), and have to change together with it. If a field of
// the artifact is renamed there, nothing fails here, because all but kind are
// optional. createTokenRequestSchema finds most mistakes in the form before it
// is sent. The backend checks all of it again (dto.go, service.go), and more.
//
// Key exports:
//   createTokenRequestSchema, CreateTokenInput - What the form sends
//   createTokenResponseSchema, CreateTokenResponse - The token and its artifact
//   typeDescriptorListSchema, TypeDescriptor - The types to choose from
//
// Connects to:
//   useCreateToken.ts, useTokenTypes.ts - check the answers
//   form-state.ts - checks the request
//   event.ts - builds the answer for the manage page on manageTokenViewSchema
//   index.tsx (landing) - offers the recipes in envfileIncludeKeySchema
// ===================

import { z } from './zod'

export const tokenTypeSchema = z.enum([
  'webbug',
  'slowredirect',
  'docx',
  'pdf',
  'kubeconfig',
  'envfile',
  'mysql',
])

export type TokenType = z.infer<typeof tokenTypeSchema>

export const alertChannelSchema = z.enum(['telegram', 'webhook'])

export type AlertChannel = z.infer<typeof alertChannelSchema>

export const artifactKindSchema = z.enum([
  'url',
  'file',
  'text',
  'connection_string',
])

export type ArtifactKind = z.infer<typeof artifactKindSchema>

export const timestampSchema = z.iso.datetime({ offset: true })

export const tokenResponseSchema = z.object({
  id: z.string(),
  manage_id: z.string(),
  type: tokenTypeSchema,
  memo: z.string(),
  filename: z.string().nullable(),
  alert_channel: alertChannelSchema,
  created_at: timestampSchema,
  trigger_count: z.number().int().nonnegative(),
  last_triggered: timestampSchema.nullable(),
  enabled: z.boolean(),
  trigger_url: z.string(),
  manage_url: z.string(),
  metadata: z.unknown().optional(),
})

export type TokenResponse = z.infer<typeof tokenResponseSchema>

export const manageTokenViewSchema = z.object({
  id: z.string(),
  type: tokenTypeSchema,
  memo: z.string(),
  filename: z.string().nullable(),
  alert_channel: alertChannelSchema,
  created_at: timestampSchema,
  trigger_count: z.number().int().nonnegative(),
  last_triggered: timestampSchema.nullable(),
  enabled: z.boolean(),
  trigger_url: z.string(),
  can_delete: z.boolean(),
})

export type ManageTokenView = z.infer<typeof manageTokenViewSchema>

const artifactUrlSchema = z.object({
  kind: z.literal('url'),
  url: z.string().optional(),
  destination_url: z.string().optional(),
})

const artifactFileSchema = z.object({
  kind: z.literal('file'),
  filename: z.string().optional(),
  content_type: z.string().optional(),
  content_b64: z.string().optional(),
})

const artifactTextSchema = z.object({
  kind: z.literal('text'),
  filename: z.string().optional(),
  content_type: z.string().optional(),
  content: z.string().optional(),
})

const artifactConnectionStringSchema = z.object({
  kind: z.literal('connection_string'),
  connection_string: z.string().optional(),
})

export const artifactSchema = z.discriminatedUnion('kind', [
  artifactUrlSchema,
  artifactFileSchema,
  artifactTextSchema,
  artifactConnectionStringSchema,
])

export type Artifact = z.infer<typeof artifactSchema>

export const typeDescriptorSchema = z.object({
  type: tokenTypeSchema,
  name: z.string(),
  description: z.string(),
  artifact_kind: artifactKindSchema,
  enabled: z.boolean(),
  disabled_reason: z.string().optional(),
})

export type TypeDescriptor = z.infer<typeof typeDescriptorSchema>

export const typeDescriptorListSchema = z.array(typeDescriptorSchema)

const MEMO_MAX_LENGTH = 256
const FILENAME_MAX_LENGTH = 128

const httpUrlSchema = z.url({
  protocol: /^https?$/,
  error: 'must be an http or https URL',
})

export const envfileIncludeKeySchema = z.enum(['aws', 'stripe', 'github', 'db'])

export type EnvfileIncludeKey = z.infer<typeof envfileIncludeKeySchema>

const CHANNEL_FIELDS = {
  telegram: ['telegram_bot', 'telegram_chat'],
  webhook: ['webhook_url'],
} as const

const METADATA_SCHEMAS: Partial<Record<TokenType, z.ZodType>> = {
  slowredirect: z.object({ destination_url: httpUrlSchema }),
  envfile: z.object({
    include_keys: z.array(envfileIncludeKeySchema).min(1, 'choose at least one'),
  }),
}

export const createTokenRequestSchema = z
  .object({
    type: tokenTypeSchema,
    memo: z.string().max(MEMO_MAX_LENGTH).default(''),
    filename: z.string().max(FILENAME_MAX_LENGTH).optional(),
    alert_channel: alertChannelSchema,
    telegram_bot: z.string().trim().optional(),
    telegram_chat: z.string().trim().optional(),
    webhook_url: httpUrlSchema.optional(),
    metadata: z.unknown().optional(),
    cf_turnstile_response: z.string().optional(),
  })
  .superRefine((value, ctx) => {
    for (const field of CHANNEL_FIELDS[value.alert_channel]) {
      if (!value[field]) {
        ctx.addIssue({ code: 'custom', path: [field], message: 'required' })
      }
    }
    const metadata = METADATA_SCHEMAS[value.type]?.safeParse(value.metadata)
    for (const { path, message } of metadata?.error?.issues ?? []) {
      ctx.addIssue({ code: 'custom', path: ['metadata', ...path], message })
    }
  })

export type CreateTokenRequest = z.infer<typeof createTokenRequestSchema>
export type CreateTokenInput = z.input<typeof createTokenRequestSchema>

export const createTokenResponseSchema = z.object({
  token: tokenResponseSchema,
  artifact: artifactSchema,
})

export type CreateTokenResponse = z.infer<typeof createTokenResponseSchema>

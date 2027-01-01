// ===================
// ©AngelaMos | 2026
// useCreateToken.ts
//
// Hook that creates a token with POST /api/tokens
//
// The answer has the token and its artifact, and no later answer has the
// artifact again. A failed request is not repeated, but shows up as a toast
// (query.config.ts).
//
// Connects to:
//   index.tsx (landing) - sends the form with it
//   client.ts - apiPost() sends the request and checks the answer
//   token.ts - has the type of the request and the schema of the answer
// ===================

import { useMutation } from '@tanstack/react-query'
import { apiPost } from '../client'
import {
  type CreateTokenInput,
  type CreateTokenResponse,
  createTokenResponseSchema,
} from '../types/token'

const CREATE_TOKEN_PATH = '/tokens'

export function useCreateToken() {
  return useMutation<CreateTokenResponse, Error, CreateTokenInput>({
    mutationFn: (body) =>
      apiPost(CREATE_TOKEN_PATH, body, createTokenResponseSchema),
  })
}

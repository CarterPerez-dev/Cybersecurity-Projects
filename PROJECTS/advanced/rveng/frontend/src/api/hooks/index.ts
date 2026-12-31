// ===================
// © AngelaMos | 2026
// index.ts
//
// Hooks for everything the pages load, and for the answer they send
//
// The API reads the challenges only once, when it starts, so most of what it
// says about them never goes stale. Only the progress and the disassembly
// depend on the session and go stale after 5 minutes. useSubmit loads both
// again after a right answer, because the API marks the gate from then on.
//
// Key exports:
//   useChallenges, useChallenge, useProgress - list, challenge, and progress
//   useHex, useElf, useDisasm, useCfg, useXrefs, useStrings - data of the tabs
//   useSubmit - sends an answer
//
// Connects to:
//   client.ts - sends the requests
//   query.config.ts - QUERY_STRATEGIES says how long data is kept
//   session.ts - has the id for progress, disassembly, and submissions
//   Workspace.tsx, index.tsx (browser) and others - call the hooks
// ===================

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { QUERY_KEYS } from '@/config'
import { QUERY_STRATEGIES } from '@/core/api'
import { getSessionId } from '@/lib/session'
import {
  fetchCfg,
  fetchChallenge,
  fetchChallenges,
  fetchDisasm,
  fetchElf,
  fetchHex,
  fetchProgress,
  fetchStrings,
  fetchXrefs,
  submitAnswer,
} from '../client'
import type { SubmitResult, Target } from '../types'

export function useChallenges() {
  return useQuery({
    queryKey: QUERY_KEYS.CHALLENGES,
    queryFn: fetchChallenges,
    ...QUERY_STRATEGIES.static,
  })
}

export function useChallenge(cid: string) {
  return useQuery({
    queryKey: QUERY_KEYS.CHALLENGE(cid),
    queryFn: () => fetchChallenge(cid),
    enabled: cid.length > 0,
    ...QUERY_STRATEGIES.static,
  })
}

export function useHex(cid: string, offset: number, length: number) {
  return useQuery({
    queryKey: QUERY_KEYS.HEX(cid, offset, length),
    queryFn: () => fetchHex(cid, offset, length),
    enabled: cid.length > 0,
    ...QUERY_STRATEGIES.static,
  })
}

export function useElf(cid: string) {
  return useQuery({
    queryKey: QUERY_KEYS.ELF(cid),
    queryFn: () => fetchElf(cid),
    enabled: cid.length > 0,
    ...QUERY_STRATEGIES.static,
  })
}

export function useDisasm(cid: string, target: Target | null) {
  const session = getSessionId()
  return useQuery({
    queryKey: QUERY_KEYS.DISASM(cid, target?.label ?? '', session),
    queryFn: () => fetchDisasm(cid, target as Target, session),
    enabled: cid.length > 0 && target !== null,
    ...QUERY_STRATEGIES.standard,
  })
}

export function useCfg(cid: string, target: Target | null) {
  return useQuery({
    queryKey: QUERY_KEYS.CFG(cid, target?.label ?? ''),
    queryFn: () => fetchCfg(cid, target as Target),
    enabled: cid.length > 0 && target !== null,
    ...QUERY_STRATEGIES.static,
  })
}

export function useXrefs(cid: string, target: number | null) {
  return useQuery({
    queryKey: QUERY_KEYS.XREFS(cid, target ?? -1),
    queryFn: () => fetchXrefs(cid, target as number),
    enabled: cid.length > 0 && target !== null,
    ...QUERY_STRATEGIES.static,
  })
}

export function useStrings(cid: string, minLength: number) {
  return useQuery({
    queryKey: QUERY_KEYS.STRINGS(cid, minLength),
    queryFn: () => fetchStrings(cid, minLength),
    enabled: cid.length > 0,
    ...QUERY_STRATEGIES.static,
  })
}

export function useProgress() {
  const session = getSessionId()
  return useQuery({
    queryKey: QUERY_KEYS.PROGRESS(session),
    queryFn: () => fetchProgress(session),
    ...QUERY_STRATEGIES.standard,
  })
}

export function useSubmit(cid: string) {
  const queryClient = useQueryClient()
  const session = getSessionId()
  return useMutation<SubmitResult, Error, string>({
    mutationFn: (answer: string) => submitAnswer(cid, { answer, session }),
    onSuccess: (result) => {
      if (result.correct) {
        queryClient.invalidateQueries({ queryKey: QUERY_KEYS.PROGRESS(session) })
        queryClient.invalidateQueries({
          queryKey: ['challenges', cid, 'disasm'],
        })
      }
    },
  })
}

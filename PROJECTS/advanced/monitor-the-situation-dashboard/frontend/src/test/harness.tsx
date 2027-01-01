// ===================
// ©AngelaMos | 2026
// harness.tsx
//
// Fakes and helpers for the tests of hooks, panels and pages
//
// The API client gets its answers from fakeBackend, and FakeSocket takes the
// place of the WebSocket. The helpers that render something or wait move the
// clock of Vitest, so a test has to call vi.useFakeTimers() first. After each
// test, what it has rendered is unmounted.
//
// Key exports:
//   fakeBackend - Answers each request and returns the list of all requests
//   USER, OTHER_USER - Two accounts as the backend sends them
//   answerToLogin - Answer to a login, and to a refresh of the access token
//   FakeSocket, useFakeSockets - WebSocket that a test opens, feeds and drops
//   render, renderHook, submit - Show a component, run a hook, start a mutation
//   fill, press - Type into a field, or click a button by its text
//   settle, advance - Let what is pending finish, or let time pass
//   tableRows - The text of each row in the tables of a page
//
// Connects to:
//   api.config.ts - apiClient gets the fake answers, unless a test names another
//   panels.test.tsx, lifecycle.test.tsx and others - are the tests that use it
// ===================

import {
  QueryClient,
  QueryClientProvider,
  type UseMutationResult,
} from '@tanstack/react-query'
import {
  AxiosError,
  type AxiosInstance,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, vi } from 'vitest'
import {
  type TokenWithUserResponse,
  type UserResponse,
  UserRole,
} from '@/api/types'
import { apiClient } from '@/core/api'

const FIRST_ERROR_STATUS = 400

export const USER: UserResponse = {
  id: '5f2b1c9e-8f0a-4c7e-9a52-0d3b8a6f1e47',
  email: 'user@example.com',
  name: 'User',
  role: UserRole.USER,
  tier: 'free',
}

export const OTHER_USER: UserResponse = {
  ...USER,
  id: '0c8f6f5e-3d0b-4e57-8a0e-1b7f2c9d4a63',
  email: 'other@example.com',
  name: 'Other',
}

export const answerToLogin = (
  user: UserResponse,
  access_token = `token of ${user.name}`
): { data: TokenWithUserResponse } => ({
  data: {
    user,
    tokens: {
      access_token,
      token_type: 'Bearer',
      expires_in: 900,
      expires_at: '2026-05-01T12:00:00Z',
    },
  },
})

vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)

interface Reply {
  status?: number
  data?: unknown
  delayMs?: number
}

export function fakeBackend(
  answer: (request: InternalAxiosRequestConfig) => Reply,
  client: AxiosInstance = apiClient
): string[] {
  const requests: string[] = []
  client.defaults.adapter = async (config) => {
    requests.push(`${config.method} ${config.url}`)
    const { status = 200, data, delayMs = 0 } = answer(config)
    if (delayMs > 0) await new Promise((done) => setTimeout(done, delayMs))

    const failed = status >= FIRST_ERROR_STATUS
    const response: AxiosResponse = {
      status,
      statusText: '',
      data: failed ? { success: false, error: data } : { success: true, data },
      headers: {},
      config,
    }
    if (failed) {
      throw new AxiosError(`status ${status}`, 'ERR', config, null, response)
    }
    return response
  }
  return requests
}

export class FakeSocket extends EventTarget {
  static readonly OPEN = 1
  static all: FakeSocket[] = []

  readonly url: string
  readyState = 0

  constructor(url: string) {
    super()
    this.url = url
    FakeSocket.all.push(this)
  }

  static get latest(): FakeSocket {
    const socket = FakeSocket.all.at(-1)
    if (!socket) throw new Error('no socket was opened')
    return socket
  }

  send(): void {}

  close(): void {
    this.dispatchEvent(new Event('close'))
  }

  async open(): Promise<void> {
    this.readyState = FakeSocket.OPEN
    await act(async () => this.dispatchEvent(new Event('open')))
  }

  async drop(): Promise<void> {
    await act(async () => this.close())
  }

  async push(ch: string, data: unknown): Promise<void> {
    const message = { ch, data, ts: new Date().toISOString() }
    await act(async () =>
      this.dispatchEvent(
        new MessageEvent('message', { data: JSON.stringify(message) })
      )
    )
  }
}

export function useFakeSockets(): void {
  FakeSocket.all = []
  vi.stubGlobal('WebSocket', FakeSocket)
}

let root: Root | null = null

async function unmount(): Promise<void> {
  await act(async () => root?.unmount())
  root = null
}

export async function render(page: React.ReactElement): Promise<HTMLElement> {
  await unmount()
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const container = document.createElement('div')
  document.body.replaceChildren(container)
  root = createRoot(container)
  await act(async () => {
    root?.render(
      <QueryClientProvider client={client}>{page}</QueryClientProvider>
    )
  })
  await settle()
  return container
}

interface ProbeProps<T> {
  useHook: () => T
  onRender: (value: T) => void
}

function Probe<T>({ useHook, onRender }: ProbeProps<T>): null {
  onRender(useHook())
  return null
}

export async function renderHook<T>(useHook: () => T): Promise<T> {
  const results: T[] = []
  await render(
    <Probe useHook={useHook} onRender={(value) => results.push(value)} />
  )
  return results[results.length - 1]
}

export async function submit<Data, Input>(
  useAction: () => UseMutationResult<Data, Error, Input>,
  input: Input
): Promise<void> {
  const { mutate } = await renderHook(useAction)
  mutate(input)
  await settle()
}

export async function fill(
  within: HTMLElement,
  field: string,
  text: string
): Promise<void> {
  const input = within.querySelector<HTMLInputElement>(`#${field}`)
  if (!input) throw new Error(`there is no field ${field}`)
  const { set } =
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value') ?? {}
  await act(async () => {
    set?.call(input, text)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

export async function press(within: HTMLElement, label: string): Promise<void> {
  const button = [...within.querySelectorAll('button')].find(
    ({ textContent }) => textContent === label
  )
  if (!button) throw new Error(`there is no button ${label}`)
  await act(async () => button.click())
  await settle()
}

export async function settle(): Promise<void> {
  await advance(1)
}

export async function advance(ms: number): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

export function tableRows(container: HTMLElement): string[] {
  return [...container.querySelectorAll('tbody tr')].map((row) =>
    [...row.querySelectorAll('td')].map((cell) => cell.textContent).join(' | ')
  )
}

afterEach(unmount)

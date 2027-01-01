// ===================
// © AngelaMos | 2026
// api.config.test.ts
//
// Tests for the refresh of the access token and the end of a session
//
// They run in Node, with a stand-in for window. openTab loads the modules anew,
// so each tab has a client and a store of its own, and all tabs share the locks
// of Node. Those came with version 24.5, in an older one the first test fails.
// createBackend takes each refresh cookie once, as the real one does.
//
// Tests:
//   Several tabs stay signed in when they load at once
//   A browser without locks gets its new token too
//   Requests that are refused together share one refresh
//   The browser finishes a refresh even if the page is left
//   Only a refresh that is answered with a 401 ends the session
//   The page still knows after it has been reloaded who was signed in
//
// Connects to:
//   api.config.ts - the client under test
//   auth.store.ts - knows if somebody is signed in, and who it was
// ===================

import {
  type AxiosAdapter,
  AxiosError,
  type AxiosInstance,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type UserResponse, UserRole } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS } from '@/config'

const TABS = 3
const NEW_TOKEN = 'access-2'

const USER: UserResponse = {
  id: '019b0000-0000-7000-8000-000000000001',
  created_at: '2026-01-06T01:01:22.847036Z',
  updated_at: null,
  email: 'ann@example.com',
  full_name: 'Ann',
  is_active: true,
  is_verified: false,
  role: UserRole.USER,
}

const PROTECTED_URL = API_ENDPOINTS.AUTH.ME
const REFRESH_URL = API_ENDPOINTS.AUTH.REFRESH

const travel = (): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, 1))

const answer = (
  config: InternalAxiosRequestConfig,
  status: number,
  data: unknown = null
): AxiosResponse => {
  const response = { config, status, data, statusText: '', headers: {} }
  if (status < HTTP_STATUS.BAD_REQUEST) return response
  throw new AxiosError('refused', undefined, config, null, response)
}

const createBackend = (): AxiosAdapter => {
  let validToken = 1
  let browserCookie = 1

  return async (config) => {
    if (config.url !== REFRESH_URL) {
      const isSignedIn = config.headers.Authorization !== undefined
      return answer(
        config,
        isSignedIn ? HTTP_STATUS.OK : HTTP_STATUS.UNAUTHORIZED
      )
    }

    const sentToken = browserCookie
    await travel()
    if (sentToken !== validToken) return answer(config, HTTP_STATUS.UNAUTHORIZED)

    const newToken = sentToken + 1
    validToken = newToken
    await travel()
    browserCookie = newToken
    return answer(config, HTTP_STATUS.OK, {
      access_token: `access-${newToken}`,
      token_type: 'bearer',
    })
  }
}

interface Reply {
  status: number
  data?: unknown
  after?: Promise<void>
}

interface Server {
  adapter: AxiosAdapter
  requested: string[]
}

const createServer = (
  reply: (url: string, isRenewed: boolean) => Reply
): Server => {
  const requested: string[] = []

  return {
    requested,
    adapter: async (config) => {
      const url = config.url ?? ''
      requested.push(url)
      const isRenewed = config.headers.Authorization === `Bearer ${NEW_TOKEN}`
      const { status, data, after } = reply(url, isRenewed)
      await (after ?? travel())
      return answer(config, status, data)
    },
  }
}

const renewed: Reply = {
  status: HTTP_STATUS.OK,
  data: { access_token: NEW_TOKEN, token_type: 'bearer' },
}

const createStorage = (): Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> => {
  const items = new Map<string, string>()
  return {
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => void items.set(key, value),
    removeItem: (key) => void items.delete(key),
  }
}

const openTab = async (backend?: AxiosAdapter): Promise<AxiosInstance> => {
  vi.resetModules()
  const { apiClient } = await import('./api.config')
  const { useAuthStore } = await import('@/core/lib')
  useAuthStore.setState({ isAuthenticated: true, user: USER })
  apiClient.interceptors.request.use((config) => {
    config.adapter = backend ?? config.adapter
    return config
  })
  return apiClient
}

const reload = vi.fn()

const isSignedIn = async (): Promise<boolean> => {
  const { useAuthStore } = await import('@/core/lib')
  return useAuthStore.getState().isAuthenticated && reload.mock.calls.length === 0
}

beforeEach(() => {
  reload.mockClear()
  vi.stubGlobal('window', {
    location: { reload },
    localStorage: createStorage(),
    addEventListener: vi.fn(),
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('access token refresh', () => {
  it('keeps every tab signed in when several load at once', async () => {
    const backend = createBackend()
    const tabs: AxiosInstance[] = []
    for (let i = 0; i < TABS; i++) tabs.push(await openTab(backend))

    const responses = await Promise.all(tabs.map((tab) => tab.get(PROTECTED_URL)))

    expect(responses.map((response) => response.status)).toEqual(
      Array(TABS).fill(HTTP_STATUS.OK)
    )
  })

  it('works in a browser without the Web Locks API', async () => {
    vi.stubGlobal('navigator', {})
    const tab = await openTab(createBackend())

    const response = await tab.get(PROTECTED_URL)

    expect(response.status).toBe(HTTP_STATUS.OK)
  })

  it('happens once for requests that are refused together', async () => {
    const server = createServer((url, isRenewed) => {
      if (url === REFRESH_URL) return renewed
      return { status: isRenewed ? HTTP_STATUS.OK : HTTP_STATUS.UNAUTHORIZED }
    })
    const tab = await openTab(server.adapter)

    await Promise.all([tab.get('/first'), tab.get('/second')])

    expect(server.requested.filter((url) => url === REFRESH_URL)).toHaveLength(1)
  })

  it('is finished by the browser even if the page is left', async () => {
    const fetched: Request[] = []
    vi.stubGlobal('fetch', async (request: Request) => {
      fetched.push(request)
      return Response.json(renewed.data)
    })
    const server = createServer((_, isRenewed) => ({
      status: isRenewed ? HTTP_STATUS.OK : HTTP_STATUS.UNAUTHORIZED,
    }))
    const tab = await openTab()
    tab.defaults.adapter = server.adapter
    tab.defaults.baseURL = 'http://localhost/api'

    await tab.get(PROTECTED_URL)

    expect(server.requested).toEqual([PROTECTED_URL, PROTECTED_URL])
    expect(
      fetched.map(({ method, url, keepalive }) => [method, url, keepalive])
    ).toEqual([['POST', `http://localhost/api${REFRESH_URL}`, true]])
  })

  it('also serves a request that is refused while another is repeated', async () => {
    let finishFirst = (): void => {}
    let refuseSecond = (): void => {}
    const firstRepeated = new Promise<void>((resolve) => {
      finishFirst = resolve
    })
    const secondRefused = new Promise<void>((resolve) => {
      refuseSecond = resolve
    })
    const server = createServer((url, isRenewed) => {
      if (url === REFRESH_URL) return renewed
      if (!isRenewed) {
        const after = url === '/second' ? secondRefused : undefined
        return { status: HTTP_STATUS.UNAUTHORIZED, after }
      }
      if (url === '/first') refuseSecond()
      if (url === '/second') finishFirst()
      const after = url === '/first' ? firstRepeated : undefined
      return { status: HTTP_STATUS.OK, data: url, after }
    })
    const tab = await openTab(server.adapter)

    const responses = await Promise.all([tab.get('/first'), tab.get('/second')])

    expect(responses.map((response) => response.data)).toEqual([
      '/first',
      '/second',
    ])
  })
})

describe('end of a session', () => {
  it('reloads the page, which asks for a login and still knows the user', async () => {
    const server = createServer(() => ({ status: HTTP_STATUS.UNAUTHORIZED }))
    const tab = await openTab(server.adapter)

    await expect(tab.get(PROTECTED_URL)).rejects.toThrow()
    expect(reload).toHaveBeenCalledOnce()
    vi.resetModules()

    const { useAuthStore } = await import('@/core/lib')
    expect(useAuthStore.getState().isAuthenticated).toBe(false)
    expect(useAuthStore.getState().user).toEqual(USER)
  })

  it.each([API_ENDPOINTS.AUTH.LOGIN, API_ENDPOINTS.AUTH.LOGOUT])(
    'is not assumed when %s is refused',
    async (url) => {
      const server = createServer(() => ({
        status: HTTP_STATUS.UNAUTHORIZED,
        data: { detail: 'Invalid email or password' },
      }))
      const tab = await openTab(server.adapter)

      await expect(tab.post(url)).rejects.toThrow('Invalid email or password')

      expect(server.requested).toEqual([url])
      expect(await isSignedIn()).toBe(true)
    }
  )

  it.each([HTTP_STATUS.NOT_FOUND, HTTP_STATUS.UNAUTHORIZED])(
    'is not assumed when the repeated request gets a %i',
    async (status) => {
      const server = createServer((url, isRenewed) => {
        if (url === REFRESH_URL) return renewed
        return { status: isRenewed ? status : HTTP_STATUS.UNAUTHORIZED }
      })
      const tab = await openTab(server.adapter)

      await expect(tab.get('/gone')).rejects.toMatchObject({ statusCode: status })

      expect(server.requested).toEqual(['/gone', REFRESH_URL, '/gone'])
      expect(await isSignedIn()).toBe(true)
    }
  )

  it.each([HTTP_STATUS.TOO_MANY_REQUESTS, HTTP_STATUS.INTERNAL_SERVER])(
    'is not assumed when the refresh fails with a %i',
    async (status) => {
      const server = createServer((url) => ({
        status: url === REFRESH_URL ? status : HTTP_STATUS.UNAUTHORIZED,
      }))
      const tab = await openTab(server.adapter)

      await expect(tab.get(PROTECTED_URL)).rejects.toMatchObject({
        statusCode: status,
      })

      expect(await isSignedIn()).toBe(true)
    }
  )

  it('is not assumed when the refresh returns something else', async () => {
    const server = createServer((url) =>
      url === REFRESH_URL
        ? { status: HTTP_STATUS.OK, data: '<html></html>' }
        : { status: HTTP_STATUS.UNAUTHORIZED }
    )
    const tab = await openTab(server.adapter)

    await expect(tab.get(PROTECTED_URL)).rejects.toThrow()

    expect(await isSignedIn()).toBe(true)
  })
})

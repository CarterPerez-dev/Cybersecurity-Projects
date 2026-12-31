// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Turnstile, the human check of Cloudflare, as a widget for the form
//
// The script comes from Cloudflare, but not before the widget is shown. If it
// cannot be loaded, the page says so in its own words, and gets a function that
// tries again. While the widget has a token, client.ts sends it along with every
// request. The site key is built into the frontend, so a new one needs a new
// build.
//
// Key exports:
//   Turnstile - The widget, or what renderFailure returns
//   getTurnstileSiteKey - The site key, or null if none is set
//
// Connects to:
//   index.tsx (landing) - shows the widget if there is a site key
//   client.ts - gets the token through setTurnstileTokenProvider()
//   prod.nginx - allows the host of the script in the policy of the pages
// ===================

import { useEffect, useRef, useState } from 'react'
import { setTurnstileTokenProvider } from '@/api'

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string
          callback?: (token: string) => void
          'expired-callback'?: () => void
          'error-callback'?: () => void
        }
      ) => string
      remove: (widgetId: string) => void
    }
    onloadTurnstileCallback?: () => void
  }
}

const TURNSTILE_SRC =
  'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=onloadTurnstileCallback'

let loading: Promise<void> | null = null

function loadTurnstileScript(): Promise<void> {
  if (window.turnstile) {
    return Promise.resolve()
  }
  loading ??= new Promise((resolve, reject) => {
    window.onloadTurnstileCallback = () => resolve()
    const script = document.createElement('script')
    script.src = TURNSTILE_SRC
    script.async = true
    script.addEventListener('error', () => {
      script.remove()
      loading = null
      reject(new Error('turnstile script failed to load'))
    })
    document.head.appendChild(script)
  })
  return loading
}

type TurnstileProps = {
  siteKey: string
  className?: string
  renderFailure: (retry: () => void) => React.ReactNode
}

export function Turnstile(props: TurnstileProps): React.ReactNode {
  const [attempt, setAttempt] = useState(0)
  return (
    <Widget
      key={attempt}
      {...props}
      onRetry={() => setAttempt((count) => count + 1)}
    />
  )
}

function Widget({
  siteKey,
  className,
  renderFailure,
  onRetry,
}: TurnstileProps & { onRetry: () => void }): React.ReactNode {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let isGone = false
    let widgetId: string | null = null
    let token: string | null = null
    setTurnstileTokenProvider(() => token)
    loadTurnstileScript()
      .then(() => {
        if (isGone || !window.turnstile || !containerRef.current) {
          return
        }
        const forget = (): void => {
          token = null
        }
        widgetId = window.turnstile.render(containerRef.current, {
          sitekey: siteKey,
          callback: (next) => {
            token = next
          },
          'expired-callback': forget,
          'error-callback': forget,
        })
      })
      .catch((error: unknown) => {
        console.error(error)
        if (!isGone) {
          setFailed(true)
        }
      })
    return () => {
      isGone = true
      setTurnstileTokenProvider(null)
      if (widgetId !== null) {
        window.turnstile?.remove(widgetId)
      }
    }
  }, [siteKey])

  if (failed) {
    return renderFailure(onRetry)
  }
  return <div ref={containerRef} className={className} />
}

export function getTurnstileSiteKey(): string | null {
  const key = import.meta.env.VITE_TURNSTILE_SITE_KEY
  if (typeof key !== 'string' || key.length === 0) {
    return null
  }
  return key
}

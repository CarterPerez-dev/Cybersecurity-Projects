// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// Frame around every page, for the errors that a page throws while it renders
//
// The message of such an error takes the place of the page. A failed request
// does not get here, and neither does a page whose code cannot be loaded.
//
// Key components:
//   Shell - Renders the page of the current route
//
// Connects to:
//   routers.tsx - puts all routes inside it
// ===================

import { Suspense } from 'react'
import { ErrorBoundary, type FallbackProps } from 'react-error-boundary'
import { Outlet } from 'react-router-dom'

function ShellErrorFallback({ error }: FallbackProps): React.ReactElement {
  const message = error instanceof Error ? error.message : String(error)
  return <pre>{message}</pre>
}

export function Shell(): React.ReactElement {
  return (
    <ErrorBoundary FallbackComponent={ShellErrorFallback}>
      <Suspense fallback={null}>
        <Outlet />
      </Suspense>
    </ErrorBoundary>
  )
}

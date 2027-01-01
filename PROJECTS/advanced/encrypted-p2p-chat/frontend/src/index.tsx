// ===================
// © AngelaMos | 2026
// index.tsx
//
// Entry point of the app, which renders it into the page
//
// Puts the router and the query client around App, and the toasts next to it.
// Nothing uses the query client yet. If the browser remembers somebody as signed
// in, the server is asked whether that still holds, and rendering does not wait
// for the answer.
//
// Connects to:
//   index.html - loads this file and has the element it renders into
//   App.tsx - the routes
//   session.service.ts - resumeSession()
//   Toast.tsx - ToastContainer
//   index.css - fonts, colors and the other global styles
// ===================
import { Router } from '@solidjs/router'
import { QueryClient, QueryClientProvider } from '@tanstack/solid-query'
import { render } from 'solid-js/web'
import App from './App'
import { ToastContainer } from './components/UI/Toast'
import './index.css'
import { resumeSession } from './services'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5 * 60 * 1000,
    },
  },
})

const root = document.getElementById('root')

if (root === null) {
  throw new Error('Root element not found')
}

resumeSession().catch((error: unknown) => {
  console.warn('Could not ask the server who is signed in', error)
})

render(
  () => (
    <QueryClientProvider client={queryClient}>
      <Router>
        <App />
      </Router>
      <ToastContainer />
    </QueryClientProvider>
  ),
  root
)

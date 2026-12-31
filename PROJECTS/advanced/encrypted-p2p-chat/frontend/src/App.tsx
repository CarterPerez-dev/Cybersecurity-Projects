// ===================
// © AngelaMos | 2025
// App.tsx
//
// Routes of the app, and the page behind each of them
//
// Every page is a chunk of its own that is loaded when it is needed. A path
// without a route gets the 404 page.
//
// Connects to:
//   index.tsx - renders it inside the router
//   Home.tsx, Register.tsx, Login.tsx, Chat.tsx, NotFound.tsx - the pages
// ===================
import { Route } from '@solidjs/router'
import { type Component, lazy } from 'solid-js'

const Home = lazy(() => import('./pages/Home'))
const Register = lazy(() => import('./pages/Register'))
const Login = lazy(() => import('./pages/Login'))
const Chat = lazy(() => import('./pages/Chat'))
const NotFound = lazy(() => import('./pages/NotFound'))

const App: Component = () => {
  return (
    <>
      <Route path="/" component={Home} />
      <Route path="/register" component={Register} />
      <Route path="/login" component={Login} />
      <Route path="/chat" component={Chat} />
      <Route path="*" component={NotFound} />
    </>
  )
}

export default App

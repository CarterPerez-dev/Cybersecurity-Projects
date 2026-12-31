// ===================
// ©AngelaMos | 2026
// main.tsx
//
// Entry point of the dashboard, which loads fonts and styles and renders App
//
// Connects to:
//   index.html - loads this file and has the element root
//   App.tsx - the root component
//   global.scss - the styles for all pages
//   _tokens.scss - names the two fonts
// ===================

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import { App } from './App'
import './styles/global.scss'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

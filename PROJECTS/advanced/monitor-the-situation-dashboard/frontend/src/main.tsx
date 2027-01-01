// ===========================
// ©AngelaMos | 2025
// main.tsx
//
// Entry point of the frontend, which loads fonts and styles and renders the app
//
// Connects to:
//   index.html - loads this file and has the element root
//   App.tsx - the root component
//   styles.scss - the styles for the whole page
// ===========================

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/inter/index.css'
import '@fontsource/geist-mono/400.css'
import '@fontsource/geist-mono/500.css'
import App from './App'
import './styles.scss'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

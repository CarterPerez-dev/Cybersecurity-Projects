// ===========================
// ©AngelaMos | 2025
// main.tsx
//
// Entry point of the frontend, which loads fonts and styles and renders the app
//
// The fonts are packages and come with the site. The Content-Security-Policy in
// index.html (font-src) blocks a font from any other host.
//
// Connects to:
//   index.html - loads this file and has the element root
//   App.tsx - the root component
//   styles.scss - the styles for the whole page
//   _fonts.scss - uses the three fonts by their names
// ===========================

import '@fontsource-variable/martian-mono'
import '@fontsource-variable/space-grotesk'
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.scss'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

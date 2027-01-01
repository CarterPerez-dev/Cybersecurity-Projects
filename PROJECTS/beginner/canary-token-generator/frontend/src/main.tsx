// ===================
// ©AngelaMos | 2026
// main.tsx
//
// Entry point of the frontend, which loads the styles and renders the app
//
// Connects to:
//   index.html - loads this file and has the element root
//   App.tsx - the root component
//   styles.scss - the styles for every page
// ===================

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.scss'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

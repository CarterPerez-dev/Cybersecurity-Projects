// ===========================
// ©AngelaMos | 2026
// main.tsx
//
// Entry point of the frontend, which renders App into the page
//
// Connects to:
//   index.html - loads this file and has the #root element
//   App.tsx - the root component
//   styles.scss - global styles
// ===========================

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.scss'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

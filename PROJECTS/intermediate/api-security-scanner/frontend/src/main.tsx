// ===========================
// ©AngelaMos | 2025
// main.tsx
//
// Application entry point
//
// Renders App into the element root and loads the styles that all pages share.
//
// Connects to:
//   index.html - loads this file and has the element
//   App.tsx - the component that is rendered
//   variables.css, index.css - the shared styles
// ===========================

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.tsx'
import './styles/variables.css'
import './styles/index.css'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)

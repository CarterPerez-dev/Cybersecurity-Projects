// ===================
// © AngelaMos | 2026
// vite-env.d.ts
//
// Types of Vite, and of VITE_API_URL, which can be set for a build
// ===================

/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

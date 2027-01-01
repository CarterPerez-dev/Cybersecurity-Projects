// ===========================
// ©AngelaMos | 2025
// vite-env.d.ts
//
// Types of Vite, and of VITE_API_URL, the address of the API if it is not /api
// ===========================

/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

// ===================
// ©AngelaMos | 2026
// vite-env.d.ts
//
// Types for what Vite adds, and for the class names that a SCSS module exports
// ===================

/// <reference types="vite/client" />

declare module '*.module.scss' {
  const classes: { readonly [key: string]: string }
  export default classes
}

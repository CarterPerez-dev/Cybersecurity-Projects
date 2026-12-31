// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for the tests
//
// The dev server passes /api and /ws on to the backend. That is localhost:8000,
// unless VITE_API_TARGET and VITE_WS_TARGET name another. The backend accepts a
// WebSocket only if the page comes from the address in the Host header or from
// HIVE_CORS_ORIGINS. /ws must therefore not get changeOrigin, which replaces
// that header.
//
// Connects to:
//   dev.compose.yml - sets the two variables
//   websocket.go - checks where a WebSocket comes from
//   hive.conf - passes both paths on in production
//   tsconfig.app.json - has the alias @ for src as well
//   package.json - the scripts dev, build and test use these settings
// ===================

/// <reference types="vitest/config" />

import { resolve } from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': resolve(__dirname, 'src'),
    },
  },
  css: {
    modules: {
      localsConvention: 'camelCaseOnly',
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_API_TARGET ?? 'http://localhost:8000',
        changeOrigin: true,
      },
      '/ws': {
        target: process.env.VITE_WS_TARGET ?? 'ws://localhost:8000',
        ws: true,
      },
    },
  },
  test: {
    environment: 'happy-dom',
  },
})

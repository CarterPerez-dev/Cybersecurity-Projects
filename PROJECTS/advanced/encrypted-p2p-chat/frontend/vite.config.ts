// ===================
// © AngelaMos | 2026
// vite.config.ts
// ===================

import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import solid from 'vite-plugin-solid'
import { defineConfig } from 'vitest/config'

const BACKEND = 'http://backend:8000'

export default defineConfig({
  plugins: [solid(), tailwindcss()],
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
    },
  },
  server: {
    port: 5173,
    host: true,
    allowedHosts: true,
    proxy: {
      '/api': {
        target: BACKEND,
        changeOrigin: true,
        rewrite: (url) => url.replace(/^\/api/, ''),
      },
      '/ws': { target: BACKEND, ws: true },
    },
  },
  build: {
    target: 'esnext',
    outDir: 'dist',
    rollupOptions: {
      output: {
        manualChunks: {
          'solid-js': ['solid-js'],
          'solid-router': ['@solidjs/router'],
          'solid-query': ['@tanstack/solid-query'],
        },
      },
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})

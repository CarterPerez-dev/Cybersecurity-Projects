// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Vite settings for the development server, the build, and the tests
//
// The development server passes /api on to the backend and removes the
// prefix, as nginx does in the Docker stacks. VITE_API_TARGET says where the
// backend is, set in the environment or in an env file one folder up. The
// build splits react-dom with the router, TanStack Query, visx, and Zustand
// into vendor chunks. Vitest runs every *.test.ts and *.test.tsx file below
// src, with happy-dom in place of a browser.
//
// Connects to:
//   dev.compose.yml - sets VITE_API_TARGET to the backend container
//   package.json - the dev, build, and test scripts use this file
// ===================

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'
import { defineConfig } from 'vitest/config'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, path.resolve(import.meta.dirname, '..'), '')
  const isDev = mode === 'development'

  return {
    plugins: [react(), tsconfigPaths()],

    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, './src'),
      },
    },

    css: {
      preprocessorOptions: {
        scss: {},
      },
    },

    server: {
      port: 5173,
      host: '0.0.0.0',
      proxy: {
        '/api': {
          target: env.VITE_API_TARGET || 'http://localhost:5000',
          changeOrigin: true,
          rewrite: (p) => p.replace(/^\/api/, ''),
        },
      },
    },

    build: {
      target: 'esnext',
      cssTarget: 'chrome100',
      sourcemap: isDev ? true : 'hidden',
      minify: 'oxc',
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              {
                name: 'vendor-react',
                test: /node_modules[\\/](?:react-dom|react-router|react-router-dom)[\\/]/,
              },
              {
                name: 'vendor-query',
                test: /node_modules[\\/]@tanstack[\\/]react-query[\\/]/,
              },
              {
                name: 'vendor-charts',
                test: /node_modules[\\/]@visx[\\/]/,
              },
              {
                name: 'vendor-state',
                test: /node_modules[\\/]zustand[\\/]/,
              },
            ],
          },
        },
      },
    },

    preview: {
      port: 4173,
    },

    test: {
      include: ['src/**/*.test.{ts,tsx}'],
      environment: 'happy-dom',
      testTimeout: 60_000,
    },
  }
})

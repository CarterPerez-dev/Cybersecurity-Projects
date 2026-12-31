// ===================
// ©AngelaMos | 2025
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for the tests
//
// The proxy for /api is only used without nginx. It sends requests, but not the
// WebSocket, to VITE_API_TARGET or else to localhost:8000. The build puts React
// DOM with the router, TanStack Query and Zustand into files of their own. It
// also writes source maps, which the files do not refer to.
//
// Connects to:
//   dev.nginx - sends /api to the backend and everything else to the dev server
//   tsconfig.app.json - has the alias @ for src as well
//   package.json - the scripts dev, build and test use these settings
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
          target: env.VITE_API_TARGET || 'http://localhost:8000',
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
      environment: 'happy-dom',
      execArgv: ['--no-experimental-webstorage'],
    },
  }
})

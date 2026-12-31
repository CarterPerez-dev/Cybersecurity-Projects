// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for tests
//
// dev.nginx expects the dev server on port 5173 and sends /api to the backend
// by itself. The proxy here is for a dev server without nginx. Its target is
// VITE_API_TARGET from the environment or an .env file beside this one, or port
// 8000 on localhost. The build writes source maps, but the scripts do not name
// them. vendor-state stays empty until something uses Zustand.
//
// Connects to:
//   dev.nginx - sends everything but /api to port 5173
//   .env.example - has VITE_API_TARGET, and the command for the backend
//   package.json - dev, build, preview, and test use these settings
//   tsconfig.app.json - has the alias @ for src as well
// ===================

/// <reference types="vitest/config" />

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, '')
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
    },
  }
})

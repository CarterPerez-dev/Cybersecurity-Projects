// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for tests
//
// The proxy for /api is only used without nginx. It sends requests to
// VITE_API_TARGET, or else to localhost:8080. The build writes source maps that
// no file refers to. Vitest must not keep modules in a cache between runs: the
// cache misses a change in a Sass partial, and fonts.test.ts would then pass
// with old styles.
//
// Connects to:
//   dev.compose.yml - sets VITE_API_TARGET
//   dev.nginx - sends /api to the backend by itself
//   fonts.test.ts - checks the compiled stylesheets
//   tsconfig.app.json - has the alias @ as well
//   package.json - the scripts dev, build and test use these settings
// ===================

/// <reference types="vitest/config" />

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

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
          target: env.VITE_API_TARGET || 'http://localhost:8080',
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
      css: true,
      fsModuleCache: false,
    },
  }
})

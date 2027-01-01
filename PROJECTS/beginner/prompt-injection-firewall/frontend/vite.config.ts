// ===================
// ©AngelaMos | 2025
// vite.config.ts
//
// Settings of Vite for the dev server, the build and the tests
//
// A font must not end up in the CSS as a data: URL, because the
// Content-Security-Policy in index.html (font-src) blocks it. Without
// camelCaseOnly, styles.levelPlate does not find .level-plate, and the element
// has no class. No test notices either of the two. The proxy for /api is only
// used without nginx. Its target can come from the .env files one folder up,
// and nothing else is read from there.
//
// Connects to:
//   index.html - has the policy
//   dev.nginx, nginx.conf - send /api to the backend, all else to port 5173
//   package.json - the scripts dev, build and test use these settings
//   tsconfig.app.json - has the alias @ for src as well
//   vite.config.test.ts - tests the proxy
// ===================

/// <reference types="vitest/config" />

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

const FONT_ASSET = /\.(woff2?|ttf|otf|eot)$/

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
      modules: {
        localsConvention: 'camelCaseOnly',
      },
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
      assetsInlineLimit: (filePath: string) =>
        FONT_ASSET.test(filePath) ? false : undefined,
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

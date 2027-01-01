// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for tests
//
// The .env files are the ones of the compose stacks, one folder up. The title
// and the address for index.html are always defined, because Vite leaves the
// name of a variable that is not set in the page. The proxy for /api is for
// Vite's own port, as nginx sends /api to the server by itself. It keeps the
// prefix, because the routes in serve.rs have it too. With src/styles on the
// load path of Sass, a stylesheet gets the tokens and mixins by @use 'index'. A
// rule in there would be repeated in every stylesheet.
//
// Connects to:
//   index.html - shows VITE_APP_TITLE and VITE_SITE_URL
//   dev.compose.yml - sets VITE_API_TARGET, which is localhost:8080 otherwise
//   vite.config.test.ts - checks the page and the folder of the .env files
//   tsconfig.app.json - has the alias @ for src as well
// ===================

/// <reference types="vitest/config" />

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

const envDir = path.resolve(import.meta.dirname, '..')

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, envDir, '')
  const isDev = mode === 'development'

  return {
    envDir,

    define: {
      'import.meta.env.VITE_APP_TITLE': JSON.stringify(
        env.VITE_APP_TITLE || 'JA3/JA4 TLS Fingerprinting'
      ),
      'import.meta.env.VITE_SITE_URL': JSON.stringify(env.VITE_SITE_URL || ''),
    },

    plugins: [react(), tsconfigPaths()],

    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, './src'),
      },
    },

    css: {
      preprocessorOptions: {
        scss: {
          loadPaths: [path.resolve(import.meta.dirname, 'src/styles')],
        },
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
    },
  }
})

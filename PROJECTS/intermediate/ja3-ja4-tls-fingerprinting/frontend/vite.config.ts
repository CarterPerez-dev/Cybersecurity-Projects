/**
 * ©AngelaMos | 2026
 * vite.config.ts
 */

/// <reference types="vitest/config" />

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

// The recipes keep the env files next to the compose files.
const envDir = path.resolve(import.meta.dirname, '..')

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, envDir, '')
  const isDev = mode === 'development'

  return {
    envDir,

    // index.html asks for both, and Vite leaves the name of a variable that is
    // not set in the page.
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
          // Lets every *.module.scss reach the design system with a bare
          // `@use 'index' as *` instead of a relative climb out of its folder.
          loadPaths: [path.resolve(import.meta.dirname, 'src/styles')],
        },
      },
    },

    server: {
      port: 5173,
      host: '0.0.0.0',
      proxy: {
        // The API and the event stream share an origin with the dashboard, so
        // the prefix is preserved rather than rewritten away.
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

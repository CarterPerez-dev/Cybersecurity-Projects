/**
 * ©AngelaMos | 2026
 * vite.config.ts
 *
 * Vite build configuration with dev proxy and manual chunk
 * splitting
 *
 * Loads environment from the parent directory via loadEnv,
 * resolves VITE_API_TARGET for the dev server proxy
 * (/api rewrite and /ws WebSocket passthrough), and adds the
 * API key to requests that carry DASHBOARD_HEADERS, as
 * vigil.conf does in production. The key stays on the server:
 * only VITE_ variables reach the browser. CORS is off, because
 * Vite would otherwise let every page on localhost send that
 * header. Vite answers to the names of this machine, and to
 * those in ALLOWED_ORIGINS, but it passes a WebSocket on
 * whatever the name is. Both routes keep the Host of the
 * browser. The backend recognizes the dashboard by it and
 * refuses every other name. Sets @ path alias
 * to src, builds to esnext with oxc minification and hidden
 * sourcemaps in production, and splits vendor chunks into
 * vendor-react (react-dom, react-router), vendor-query
 * (TanStack), and vendor-state (zustand). Connects to
 * src/config.ts, vite.config.test.ts
 */

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'
import { DASHBOARD_HEADERS } from './src/config.ts'

const namesIn = (origins = ''): string[] =>
  origins
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((origin) => new URL(origin).hostname)

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, path.resolve(import.meta.dirname, '..'), '')
  const isDev = mode === 'development'
  const apiTarget =
    process.env.VITE_API_TARGET || env.VITE_API_TARGET || 'http://localhost:8000'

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
      allowedHosts: namesIn(env.ALLOWED_ORIGINS),
      cors: false,
      proxy: {
        '/api': {
          target: apiTarget,
          rewrite: (p) => p.replace(/^\/api/, ''),
          configure: (proxy) => {
            proxy.on('proxyReq', (proxyReq, req) => {
              const sender = req.headers['x-requested-with']
              if (sender === DASHBOARD_HEADERS['X-Requested-With']) {
                proxyReq.setHeader('X-API-Key', env.API_KEY ?? '')
              }
            })
          },
        },
        '/ws': {
          target: apiTarget,
          ws: true,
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
  }
})

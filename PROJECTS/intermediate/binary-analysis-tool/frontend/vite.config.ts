/**
 * ©AngelaMos | 2026
 * vite.config.ts
 *
 * Vite build configuration with React plugin, path
 * aliases, dev proxy, and manual chunk splitting
 *
 * Configures @vitejs/plugin-react and vite-tsconfig-paths
 * plugins, resolves @ alias to ./src, and sets up a dev
 * server on port 5173 with /api proxy to VITE_API_TARGET
 * (fallback localhost:36968, where dev.compose.yml
 * publishes the backend). The backend serves its routes
 * under /api, so the proxy keeps the path. Production
 * builds target esnext with oxc minification, hidden
 * sourcemaps, and manual chunks splitting
 * react-dom/react-router into vendor-react,
 * @tanstack/react-query into vendor-query, and zustand
 * into vendor-state. Environment variables are loaded from
 * the parent directory via loadEnv, but only for this file.
 * The app gets VITE_API_URL from the environment that Vite
 * runs in, where Docker sets it
 *
 * Connects to:
 *   src/core/api      - VITE_API_URL inserted by Vite
 *   dev.compose.yml   - sets VITE_API_TARGET
 *   tsconfig.app.json - path aliases resolved by plugin
 */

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
          target: env.VITE_API_TARGET || 'http://localhost:36968',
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
  }
})

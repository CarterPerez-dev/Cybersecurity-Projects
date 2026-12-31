// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for the tests
//
// The proxy for /api is only used without nginx. It takes the prefix off, as
// nginx does, and goes to VITE_API_TARGET from the .env of the project folder,
// or else to localhost:8000. VITE_API_URL is not read from that file. Compose
// puts it into the environment. The build has separate files for React DOM with
// the router, TanStack Query and Zustand. It also writes source maps, which the
// files do not refer to.
//
// Connects to:
//   .env.example - has VITE_API_TARGET
//   dev.nginx - sends /api to the backend and everything else to the dev server
//   tsconfig.app.json - has the alias @ for src as well
//   package.json - the scripts dev, build and test use these settings
// ===================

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
  }
})

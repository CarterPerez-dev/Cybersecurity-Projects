// ===================
// ©AngelaMos | 2026
// vite.config.ts
//
// Settings of Vite for the dev server and the build, and of Vitest for the tests
//
// The .env is the one of the project folder, which Compose reads as well. What
// is set in the environment wins over it. The proxy for /api is only used without
// nginx. It takes the prefix off, as nginx does, and goes to VITE_API_TARGET. The
// build has separate files for React DOM with the router, TanStack Query and
// Zustand. It also writes source maps, which the files do not refer to.
//
// Connects to:
//   .env.example - has VITE_API_URL and VITE_API_TARGET
//   dev.compose.yml - sets both for the container of the dev server
//   dev.nginx - sends /api to the backend and everything else to the dev server
//   tsconfig.app.json - has the alias @ for src as well
//   package.json - the scripts dev, build and test use these settings
//   vite.config.test.ts - checks the proxy, and which .env is read
// ===================

import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

const DEV_BACKEND = 'http://localhost:5420'

export default defineConfig(({ mode }) => {
  const envDir = path.resolve(import.meta.dirname, '..')
  const env = loadEnv(mode, envDir, '')
  const isDev = mode === 'development'

  return {
    envDir,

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
          target: env.VITE_API_TARGET || DEV_BACKEND,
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

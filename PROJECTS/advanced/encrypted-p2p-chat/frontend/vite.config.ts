// ===================
// © AngelaMos | 2026
// vite.config.ts
//
// Settings for the dev server, the build and the tests
//
// The dev server runs in a container and passes /api and /ws on to the backend.
// That only matters on its own port, because nginx in front of it sends both to
// the backend by itself. The build puts SolidJS, the router and solid-query into
// chunks of their own. Tests run in Node, without a browser, and those that
// render a component ask for happy-dom in a line of their own. The alias ~ stands
// for src, here and in tsconfig.json, but no import uses it yet.
//
// Connects to:
//   package.json - the scripts dev, build, preview and test
//   dev.nginx - stands in front of the dev server
//   vite.dockerfile - starts the dev server, or builds for production
// ===================

import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import solid from 'vite-plugin-solid'
import { defineConfig } from 'vitest/config'

const BACKEND = 'http://backend:8000'

export default defineConfig({
  plugins: [solid(), tailwindcss()],
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
    },
  },
  server: {
    port: 5173,
    host: true,
    allowedHosts: true,
    proxy: {
      '/api': {
        target: BACKEND,
        changeOrigin: true,
        rewrite: (url) => url.replace(/^\/api/, ''),
      },
      '/ws': { target: BACKEND, ws: true },
    },
  },
  build: {
    target: 'esnext',
    outDir: 'dist',
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'solid-js', test: /node_modules[\\/]solid-js[\\/]/ },
            {
              name: 'solid-router',
              test: /node_modules[\\/]@solidjs[\\/]router[\\/]/,
            },
            {
              name: 'solid-query',
              test: /node_modules[\\/]@tanstack[\\/]solid-query[\\/]/,
            },
          ],
        },
      },
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.{ts,tsx}'],
  },
})

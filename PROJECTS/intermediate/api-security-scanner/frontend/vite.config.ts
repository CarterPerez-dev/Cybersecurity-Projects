// ===================
// © AngelaMos | 2025
// vite.config.ts
//
// Settings of Vite for the dev server and the build
//
// Vitest reads them too, which is how the tests find @. nginx sends /api to the
// backend by itself, so the proxy here only serves a page that is opened on
// Vite's own port without VITE_API_URL. It cuts the prefix off as nginx does,
// because the routes of the backend have none. If Vite runs outside Docker,
// VITE_PROXY_TARGET has to name the backend.
//
// The libraries get files of their own, which a browser can keep when only the
// app has changed. They are found by the folder of their files: a list of names
// misses react-dom/client, the part of React that is most of its code.
//
// Connects to:
//   package.json - the scripts dev, build, preview and test use these settings
//   tsconfig.app.json - has the alias @ for src as well
//   dev.nginx - passes all but /api and /health on to port 5173
//   dev.compose.yml - publishes that port and sets VITE_API_URL
//   build.test.ts - checks what ends up in which file
// ===================
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import tsconfigPaths from 'vite-tsconfig-paths'

const LIBRARY_FILES = {
  vendor: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
  router: /[\\/]node_modules[\\/]react-router(?:-dom)?[\\/]/,
  query: /[\\/]node_modules[\\/]@tanstack[\\/](?:react-query|query-core)[\\/]/,
}

export default defineConfig({
  plugins: [react(), tsconfigPaths()],
  resolve: {
    alias: {
      '@': '/src',
    },
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.json'],
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: Object.entries(LIBRARY_FILES).map(([name, test]) => ({
            name,
            test,
          })),
        },
      },
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_PROXY_TARGET || 'http://backend:8000',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})

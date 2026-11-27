import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The dashboard calls /api/* which the dev server proxies to the backend (on the `web`
// network). Same-origin from the browser's view -> no CORS, and the sealed lab is untouched.
const BACKEND = process.env.VITE_BACKEND || 'http://backend:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    watch: { usePolling: true },   // reliable file watching on Windows/macOS bind mounts
    proxy: { '/api': { target: BACKEND, changeOrigin: true, rewrite: (p) => p.replace(/^\/api/, '') } },
  },
  test: { environment: 'jsdom', globals: true },
})

import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Production assets are served by Spring Boot from the same origin as the API,
// so passkeys are bound to a single WebAuthn origin and no CORS is needed.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../src/main/resources/static',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8080',
    },
  },
})

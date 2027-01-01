import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  const origin = loadEnv(mode, '.', 'VITE_').VITE_API_ORIGIN
  if (origin && !/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(origin)) {
    throw new Error('VITE_API_ORIGIN must be a canonical HTTPS DNS origin')
  }
  return {
  plugins: [react(), {
    name: 'buildtrace-pages-headers',
    generateBundle() {
      if (!origin) return
      this.emitFile({ type: 'asset', fileName: '_headers', source:
`/*
  Cache-Control: no-cache
  Content-Security-Policy: default-src 'self'; connect-src 'self' ${origin}; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  Strict-Transport-Security: max-age=31536000
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
/assets/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable
` })
    },
  }],
  server: {
    port: 5173,
    proxy: { '/api/v1': 'http://127.0.0.1:8000' },
  },
  }
})

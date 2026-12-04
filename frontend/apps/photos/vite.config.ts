import { defineConfig } from 'vite'
import { kutupApp } from '@kutup/config/vite'

export default defineConfig(kutupApp({ app: 'photos', serviceWorker: true, wasm: ['crypto', 'crypto-mail'] }))

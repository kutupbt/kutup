import '@kutup/crypto/polyfills'
import '@kutup/ui/styles/fonts'
import './styles.css'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from 'next-themes'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { initI18n, mergeMessages } from '@kutup/i18n'
import { configureClient } from '@kutup/session/client'
import { registerFilesSignOutCleanup } from '@kutup/files/signOutCleanup'
import { App } from './App'
import { WebAssemblyGate } from '@kutup/ui/components/webassembly-gate'
import en from './locales/en.json'
import tr from './locales/tr.json'
import screensEn from '@kutup/drive-screens/locales/en.json'
import screensTr from '@kutup/drive-screens/locales/tr.json'
import editorsEn from '@kutup/editors/locales/en.json'
import editorsTr from '@kutup/editors/locales/tr.json'

// The Drive screens' strings (@kutup/drive-screens) and the file page's
// (@kutup/editors) come with them.
initI18n({ en: mergeMessages(mergeMessages(en, screensEn), editorsEn), tr: mergeMessages(mergeMessages(tr, screensTr), editorsTr) })
configureClient({ clientType: 'web-drive' })
registerFilesSignOutCleanup()

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 30_000 },
    mutations: { retry: 0 },
  },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem storageKey="kutup.ui.theme">
      <QueryClientProvider client={queryClient}>
        <WebAssemblyGate>
          <App />
        </WebAssemblyGate>
      </QueryClientProvider>
    </ThemeProvider>
  </StrictMode>,
)

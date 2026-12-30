import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import { callbackMessage } from './github/callback'
import './style.css'

const root = document.getElementById('root')
if (!root) throw new Error('BuildTrace root element is missing')

if (location.pathname === '/github/callback') {
  const search = location.search
  history.replaceState(null, '', location.pathname)
  const message = callbackMessage(search)
  if (message && window.opener) {
    window.opener.postMessage(message, location.origin)
    root.textContent = 'Return to BuildTrace to finish GitHub authorization.'
  } else {
    root.textContent = 'This GitHub authorization is unavailable. Start again from BuildTrace.'
  }
} else {
  const developmentPreview = import.meta.env.DEV && new URLSearchParams(location.search).get('preview') === 'workspace'
  if (!developmentPreview && (location.search || location.hash)) {
    history.replaceState(history.state, '', location.pathname)
  }

  ReactDOM.createRoot(root).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  )
}

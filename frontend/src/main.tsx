import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './style.css'

const root = document.getElementById('root')
if (!root) throw new Error('BuildTrace root element is missing')

const developmentPreview = import.meta.env.DEV && new URLSearchParams(location.search).get('preview') === 'workspace'
if (!developmentPreview && (location.search || location.hash)) {
  history.replaceState(history.state, '', location.pathname)
}

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)

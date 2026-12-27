import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript'

test('a rejected route replaces protected content with a generic recovery action', () => {
  const source = readFileSync(new URL('../src/ui/RouteErrorBoundary.tsx', import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  })
  const exports = {}
  const primitives = {
    Button: ({ children, onClick }) => React.createElement('button', { onClick }, children),
    StatePanel: ({ action, title, description, error }) =>
      React.createElement('section', { role: error ? 'alert' : undefined }, title, description, action),
  }
  const jsx = {
    jsx: React.createElement,
    jsxs: React.createElement,
  }
  runInNewContext(outputText, { exports, require: (name) => ({
    react: React, 'react/jsx-runtime': jsx, './Primitives': primitives,
  })[name] })
  const Boundary = exports.RouteErrorBoundary
  const instance = new Boundary({ children: 'Previously authorized content' })
  assert.equal(instance.render(), 'Previously authorized content')
  instance.state = Boundary.getDerivedStateFromError(new Error('private route data'))
  const output = renderToStaticMarkup(instance.render())
  assert.match(output, /role="alert"/)
  assert.match(output, /Reload page/)
  assert.doesNotMatch(output, /private route data|Previously authorized content/)
})

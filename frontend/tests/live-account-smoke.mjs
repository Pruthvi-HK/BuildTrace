import { spawn } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

async function until(check) {
  for (let i = 0; i < 80; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch { /* The browser or page may still be starting. */ }
    await delay(75)
  }
  throw new Error('Browser checkpoint timed out')
}

const chunks = []
for await (const chunk of process.stdin) chunks.push(chunk)
const fixture = JSON.parse(Buffer.concat(chunks).toString('utf8'))
const chrome = spawn(join(process.env.ProgramFiles, 'Google/Chrome/Application/chrome.exe'), [
  '--headless=new', '--disable-gpu', '--no-first-run', '--disable-background-networking',
  '--disable-component-update', '--no-default-browser-check',
  '--remote-debugging-port=0', '--user-data-dir=' + fixture.profile, 'about:blank',
], { stdio: 'ignore' })
chrome.on('error', () => {})
let socket
try {
  const port = await until(async () => Number((await readFile(join(fixture.profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/)[0]))
  const target = await until(async () => (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((item) => item.type === 'page'))
  socket = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true })
    socket.addEventListener('error', reject, { once: true })
  })
  let id = 0
  const pending = new Map()
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data)
    const resolve = pending.get(message.id)
    if (resolve) {
      pending.delete(message.id)
      resolve(message)
    }
  })
  async function command(method, params) {
    const sequence = ++id
    const response = await new Promise((resolve) => {
      pending.set(sequence, resolve)
      socket.send(JSON.stringify({ id: sequence, method, params }))
    })
    if (response.error || response.result?.exceptionDetails) throw new Error('Browser command failed')
    return response.result
  }
  const evaluate = async (expression) =>
    (await command('Runtime.evaluate', { expression, returnByValue: true })).result.value
  const visit = async (path) => {
    await command('Page.navigate', { url: fixture.origin + path })
    await until(() => evaluate(`location.pathname === ${JSON.stringify(path)} && Boolean(document.querySelector('h1'))`))
  }
  const title = (value) => until(() => evaluate(`document.querySelector('h1')?.textContent === ${JSON.stringify(value)}`))
  const text = (value) => until(() => evaluate(`document.querySelector('main')?.textContent.includes(${JSON.stringify(value)})`))
  const click = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`)
  const fill = (name, value) => evaluate(`void (document.querySelector('input[name=${name}]').value = ${JSON.stringify(value)})`)
  async function login(password) {
    await fill('email', fixture.email)
    await fill('password', password)
    await click('button[type=submit]')
  }

  await visit('/account')
  await title('Sign in to BuildTrace')
  await login('invalid-fixture-password')
  await text('Could not sign in with that email and password.')
  await login(fixture.password)
  await title('Your account')
  await text(fixture.email)
  await click('a[href="/change-password"]')
  await fill('current', fixture.password)
  await fill('password', fixture.replacement)
  await click('button[type=submit]')
  await text('Password changed. Sign in again to continue.')
  await login(fixture.replacement)
  await title('Your account')
  await click('.account-menu summary')
  await click('.account-menu button')
  await text('Signed out on this device.')
  await visit('/account')
  await title('Sign in to BuildTrace')
  if (await evaluate(`document.body.textContent.includes(${JSON.stringify(fixture.email)})`)) throw new Error('Account residue')
  console.log('LIVE BROWSER PASS')
} finally {
  socket?.close()
  chrome.kill()
}

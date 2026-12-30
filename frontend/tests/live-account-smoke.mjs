import { spawn } from 'node:child_process'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

let activeCheckpoint = 'fixture input'

function deadline(promise, label, milliseconds = 8000) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Timed out during ${label}`)), milliseconds)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

async function until(check, checkpoint = 'browser startup') {
  activeCheckpoint = checkpoint
  for (let i = 0; i < 80; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) {
      if (checkpoint !== 'browser startup') throw error
    }
    await delay(75)
  }
  throw new Error(`Timed out waiting for ${checkpoint}`)
}

const chunks = []
for await (const chunk of process.stdin) chunks.push(chunk)
const fixture = JSON.parse(Buffer.concat(chunks).toString('utf8'))
const chrome = spawn(fixture.zoom
  ? 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
  : join(process.env.ProgramFiles, 'Google/Chrome/Application/chrome.exe'), [
  ...(fixture.zoom ? ['--disable-extensions-except=' + fixture.zoom, '--load-extension=' + fixture.zoom] : []),
  ...(fixture.scenario === 'githubdevelopment' ? ['--host-resolver-rules=MAP github.com ~NOTFOUND'] : []),
  '--headless=new', '--disable-gpu', '--no-first-run', '--disable-background-networking',
  '--disable-component-update', '--no-default-browser-check',
  '--remote-debugging-port=0', '--user-data-dir=' + fixture.profile, 'about:blank',
], { stdio: 'ignore' })
chrome.on('error', () => {})
let socket
const watchdog = setTimeout(() => {
  chrome.kill()
  process.stderr.write(`Browser scenario deadline at ${activeCheckpoint}\n`, () => process.exit(1))
}, 68000)
try {
  const port = await until(async () => Number((await readFile(join(fixture.profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/)[0]))
  const target = await until(async () => (await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(1000) })).json()).find((item) => item.type === 'page'))
  socket = new WebSocket(target.webSocketDebuggerUrl)
  await deadline(new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true })
    socket.addEventListener('error', reject, { once: true })
  }), 'DevTools connection')
  let id = 0
  const pending = new Map()
  const networkEvents = []
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data)
    if (fixture.scenario === 'githubdevelopment' && /^(Network|Fetch)\./.test(message.method ?? '')) networkEvents.push(message)
    const resolve = pending.get(message.id)
    if (resolve) {
      pending.delete(message.id)
      resolve(message)
    }
  })
  async function command(method, params, sessionId) {
    const sequence = ++id
    const response = await deadline(new Promise((resolve) => {
      pending.set(sequence, resolve)
      socket.send(JSON.stringify({ id: sequence, method, params, sessionId }))
    }), `DevTools ${method} at ${activeCheckpoint}`).finally(() => pending.delete(sequence))
    if (response.error || response.result?.exceptionDetails) throw new Error('Browser command failed')
    return response.result
  }
  const evaluate = async (expression) =>
    (await command('Runtime.evaluate', { expression, returnByValue: true })).result.value
  const visit = async (path) => {
    await command('Page.navigate', { url: fixture.origin + path })
    await until(() => evaluate(`location.pathname === ${JSON.stringify(path)} && Boolean(document.querySelector('h1'))`), 'page navigation')
  }
  const title = (value) => until(() => evaluate(`document.querySelector('h1')?.textContent === ${JSON.stringify(value)}`), 'expected page heading')
  const text = (value) => until(() => evaluate(`document.querySelector('main')?.textContent.includes(${JSON.stringify(value)})`),
    fixture.scenario === 'githubdevelopment' ? 'GitHub content ' + value : 'expected page content')
  const corporate = fixture.scenario === 'corporateevidence'
  async function key(key, code, virtualKey) {
    await command('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: virtualKey,
      ...(key === 'Enter' ? { text: '\r' } : {}) })
    await command('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: virtualKey })
  }

  async function tabTo(find, checkpoint) {
    await until(() => evaluate(`(() => {
      const node = ${find}
      return Boolean(node && !node.matches(':disabled') && node.getClientRects().length)
    })()`), checkpoint)
    for (let i = 0; i < 90; i++) {
      if (await evaluate(`document.activeElement === (${find})`)) return
      await key('Tab', 'Tab', 9)
    }
    throw new Error(`Keyboard could not reach ${checkpoint}`)
  }

  async function typeField(selector, value) {
    await tabTo(`document.querySelector(${JSON.stringify(selector)})`, selector)
    await command('Input.insertText', { text: value })
  }

  async function click(selector, label) {
    const find = label === undefined
      ? `document.querySelector(${JSON.stringify(selector)})`
      : `[...document.querySelectorAll(${JSON.stringify(selector)})].find(node => node.textContent.trim() === ${JSON.stringify(label)})`
    if (corporate) {
      await tabTo(find, label ?? selector)
      await key('Enter', 'Enter', 13)
      return
    }
    await until(() => evaluate(`(() => {
      const node = ${find}
      if (!node || node.matches(':disabled') || node.getClientRects().length === 0) return false
      node.click()
      return true
    })()`), label ?? selector)
  }
  const fill = (name, value) => evaluate(`(() => {
    const input = document.querySelector('input[name=${name}]')
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(value)})
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })()`)
  async function login(password, email = fixture.email) {
    if (corporate) {
      await typeField('input[name=email]', email)
      await typeField('input[name=password]', password)
    } else {
      await fill('email', email)
      await fill('password', password)
    }
    await click('button[type=submit]')
  }

  if (fixture.scenario === 'githubzoom') {
    await command('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false })
    await visit(`/projects/${fixture.project}/development`)
    await title('Sign in to BuildTrace')
    await login(fixture.password, fixture.email)
    await text('Repository connections')
    await click('.gh-connection')
    await text('Issue #2')
    const images = []
    if (fixture.zoom) {
      await command('Page.bringToFront')
      await command('Emulation.setDeviceMetricsOverride', {
        width: 1440, height: 900, deviceScaleFactor: 1, mobile: false,
      })
      const worker = await until(async () => (await command('Target.getTargets')).targetInfos.find(
        item => item.type === 'service_worker' && item.url.startsWith('chrome-extension:')), 'isolated zoom extension')
      const zoomSession = (await command('Target.attachToTarget', { targetId: worker.targetId, flatten: true })).sessionId
      const setZoom = async (factor) => {
        const { result } = await command('Runtime.evaluate', {
          expression: `(async()=>{const [tab]=await chrome.tabs.query({active:true}); await chrome.tabs.setZoom(tab.id,${factor});return chrome.tabs.getZoom(tab.id)})()`,
          awaitPromise: true, returnByValue: true,
        }, zoomSession)
        if (result.value !== factor) throw new Error('Browser zoom did not apply')
      }
      await setZoom(2)
      await until(() => evaluate('innerWidth === 720 && devicePixelRatio === 2 && document.documentElement.scrollWidth <= innerWidth'), 'actual 200 percent browser zoom')
      const zoomShot = await command('Page.captureScreenshot', { format: 'png' })
      const file = join(fixture.profile, '..', 'development-200-percent.png')
      await writeFile(file, Buffer.from(zoomShot.data, 'base64'))
      images.push(file)
      console.log('GITHUB MEASURE browser zoom 200 percent at 720 CSS pixels')
      await setZoom(1)
    }
    for (const file of images) console.log('GITHUB SCREENSHOT ' + file)
    console.log('GITHUB DEVELOPMENT PASS')
  } else if (fixture.scenario === 'githubdevelopment') {
    await command('Network.enable')
    await command('Network.emulateNetworkConditions', {
      offline: false, latency: 40, downloadThroughput: -1, uploadThroughput: -1,
    })
    const development = `/projects/${fixture.project}/development`
    const task = `/projects/${fixture.project}/tasks/${fixture.task}`
    const move = (path) => evaluate(`history.pushState(null, '', ${JSON.stringify(path)}); window.dispatchEvent(new PopStateEvent('popstate')); true`)
    const enter = async (selector, label) => {
      const find = label
        ? `[...document.querySelectorAll(${JSON.stringify(selector)})].find(node => node.textContent.trim() === ${JSON.stringify(label)})`
        : `document.querySelector(${JSON.stringify(selector)})`
      await tabTo(find, label ?? selector)
      await key('Enter', 'Enter', 13)
    }
    const signIn = async (email, path) => {
      await visit(path)
      await title('Sign in to BuildTrace')
      await login(fixture.password, email)
    }
    const auth = async (name, path) => {
      networkEvents.length = 0
      await enter('button', name)
      const popup = await until(async () => (await command('Target.getTargets')).targetInfos
        .find(row => row.type === 'page' && row.openerId === target.id), 'GitHub authorization window')
      const attached = await command('Target.attachToTarget', { targetId: popup.targetId, flatten: true })
      await command('Fetch.enable', { patterns: [{ urlPattern: 'https://github.com/login/oauth/authorize*' }] }, attached.sessionId)
      const released = (await command('Runtime.evaluate', {
        expression: `fetch('/api/v1/test-stage85/allow-authorization', {method:'POST'}).then(r=>r.ok)`,
        returnByValue: true, awaitPromise: true,
      })).result.value
      if (!released) throw new Error('Synthetic authorization barrier failed')
      const request = await until(() => networkEvents.find(({ method, sessionId }) =>
        method === 'Fetch.requestPaused' && sessionId === attached.sessionId), 'GitHub provider redirect intercepted')
      const state = new URL(request.params.request.url).searchParams.get('state')
      const callback = new URL('/github/callback', fixture.origin)
      callback.search = new URLSearchParams({ state, code: 'synthetic-browser-code' })
      await command('Fetch.fulfillRequest', {
        requestId: request.params.requestId,
        responseCode: 302,
        responseHeaders: [{ name: 'Location', value: callback.href }],
      }, attached.sessionId)
      const callbackReply = await until(() => networkEvents.find(({ method, params }) =>
        method === 'Network.responseReceived' && params.response.url.endsWith(path + '/callback')),
      'GitHub callback reached the backend')
      if (callbackReply.params.response.status !== 200) {
        throw new Error('GitHub callback returned HTTP ' + callbackReply.params.response.status)
      }
    }
    await command('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false })
    await visit(development)
    await title('Sign in to BuildTrace')
    const initialScripts = networkEvents.filter(({ method, params }) =>
      method === 'Network.requestWillBeSent' && params.type === 'Script').length
    const initialGithubRequests = networkEvents.filter(({ method, params }) =>
      method === 'Network.requestWillBeSent' && params.request.url.includes('/integrations/github')).length
    if (initialGithubRequests) throw new Error('Sign-in requested GitHub data')
    console.log('GITHUB MEASURE cold sign-in script requests=' + initialScripts)
    await login(fixture.password, fixture.email)
    await text('Repository connections')
    await text(fixture.leader_role || 'Project Leader')
    await click('summary', 'Connect a repository')
    await typeField('.gh-controls input[inputmode=numeric]', '7')
    await auth('Discover repositories', '/authorization')
    await text('workshop/plans')
    await click('.gh-selection input[type=radio]')
    await click('.gh-selection input[type=checkbox]')
    await auth('Authorize connection', '/authorization')
    await text('Repository connected.')
    networkEvents.length = 0
    await click('.gh-connection')
    await text('Default branch main')
    await text('No imported records match these filters.')
    const apiRequests = (suffix) => networkEvents.filter(({ method, params }) =>
      method === 'Network.requestWillBeSent' && params.request.url.includes(suffix)).length
    console.log('GITHUB MEASURE repository verification=' + apiRequests('/repository') +
      ', initial activity=' + apiRequests('/development?'))
    await click('button', 'Request synchronization')
    await text('Pending or waiting to retry')
    const processed = (await command('Runtime.evaluate', {
      expression: `fetch('/api/v1/test-stage85/run-synchronization', {method:'POST'}).then(r=>r.json()).then(r=>r.processed)`,
      returnByValue: true, awaitPromise: true,
    })).result.value
    if (processed !== 5) throw new Error('Historical synchronization did not complete')
    await click('button', 'Refresh status')
    await text('Completed')
    await click('button', 'Refresh repository')
    await text('Issue #2')
    if (fixture.integrated) {
      const webhookCount = (await command('Runtime.evaluate', {
        expression: "fetch('/api/v1/test-stage86/process-push', {method:'POST'}).then(r=>r.json()).then(r=>r.processed)",
        returnByValue: true, awaitPromise: true,
      })).result.value
      if (webhookCount !== 1) throw new Error('Signed webhook did not process exactly once')
      await click('button', 'Refresh repository')
      await click('button', 'Observed events')
      await text('Webhook observation')
      await click('button', 'Imported resources')
      await text('Issue #2')
    }
    const images = []
    for (const width of [320, 390, 768, 1024, 1440, 1920]) {
      await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
      for (const theme of ['light', 'dark']) {
        await evaluate(`document.documentElement.dataset.theme = '${theme}'`)
        await until(() => evaluate('document.documentElement.scrollWidth <= innerWidth'), 'development reflow')
        if ([390, 768, 1440].includes(width)) {
          await evaluate("document.querySelector('.gh-pane').scrollIntoView({block:'start'})")
          const shot = await command('Page.captureScreenshot', { format: 'png' })
          const file = join(fixture.profile, '..', `development-${width}-${theme}.png`)
          await writeFile(file, Buffer.from(shot.data, 'base64'))
          images.push(file)
        }
      }
    }
    if (fixture.axe_path) {
      await command('Runtime.evaluate', { expression: await readFile(fixture.axe_path, 'utf8') })
      for (const width of [390, 1440]) {
        await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
        const result = await command('Runtime.evaluate', {
          expression: 'axe.run(document.querySelector(".gh-area")).then(report => report.violations.map(item => item.id))',
          awaitPromise: true, returnByValue: true,
        })
        if (result.result.value.length) throw new Error('GitHub axe violations: ' + result.result.value.join(', '))
        console.log('GITHUB AXE zero violations at ' + width)
      }
    }
    networkEvents.length = 0
    await evaluate(`(() => {
      const select = document.querySelector('.gh-pane select[name=kind]')
      select.value = 'issue'
      select.dispatchEvent(new Event('change', {bubbles:true}))
    })()`)
    await click('button', 'Apply filters')
    await until(() => evaluate(`document.querySelector('.gh-register')?.textContent.includes('Issue #2') &&
      document.querySelectorAll('.gh-register li').length === 1`), 'server-filtered issue results')
    console.log('GITHUB MEASURE applying register filters=' + apiRequests('/development?'))
    networkEvents.length = 0
    await move(task)
    await text('Verify control survey')
    await click('summary', 'GitHub links')
    await click('button', 'Open repository tools')
    await until(() => evaluate('document.querySelector(".gh-field select")?.options.length === 2'), 'eligible task-link repository choices')
    await evaluate(`(() => {
      const select = document.querySelector('.gh-field select')
      select.value = select.options[1].value
      select.dispatchEvent(new Event('change', {bubbles:true}))
    })()`)
    await click('button', 'Find resources to link')
    await text('Issue #2')
    await click('.gh-register li:has(a[href$="/issues/2"]) button', 'Select')
    await click('button', 'Link to task')
    await text('Recorded link')
    console.log('GITHUB MEASURE task links during open, mutation and refresh=' + apiRequests('/github-links'))
    if (fixture.integrated) {
      await click('button', 'Remove task link')
      await click('dialog[open] button', 'Remove task link')
      await text('Removed link')
    }
    await move('/account/github')
    await text('No GitHub identity linked.')
    await auth('Verify GitHub identity', '/identity/authorization')
    await text('GitHub identity verified.')
    await text('survey-owner')
    await move(development)
    await text('Repository connections')
    await click('.gh-connection')
    await text('Default branch main')
    if (fixture.switch_project) {
      networkEvents.length = 0
      await command('Fetch.enable', { patterns: [{ urlPattern: '*/connections/*/repository', requestStage: 'Response' }] })
      await click('button', 'Refresh repository')
      const delayed = await until(() => networkEvents.find(({ method, params }) =>
        method === 'Fetch.requestPaused' && params.responseStatusCode === 200), 'authorized repository response held')
      await move(`/projects/${fixture.switch_project}/development`)
      await text('Independent verification workspace')
      await text('No repository connections recorded.')
      await until(() => networkEvents.find(({ method, params }) =>
        method === 'Network.loadingFailed' && params.requestId === delayed.params.networkId &&
        params.canceled), 'obsolete private repository request aborted')
      await command('Fetch.disable')
      if (await evaluate("document.querySelector('.gh-area')?.textContent.includes('workshop/plans')")) {
        throw new Error('Delayed private repository leaked into another workspace')
      }
      await move(development)
      await text('Repository connections')
      await click('.gh-connection')
      await text('Default branch main')
      console.log('GITHUB SWITCH private repository response fenced')
    }
    await click('button', 'Disconnect repository')
    await until(() => evaluate('Boolean(document.querySelector("dialog[open]"))'), 'disconnect confirmation')
    await key('Escape', 'Escape', 27)
    await until(() => evaluate('!document.querySelector("dialog[open]")'), 'Escape closes the confirmation')
    await click('button', 'Disconnect repository')
    await click('dialog[open] button', 'Disconnect repository')
    await text('Disconnected repository')
    await command('Emulation.setDeviceMetricsOverride', { width: 390, height: 900, deviceScaleFactor: 1, mobile: false })
    await signIn(fixture.viewer_email, task)
    await text(fixture.viewer_role || 'Student')
    await click('summary', 'GitHub links')
    await text(fixture.integrated ? 'Removed link' : 'Recorded link')
    if (!fixture.integrated) await text('Repository details are restricted')
    if (await evaluate(`document.querySelector('.gh-area')?.textContent.includes('workshop/plans')`)) {
      throw new Error('Task viewer received private repository metadata')
    }
    if (fixture.corporate_project) {
      await signIn(fixture.manager_email, `/projects/${fixture.corporate_project}/development`)
      await text('Project Manager')
      await text('No repository connections recorded.')
    }
    for (const file of images) console.log('GITHUB SCREENSHOT ' + file)
    console.log('GITHUB DEVELOPMENT PASS')
  } else if (fixture.scenario === 'stage7integrated') {
    if (fixture.rehearse) {
      await command('Network.enable')
      await command('Network.emulateNetworkConditions', {
        offline: false, latency: 120, downloadThroughput: 4000000, uploadThroughput: 4000000,
      })
    }
    const resize = (width) => command('Emulation.setDeviceMetricsOverride', {
      width, height: 900, deviceScaleFactor: 1, mobile: false,
    })
    const press = async (find, checkpoint) => {
      await tabTo(find, checkpoint)
      await key('Enter', 'Enter', 13)
    }
    const select = (selector) => `document.querySelector(${JSON.stringify(selector)})`
    const signIn = async (email, width) => {
      await resize(width)
      await visit(`/dashboard/projects/${fixture.project}`)
      await title('Sign in to BuildTrace')
      if (await evaluate("performance.getEntriesByType('resource').some(item => /(?:Dashboard|Notification|Report)Area-/.test(item.name))")) {
        throw new Error('Protected feature chunk fetched before sign-in')
      }
      await typeField('input[name=email]', email)
      await typeField('input[name=password]', fixture.password)
      await press(select('button[type=submit]'), 'sign in to project dashboard')
    }
    const chunkLoaded = (feature) => until(() => evaluate(
      `performance.getEntriesByType('resource').some(item => item.name.includes(${JSON.stringify(feature + 'Area-')}))`
    ), feature + ' lazy chunk')
    if (fixture.rehearse) {
      await command('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-reduced-motion', value: 'reduce' }],
      })
      if (!await evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches")) {
        throw new Error('Reduced motion emulation unavailable')
      }
    }
    let zoomSession
    const setZoom = async (factor) => {
      if (!zoomSession) {
        const worker = await until(async () => (await command('Target.getTargets')).targetInfos.find(
          item => item.type === 'service_worker' && item.url.startsWith('chrome-extension:')
        ), 'isolated Edge zoom extension')
        zoomSession = (await command('Target.attachToTarget', { targetId: worker.targetId, flatten: true })).sessionId
      }
      const { result } = await command('Runtime.evaluate', {
        expression: `(async()=>{const [tab]=await chrome.tabs.query({active:true});
          await chrome.tabs.setZoom(tab.id,${factor}); return chrome.tabs.getZoom(tab.id)})()`,
        awaitPromise: true, returnByValue: true,
      }, zoomSession)
      if (result.value !== factor) throw new Error('Wrong browser zoom factor')
    }
    const shot = async (name) => {
      const result = await command('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(fixture.profile, '..', name + '.png'), Buffer.from(result.data, 'base64'))
    }
    const fits = 'document.documentElement.scrollWidth <= document.documentElement.clientWidth'
    async function inspectSurface(name) {
      for (const width of fixture.rehearse ? [320, 768, 1920] : [390, 1440]) {
        await resize(width)
        for (const theme of ['light', 'dark']) {
          if (await evaluate('document.documentElement.dataset.theme') !== theme) {
            await click(`button[aria-label="Use ${theme} theme"]`)
          }
          await until(() => evaluate(`document.documentElement.dataset.theme === "${theme}" &&
            innerWidth === ${width} && ${fits} &&
            document.getAnimations().every(animation => animation.playState !== 'running')`),
          `${name} ${width} ${theme} layout`)
          if (fixture.axe_path && width === 320 && theme === 'dark') {
            await command('Runtime.evaluate', { expression: await readFile(fixture.axe_path, 'utf8') })
            const { result } = await command('Runtime.evaluate', {
              expression: "axe.run({runOnly:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}).then(r=>r.violations.flatMap(v=>v.nodes.map(n=>v.id+' '+n.target.join(' '))))",
              returnByValue: true, awaitPromise: true,
            })
            if (result.value.length) throw new Error(`${name} axe ${result.value.join(', ')}`)
            console.log(`${name}: sampled axe passed`)
          }
          await shot(`${name}-${width}-${theme}`)
        }
      }
      if (fixture.zoom) {
        await resize(1440)
        await setZoom(2)
        await until(() => evaluate(`innerWidth === 720 && devicePixelRatio === 2 && ${fits}`), `${name} browser zoom 200%`)
        await shot(`${name}-200-percent`)
        console.log(`${name}: Edge browser zoom 200%`)
        await setZoom(1)
      }
    }
    await signIn(fixture.email, 1440)
    await until(() => evaluate(`document.querySelector('.dash-heading')?.textContent.includes(${JSON.stringify(fixture.role)}) &&
      document.querySelector('.dash-completion')?.textContent.includes('0 of 1 completed')`),
    'authorized role and task totals')
    await chunkLoaded('Dashboard')
    await inspectSurface('dashboard')
    await press(select(`a[href="${fixture.report_path}"]`), 'project reports link')
    await title('Project reports')
    await until(() => evaluate("document.querySelector('.report-table tbody tr td:last-child')?.textContent === '0'"), 'persisted progress preview')
    await chunkLoaded('Report')
    await inspectSurface('report')
    await press(select('button[aria-label^="Notifications,"]'), 'notification centre button')
    await title('Notifications')
    const overdue = "[...document.querySelectorAll('.notification-register li')].find(row => row.textContent.includes('Overdue tasks'))"
    await until(() => evaluate(`Boolean(${overdue}) &&
      document.querySelector('.notification-register').textContent.includes(${JSON.stringify('Assigned by the ' + fixture.leader_role)})`),
    'overdue reminder and role terminology')
    await chunkLoaded('Notification')
    await inspectSurface('notifications')
    await press(`(${overdue})?.querySelector('button')`, 'mark exact reminder read')
    await text('Notification marked as read.')
    await until(() => evaluate(`Boolean(${overdue}) && !(${overdue}).textContent.includes('Unread')`), 'read state refreshed')
    await press(`(${overdue})?.querySelector('a')`, 'overdue task destination')
    await until(() => evaluate(`location.pathname === ${JSON.stringify(fixture.task_path)}`), 'exact task path')
    try {
      await until(() => evaluate(`[...document.querySelectorAll('main h2')].some(node => node.textContent === ${JSON.stringify(fixture.task_title)})`),
        'authorized task heading')
    } catch (error) {
      if (fixture.rehearse) {
        console.error('Synthetic task headings', await evaluate("[...document.querySelectorAll('main h1, main h2')].map(node=>node.textContent)"))
        await shot('task-diagnostic')
      }
      throw error
    }
    await press(select('.account-menu summary'), 'account disclosure')
    await press(select('.account-menu-popover button'), 'sign out')
    await title('Sign in to BuildTrace')
    await signIn(fixture.outsider_email, 390)
    await title('Dashboard unavailable')
    if (await evaluate("Boolean(document.querySelector('.dash-completion, .report-table, .notification-register'))")) {
      throw new Error('Private report or inbox residue after account switch')
    }
    console.log('LIVE NOTIFICATIONS PASS')
  } else if (fixture.scenario === 'projectreports') {
    async function signIn(email, width) {
      await command('Emulation.setDeviceMetricsOverride', {
        width, height: 900, deviceScaleFactor: 1, mobile: false,
      })
      await visit(fixture.report_path)
      await title('Sign in to BuildTrace')
      await typeField('input[name=email]', email)
      await typeField('input[name=password]', fixture.password)
      await tabTo("document.querySelector('button[type=submit]')", 'report sign in')
      await key('Enter', 'Enter', 13)
      await title('Project reports')
    }
    if (fixture.rehearse) {
      await command('Network.enable')
      await command('Network.emulateNetworkConditions', {
        offline: false, latency: 120, downloadThroughput: 4000000, uploadThroughput: 4000000,
      })
    }
    await signIn(fixture.email, 1440)
    await until(() => evaluate("Boolean(document.querySelector('.report-table table tbody tr'))"), 'project progress')
    await tabTo("document.querySelector('.report-sheet select')", 'report selector')
    await key('Home', 'Home', 36)
    await key('ArrowDown', 'ArrowDown', 40)
    await key('ArrowDown', 'ArrowDown', 40)
    await until(() => evaluate(
      `document.querySelector('.report-table tbody')?.textContent.includes(${JSON.stringify(fixture.task_title)})`
    ), 'persisted task row')
    await until(() => evaluate("Boolean(document.querySelector('.report-filters select[name=assignee]'))"),
      'authorized report filters')
    for (const width of [390, 768, 1440]) {
      await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
      for (const theme of ['light', 'dark']) {
        if (await evaluate('document.documentElement.dataset.theme') !== theme) {
          await click(`button[aria-label="Use ${theme} theme"]`)
        }
        await until(() => evaluate(`document.documentElement.dataset.theme === "${theme}" &&
          innerWidth === ${width} &&
          document.documentElement.scrollWidth <= document.documentElement.clientWidth`), `report reflow ${width} ${theme}`)
        const shot = await command('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(fixture.profile, '..', `report-${width}-${theme}.png`), Buffer.from(shot.data, 'base64'))
      }
    }
    await command('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: fixture.downloads })
    for (const format of ['csv', 'xlsx', 'pdf']) {
      await click('.report-actions button', 'Download ' + format.toUpperCase())
      const expected = join(fixture.downloads, `buildtrace-tasks.${format}`)
      await until(async () => {
        try { return (await readFile(expected)).length > 0 }
        catch (error) { if (error.code === 'ENOENT') return false; throw error }
      }, `downloaded ${format}`)
    }
    await signIn(fixture.outsider_email, 390)
    await text('Could not load records')
    if (await evaluate("Boolean(document.querySelector('.report-table, .report-actions'))")) {
      throw new Error('Unauthorized account saw report data or download actions')
    }
    console.log('LIVE NOTIFICATIONS PASS')
  } else if (['notificationcatalogue', 'deadlinereminders'].includes(fixture.scenario)) {
    const enter = async (selector) => {
      await tabTo(`document.querySelector(${JSON.stringify(selector)})`, selector)
      await key('Enter', 'Enter', 13)
    }
    const signIn = async (email, width) => {
      await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
      await visit('/notifications')
      await title('Sign in to BuildTrace')
      await typeField('input[name=email]', email)
      await typeField('input[name=password]', fixture.password)
      await enter('button[type=submit]')
      await title('Notifications')
    }
    const category = (value) => until(() => evaluate(
      `document.querySelector('.notification-register')?.textContent.includes(${JSON.stringify(value)})`
    ), value)
    if (fixture.scenario === 'deadlinereminders') {
      const openReminder = async (path, due, label) => {
        await category(label)
        const link = `.notification-register a[href="${path}"]`
        await until(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(link)})?.closest('li')?.querySelector('time[datetime="${due}"]'))`), 'recorded due date')
        await enter(link)
        await until(() => evaluate(`location.pathname === ${JSON.stringify(path)}`), 'exact reminder destination')
      }
      if (fixture.rehearse) {
        await command('Network.enable')
        await command('Network.emulateNetworkConditions', {
          offline: false, latency: 120, downloadThroughput: 4000000, uploadThroughput: 4000000,
        })
      }
      await signIn(fixture.email, 1440)
      await openReminder(fixture.task_path, fixture.task_due, 'Tasks due soon')
      await until(() => evaluate("[...document.querySelectorAll('main h2')].some(node => node.textContent === 'Verify trial observations')"), 'authorized task detail')
      await signIn(fixture.mentor_email, 390)
      await category('Escalated milestones')
      if (fixture.axe_path) {
        await command('Runtime.evaluate', { expression: await readFile(fixture.axe_path, 'utf8') })
      }
      for (const width of [390, 768, 1440]) {
        await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
        for (const theme of ['light', 'dark']) {
          if (await evaluate('document.documentElement.dataset.theme') !== theme) {
            await click(`button[aria-label="Use ${theme} theme"]`)
          }
          await until(() => evaluate(`document.documentElement.dataset.theme === "${theme}" &&
            document.documentElement.clientWidth === ${width} &&
            document.documentElement.scrollWidth <= ${width}`), `notification reflow ${width} ${theme}`)
          await until(() => evaluate("document.getAnimations().every(animation => animation.playState !== 'running')"), 'notification theme settled')
          if (fixture.axe_path && width !== 768) {
            const { result } = await command('Runtime.evaluate', {
              expression: "axe.run({runOnly:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}).then(r=>r.violations.flatMap(v=>v.nodes.map(n=>v.id+' '+n.target.join(' '))))",
              awaitPromise: true, returnByValue: true,
            })
            if (result.value.length > 0) throw new Error(`Notification axe ${width} ${theme}: ${result.value.join(', ')}`)
            console.log(`Notification axe ${width} ${theme}: zero violations`)
          }
          const shot = await command('Page.captureScreenshot', { format: 'png' })
          await writeFile(join(fixture.profile, '..', `deadline-${width}-${theme}.png`), Buffer.from(shot.data, 'base64'))
        }
      }
      await command('Emulation.setDeviceMetricsOverride', { width: 390, height: 900, deviceScaleFactor: 1, mobile: false })
      await openReminder(fixture.milestone_path, fixture.milestone_due, 'Escalated milestones')
      await until(() => evaluate("[...document.querySelectorAll('main h2')].some(node => node.textContent === 'Approve field record')"), 'authorized milestone detail')
    } else {
      await signIn(fixture.email, 1440)
      await category('Project membership')
      await category('Comment mentions')
      await category('Evidence approved')
      await enter(`.notification-register a[href="${fixture.submission_path}"]`)
      await until(() => evaluate(`location.pathname === ${JSON.stringify(fixture.submission_path)}`), 'exact reviewed submission')
      await text('Field notes')
      await signIn(fixture.mentor_email, 390)
      await category('Milestone completions')
      await enter(`.notification-register a[href="${fixture.milestone_path}"]`)
      await until(() => evaluate(`location.pathname === ${JSON.stringify(fixture.milestone_path)}`), 'exact completed milestone')
      await text('Approve field record')
    }
    await signIn(fixture.outsider_email, 390)
    await text('No notifications yet.')
    await until(() => evaluate("Boolean(document.querySelector('button[aria-label=\"Notifications, 0 unread\"]'))"), 'outsider count')
    console.log('LIVE NOTIFICATIONS PASS')
  } else if (fixture.scenario === 'notifications') {
    const enter = async (selector) => {
      await tabTo(`document.querySelector(${JSON.stringify(selector)})`, selector)
      await key('Enter', 'Enter', 13)
    }
    const noticeText = (expected, checkpoint = expected) => until(() => evaluate(
      `document.querySelector('main')?.textContent.includes(${JSON.stringify(expected)})`
    ), checkpoint)
    const size = (width) => command('Emulation.setDeviceMetricsOverride', {
      width, height: 900, deviceScaleFactor: 1, mobile: false,
    })
    const signIn = async (email) => {
      await title('Sign in to BuildTrace')
      await typeField('input[name=email]', email)
      await typeField('input[name=password]', fixture.password)
      await enter('button[type=submit]')
    }
    await size(1440)
    await visit('/login')
    await signIn(fixture.email)
    await enter('button[aria-label="Notifications, 2 unread"]')
    await title('Notifications')
    await noticeText('Verify survey baseline', 'academic notice in inbox')
    await noticeText('Check control points')
    await noticeText('Assigned by the Project Leader')
    await noticeText('Assigned by the Project Manager')
    await enter('button[aria-label="Mark Check control points as read"]')
    await noticeText('Notification marked as read.')
    await until(() => evaluate("Boolean(document.querySelector('button[aria-label=\"Notifications, 1 unread\"]'))"), 'one unread notification')
    const markAll = "[...document.querySelectorAll('.notification-heading button')].find(node => node.textContent === 'Mark all as read')"
    await tabTo(markAll, 'mark all as read')
    await key('Enter', 'Enter', 13)
    await noticeText('Unread notifications marked as read.')
    await until(() => evaluate("Boolean(document.querySelector('button[aria-label=\"Notifications, 0 unread\"]'))"), 'no unread notifications')
    await enter(`.notification-register a[href="${fixture.destination}"]`)
    await until(() => evaluate(`location.pathname === ${JSON.stringify(fixture.destination)}`), 'exact task destination')
    await noticeText('Verify survey baseline', 'authorized destination content')
    await size(390)
    await visit('/notifications')
    await signIn(fixture.outsider_email)
    await title('Notifications')
    await noticeText('No notifications yet.')
    await until(() => evaluate("Boolean(document.querySelector('button[aria-label=\"Notifications, 0 unread\"]'))"), 'outsider has no private notifications')
    if (await evaluate("Boolean(document.querySelector('.notification-register'))")) throw new Error('Outsider saw notifications')
    console.log('LIVE NOTIFICATIONS PASS')
  } else if (fixture.scenario === 'dashboards') {
    const personal = '/dashboard'
    const projectRoute = (id) => '/dashboard/projects/' + id
    const organizationRoute = '/dashboard/organizations/' + fixture.organization
    const accountRoute = async (path, email, width) => {
      await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
      await visit(path)
      await title('Sign in to BuildTrace')
      await login(fixture.password, email)
    }
    const ready = async (heading, role) => {
      await title(heading)
      await until(() => evaluate(`document.querySelector('.dash-heading')?.textContent.includes(${JSON.stringify(role)})`), 'authorized dashboard heading')
    }
    const metric = (label, expected) => until(() => evaluate(`[...document.querySelectorAll('.dash-facts div')].some(
      row => row.querySelector('dt')?.textContent === ${JSON.stringify(label)} &&
      row.querySelector('dd')?.textContent === ${JSON.stringify(String(expected))})`), 'dashboard metric ' + label)
    const dashboardNav = async () => {
      const mobile = await evaluate("Boolean(document.querySelector('.mobile-navigation summary')?.getClientRects().length)")
      if (mobile) await click('.mobile-navigation summary')
      await click(mobile ? '.mobile-menu button' : '.rail button', 'My work')
    }
    await accountRoute(projectRoute(fixture.corporate_project), fixture.email, 1440)
    await ready('Private field review', 'Employee')
    await text('0 of 1 completed')
    await metric('Open tasks', 1)
    if (await evaluate("document.querySelector('.dashboard').textContent.includes('Pending reviews')")) {
      throw new Error('Employee dashboard exposed a review queue')
    }
    await dashboardNav()
    await ready('My work', '2 accessible projects')
    await text('0 of 2 completed')
    await metric('Open tasks', 1)
    await accountRoute(projectRoute(fixture.academic_project), fixture.email, 390)
    await ready('Independent research', 'Project Leader')
    await text('Archived')
    await text('0 of 1 completed')
    await dashboardNav()
    await ready('My work', '2 accessible projects')
    await accountRoute(organizationRoute, fixture.admin_email, 390)
    await ready('Harbor Operations', 'Organization Administrator')
    await metric('Active members', 3)
    if (await evaluate("document.querySelector('.dashboard').textContent.includes('Private field review')")) {
      throw new Error('Organization dashboard disclosed an inaccessible project')
    }
    await click('.dashboard a', 'Open authorized project register')
    await title('Projects')
    await text('No projects')
    await accountRoute(projectRoute(fixture.corporate_project), fixture.admin_email, 1440)
    await title('Dashboard unavailable')
    await text('no longer have access')
    if (await evaluate("document.querySelector('.dashboard') !== null")) throw new Error('Denied dashboard retained protected data')
    await dashboardNav()
    await ready('My work', '0 accessible projects')
    await text('No tasks in this scope')
    console.log('LIVE DASHBOARDS PASS')
  } else if (fixture.scenario === 'evidence' || corporate) {
    if (fixture.width) {
      await command('Emulation.setDeviceMetricsOverride', { width: fixture.width, height: 900, deviceScaleFactor: 1, mobile: false })
    }
    const section = (label) => click('.org-sections a', label)
    const dialog = (label) => until(() => evaluate(`document.querySelector('dialog[open] h2')?.textContent === ${JSON.stringify(label)}`), 'dialog ' + label)
    const submit = () => click('dialog[open] button[type=submit]')
    const assign = (selector, value) => until(() => evaluate(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)})
      if (!node || node.matches(':disabled') || !node.getClientRects().length) return false
      Object.getOwnPropertyDescriptor(Object.getPrototypeOf(node),'value').set.call(node,${JSON.stringify(value)})
      node.dispatchEvent(new Event('input',{bubbles:true}))
      node.dispatchEvent(new Event('change',{bubbles:true}))
      return true
    })()`), 'enabled field ' + selector)
    const check = (expression, label) => until(() => evaluate(expression), label)
    const employee = { email: fixture.employee_email, password: fixture.employee_password }
    const supervisor = { email: fixture.reviewer_email, password: fixture.reviewer_password }
    const manager = { email: fixture.email, password: fixture.password }
    async function switchCorporate(path, account, role) {
      await visit(path)
      await title('Sign in to BuildTrace')
      await login(account.password, account.email)
      await title('Breakwater inspection')
      await check(`document.querySelector('.org-meta')?.textContent.includes(${JSON.stringify(role)})`, 'expected project role')
      await click('.account-menu:not([open]) summary')
      await check(`document.querySelector('.account-menu[open] p')?.textContent === ${JSON.stringify(account.email)}`, 'expected signed-in identity')
      await key('Escape', 'Escape', 27)
      await check("!document.querySelector('.account-menu').open && document.activeElement === document.querySelector('.account-menu summary')", 'account disclosure focus restored')
    }

    async function reviewStatus(account, path, method, expectedDetail) {
      const auth = await fetch(fixture.origin + '/api/v1/auth/login', {
        method: 'POST', body: new URLSearchParams({ username: account.email, password: account.password }),
        signal: AbortSignal.timeout(5000),
      })
      if (!auth.ok) throw new Error('Could not authenticate authorization probe')
      const { access_token: token } = await auth.json()
      if (!token) throw new Error('Authorization probe credential missing')
      const response = await fetch(fixture.origin + '/api/v1' + path, {
        method, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: method === 'POST' ? JSON.stringify({ decision: 'approved', feedback: 'Authorization probe.' }) : undefined,
        signal: AbortSignal.timeout(5000),
      })
      if (expectedDetail) {
        const { detail } = await response.json()
        if (detail !== expectedDetail) throw new Error('Unexpected authorization denial reason')
      } else {
        await response.body?.cancel()
      }
      return response.status
    }

    await visit('/projects')
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await text('No projects are available in this workspace.')
    const mobile = await evaluate("Boolean(document.querySelector('.mobile-navigation summary')?.getClientRects().length)")
    if (mobile) await click('.mobile-navigation:not([open]) summary')
    await click(mobile ? '.mobile-navigation[open] nav button' : '.rail-nav button', 'Projects')
    await click('main a', 'Create project')
    await title('Create project')
    if (corporate) {
      await typeField('input[name=name]', 'Breakwater inspection')
      await assign('select[name=type]', 'corporate')
    } else {
      await fill('name', 'Breakwater inspection')
    }
    await click('main button[type=submit]')
    await title('Breakwater inspection')
    await section('Members')
    await click('main button', 'Add project member')
    await dialog('Add project member')
    if (corporate) await typeField('dialog input[name=account]', fixture.member)
    else await assign('dialog input[name=account]', fixture.member)
    await assign('dialog select[name=role]', 'faculty_mentor')
    await submit()
    await check(`Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes(${JSON.stringify(fixture.reviewer_email)}) && row.textContent.includes(${JSON.stringify(corporate ? 'Supervisor' : 'Faculty Mentor')}))`, 'recorded reviewer membership')
    if (corporate) {
      await text('Project Manager')
      await click('main button', 'Add project member')
      await dialog('Add project member')
      await typeField('dialog input[name=account]', fixture.employee_id)
      await assign('dialog select[name=role]', 'student')
      await submit()
      await check(`Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes(${JSON.stringify(employee.email)}) && row.textContent.includes('Employee'))`, 'recorded employee membership')
    }
    await section('Tasks')
    await click('main button', 'Create task')
    await dialog('Create task')
    if (corporate) await typeField('dialog input[name=title]', 'Check tide marks')
    else await assign('dialog input[name=title]', 'Check tide marks')
    const owner = await evaluate(`[...document.querySelector('dialog select[name=assignee]').options].find(option => option.textContent.includes(${JSON.stringify(corporate ? employee.email : fixture.email)}))?.value`)
    if (!owner) throw new Error('Eligible accountable assignee missing')
    await assign('dialog select[name=assignee]', owner)
    await submit()
    await check("document.querySelector('main section h2')?.textContent === 'Check tide marks'", 'created task')
    const taskPath = await evaluate('location.pathname')
    const project = taskPath.split('/').slice(0, 3).join('/')
    if (corporate) {
      await switchCorporate(taskPath, employee, 'Employee')
      await check("document.querySelector('main section h2')?.textContent === 'Check tide marks'", 'employee assigned task')
      if (await reviewStatus(employee, project + '/review-queue', 'GET') !== 403) {
        throw new Error('Employee review queue authorization changed')
      }
    }
    await click('.evidence-section > details > summary', 'Evidence')
    await text('No evidence has been submitted.')
    await click('.evidence-section button', 'Submit evidence')
    await dialog('Submit evidence')
    if (corporate) {
      await submit()
      await check("document.querySelector('dialog[open] textarea')?.validity.valueMissing && document.activeElement === document.querySelector('dialog[open] textarea')", 'required evidence explanation')
      await typeField('dialog textarea', 'First tide mark reading.')
    } else {
      await assign('dialog textarea', 'First tide mark reading.')
    }
    const documentRoot = await command('DOM.getDocument', {})
    const picker = await command('DOM.querySelector', { nodeId: documentRoot.root.nodeId, selector: 'dialog[open] input[type=file]' })
    if (!picker.nodeId) throw new Error('Attachment picker missing')
    await command('DOM.setFileInputFiles', { nodeId: picker.nodeId, files: [fixture.attachment] })
    await check("document.querySelector('dialog .evidence-records')?.textContent.includes('field-notes.txt')", 'locally selected attachment')
    await submit()
    await check("document.querySelector('.evidence-explanation')?.textContent === 'First tide mark reading.'", 'first recorded submission')
    if (!corporate) await text('Ask another authorized reviewer')
    const first = await evaluate('location.pathname')
    if (corporate) {
      await click('details > summary', 'Submission ID')
      await check(`[...document.querySelectorAll('main .project-account-id')].some(node => node.textContent === ${JSON.stringify(first.split('/').at(-1))})`, 'server-confirmed submission identity')
      if (!first.startsWith(project + '/submissions/') || await reviewStatus(employee, first + '/reviews', 'POST') !== 403) {
        throw new Error('Employee review write authorization changed')
      }
    }
    const switchAccount = async (path, reviewer) => {
      await visit(path)
      await title('Sign in to BuildTrace')
      await login(reviewer ? fixture.reviewer_password : fixture.password, reviewer ? fixture.reviewer_email : fixture.email)
      await title('Breakwater inspection')
    }
    if (corporate) await switchCorporate(project + '/review-queue', supervisor, 'Supervisor')
    else await switchAccount(project + '/review-queue', true)
    await click('tbody a', 'First tide mark reading.')
    if (corporate) await check(`location.pathname === ${JSON.stringify(first)}`, 'queue opened exact employee submission')
    await text('Awaiting review')
    await command('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: fixture.downloads })
    await click('button[aria-label="Download field-notes.txt"]')
    await until(async () => {
      try {
        return (await readFile(join(fixture.downloads, 'field-notes.txt'), 'utf8')) === fixture.contents
      } catch (error) {
        if (error?.code === 'ENOENT') return false
        throw error
      }
    }, 'authorized download bytes')
    if (corporate) {
      const feedback = 'Record the waterline reference point.'
      const outcome = () => check(`[...document.querySelectorAll('.project-trace li')].some(row =>
        row.textContent.includes('Rejected') && row.textContent.includes(${JSON.stringify(feedback)}) &&
        row.textContent.includes(${JSON.stringify(supervisor.email)}))`, 'attributed supervisor decision')
      await click('.evidence-actions button', 'Reject evidence')
      await dialog('Reject evidence')
      await key('Escape', 'Escape', 27)
      await check("!document.querySelector('dialog[open]') && document.activeElement?.textContent === 'Reject evidence'", 'review dialog focus restored')
      await click('.evidence-actions button', 'Reject evidence')
      await dialog('Reject evidence')
      await submit()
      await check("document.querySelector('dialog[open] [role=alert]')?.textContent.includes('Enter feedback')", 'required review feedback')
      await typeField('dialog textarea', feedback)
      await submit()
      await outcome()
      await switchCorporate(first, employee, 'Employee')
      await outcome()
      if (await evaluate("Boolean(document.querySelector('.evidence-actions'))")) throw new Error('Employee has review actions')
      await switchCorporate(project + '/settings', manager, 'Project Manager')
      await click('main button', 'Archive project')
      await dialog('Archive project')
      await submit()
      await text('Archived records are read-only.')
      await switchCorporate(first, supervisor, 'Supervisor')
      await text('Evidence history is read-only')
      await outcome()
      if (await reviewStatus(supervisor, first + '/reviews', 'POST', 'Archived projects are read-only') !== 409) {
        throw new Error('Archived project review write authorization changed')
      }
      await switchCorporate(first, employee, 'Employee')
      await text('Evidence history is read-only')
      await outcome()
      if (await evaluate("[...document.querySelectorAll('main button')].some(node => node.textContent === 'Submit new evidence')")) {
        throw new Error('Archived project offers another evidence submission')
      }
      await click('.evidence-meta a', 'Check tide marks')
      await click('main a', 'Open task activity')
      await check(`location.pathname === ${JSON.stringify(project + '/activity/' + taskPath.split('/').at(-1))}`, 'archived task activity route')
      await click('main a', 'Open associated task')
      await check(`location.pathname === ${JSON.stringify(taskPath)}`, 'return to assigned task')
      await new Promise((resolve) => process.stdout.write('CORPORATE EVIDENCE PASS\n', resolve))
    } else {
      await click('.evidence-actions button', 'Reject evidence')
      await dialog('Reject evidence')
      await submit()
      await check("document.querySelector('dialog[open] [role=alert]')?.textContent.includes('Enter feedback')", 'required reviewer feedback')
      await assign('dialog textarea', 'Include the waterline reference point.')
      await submit()
      await text('Rejected decision recorded.')
      await text('Include the waterline reference point.')
      await switchAccount(first, false)
      await text('Include the waterline reference point.')
      await click('.evidence-section button', 'Submit new evidence')
      await dialog('Submit new evidence')
      await assign('dialog textarea', 'Second reading with a waterline reference.')
      await submit()
      await check(`location.pathname !== ${JSON.stringify(first)} && document.querySelector('.evidence-explanation')?.textContent === 'Second reading with a waterline reference.'`, 'new recorded submission')
      const second = await evaluate('location.pathname')
      if (first === second) throw new Error('Resubmission did not create a fresh identity')
      await switchAccount(project + '/review-queue', true)
      await click('tbody a', 'Second reading with a waterline reference.')
      await click('.evidence-actions button', 'Approve evidence')
      await dialog('Approve evidence')
      await submit()
      await text('Approved decision recorded.')
      await section('Review queue')
      await text('No submissions are awaiting review.')
      await switchAccount(taskPath, false)
      await click('.evidence-section > details > summary', 'Evidence')
      await check("Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes('First tide mark reading.') && row.textContent.includes('Rejected')) && Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes('Second reading with a waterline reference.') && row.textContent.includes('Approved'))", 'both immutable submissions in task register')
      await section('Settings')
      await click('main button', 'Archive project')
      await dialog('Archive project')
      await submit()
      await text('Archived records are read-only.')
      await section('Tasks')
      await click('tbody a', 'Check tide marks')
      await click('.evidence-section > details > summary', 'Evidence')
      await click('tbody a', 'First tide mark reading.')
      await text('Evidence history is read-only')
      await text('Include the waterline reference point.')
      if (await evaluate("Array.from(document.querySelectorAll('main button')).some(button => button.textContent === 'Submit new evidence')")) {
        throw new Error('Archived submission still offers resubmission')
      }
    }
  } else if (fixture.scenario === 'collaboration') {
    if (fixture.width) {
      await command('Emulation.setDeviceMetricsOverride', { width: fixture.width, height: 900, deviceScaleFactor: 1, mobile: false })
    }
    const section = (name) => click('.org-sections a', name)
    const dialog = (name) => until(() => evaluate(`document.querySelector('dialog[open] h2')?.textContent === ${JSON.stringify(name)}`), 'dialog ' + name)
    const submit = () => click('dialog[open] button[type=submit]')
    const input = (name, value) => until(() => evaluate(`(() => {
      const node = document.querySelector(${JSON.stringify('dialog[open] [name=' + name + ']')})
      if (!node || node.matches(':disabled') || !node.getClientRects().length) return false
      const proto = Object.getPrototypeOf(node)
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(node,${JSON.stringify(value)})
      node.dispatchEvent(new Event('input',{bubbles:true}))
      node.dispatchEvent(new Event('change',{bubbles:true}))
      return true
    })()`), 'input ' + name)
    const select = (name, value) => until(() => evaluate(`(() => {
      const node = document.querySelector(${JSON.stringify('dialog[open] select[name=' + name + ']')})
      const option = [...(node?.options ?? [])].find(option => option.value === ${JSON.stringify(value)} || option.textContent.includes(${JSON.stringify(value)}))
      if (!option || node.matches(':disabled') || !node.getClientRects().length) return false
      node.value = option.value
      node.dispatchEvent(new Event('change',{bubbles:true}))
      return true
    })()`), 'selection ' + name)
    const pane = (name) => click('.collab-navigation button', name)
    await visit('/projects')
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await text('No projects are available in this workspace.')
    await click('main a', 'Create project')
    await title('Create project')
    await fill('name', 'Harbor survey')
    await click('main button[type=submit]')
    await title('Harbor survey')
    await section('Members')
    await click('main button', 'Add project member')
    await dialog('Add project member')
    await input('account', fixture.member)
    await submit()
    await until(() => evaluate(`Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes(${JSON.stringify(fixture.member)}))`), 'member register')
    await section('Task templates')
    await text('No templates on this page.')
    await click('main button', 'Create template')
    await dialog('Create template')
    await input('name', 'Survey blueprint')
    await input('main_title', 'Inspect tide gauge')
    await input('main_checklist', 'Check calibration')
    await submit()
    await click('.collab-templates summary', 'Survey blueprint')
    await text('Check calibration')
    await click('.collab-templates button', 'Use template')
    await dialog('Create task from template')
    await select('assignee', fixture.email)
    await submit()
    await until(() => evaluate("document.querySelector('main section h2')?.textContent === 'Inspect tide gauge'"), 'instantiated task')
    await click('.collaboration > details > summary')
    await text('0 of 1 complete')
    await click('.collab-records input[type=checkbox]')
    await text('1 of 1 complete')
    await click('.collab-group button', 'Edit schedule')
    await dialog('Save schedule')
    await input('start', '2030-04-02')
    await input('due', '2030-04-01')
    await submit()
    await until(() => evaluate("document.querySelector('dialog[open] [role=alert]')?.textContent.includes('on or before')"), 'invalid schedule rejected')
    await input('due', '2030-04-09')
    await submit()
    await until(() => evaluate("!document.querySelector('dialog[open]') && document.querySelector('.collaboration')?.textContent.includes('2030-04-02')"), 'saved start date')
    await click('.collab-navigation button', 'Watch task')
    await dialog('Watch task')
    await submit()
    await text('Stop watching')
    await pane('Relationships')
    await click('.collab-group button', 'Create subtask')
    await dialog('Create subtask')
    await input('title', 'Photograph gauge housing')
    await select('assignee', fixture.email)
    await submit()
    await text('Photograph gauge housing')
    await click('.collab-group button', 'Choose prerequisite')
    await click('button[aria-label="Add Photograph gauge housing as a prerequisite"]')
    await dialog('Add prerequisite')
    await submit()
    await text('Waiting on visible prerequisites.')
    const parentPath = await evaluate('location.pathname')
    await click('.collab-group a', 'Photograph gauge housing')
    await until(() => evaluate("document.querySelector('main section h2')?.textContent === 'Photograph gauge housing'"), 'subtask details')
    await click('.collaboration > details > summary')
    await pane('Relationships')
    await click('.collab-group button', 'Choose prerequisite')
    await click('button[aria-label="Add Inspect tide gauge as a prerequisite"]')
    await dialog('Add prerequisite')
    await submit()
    await until(() => evaluate("document.querySelector('dialog[open] [role=alert]')?.textContent.includes('cycle')"), 'server rejected dependency cycle')
    await click('dialog[open] button[aria-label="Close dialog"]')
    await command('Page.getNavigationHistory', {}).then(({ currentIndex, entries }) => command('Page.navigateToHistoryEntry', { entryId: entries[currentIndex - 1].id }))
    await until(() => evaluate(`location.pathname === ${JSON.stringify(parentPath)} && document.querySelector('main section h2')?.textContent === 'Inspect tide gauge'`), 'return to parent task')
    await click('.collaboration > details > summary')
    await pane('Relationships')
    await click('.collab-group button', 'Add collaborator')
    await dialog('Add collaborator')
    await select('member', fixture.member)
    await submit()
    await until(() => evaluate("Array.from(document.querySelectorAll('.collab-group button')).some(button => button.textContent === 'Remove collaborator')"), 'recorded collaborator')
    await pane('Discussion')
    await click('.collab-group button', 'Write comment')
    await dialog('Post comment')
    await input('body', 'Calibration checked against the field record.')
    await click(`dialog[open] input[name=mention][value="${fixture.member}"]`)
    await submit()
    await text('Calibration checked against the field record.')
    await until(() => evaluate("Boolean(document.querySelector('.collab-discussion .org-meta')?.textContent.startsWith('Mentions '))"), 'recorded mention')
    await click('.collab-discussion button', 'Edit comment')
    await dialog('Edit comment')
    await input('body', 'Calibration and reading confirmed.')
    await submit()
    await text('Calibration and reading confirmed.')
    const mobile = await evaluate("Boolean(document.querySelector('.mobile-navigation summary')?.getClientRects().length)")
    if (mobile) await click('.mobile-navigation:not([open]) summary')
    await click(mobile ? '.mobile-navigation[open] nav button' : '.rail-nav button', 'Projects')
    await title('Projects')
    await click('tbody a', 'Harbor survey')
    await section('Settings')
    await click('main button', 'Archive project')
    await dialog('Archive project')
    await submit()
    await text('Archived records are read-only.')
    await section('Tasks')
    await click('tbody a', 'Inspect tide gauge')
    await click('.collaboration > details > summary')
    await text('Collaboration records are read-only.')
    await until(() => evaluate("document.querySelector('.collab-records input[type=checkbox]')?.disabled"), 'archived checklist is read-only')
  } else if (fixture.scenario === 'work' || fixture.scenario === 'overview') {
    const overview = fixture.scenario === 'overview'
    if (fixture.width) {
      await command('Emulation.setDeviceMetricsOverride', { width: fixture.width, height: 900, deviceScaleFactor: 1, mobile: false })
    }
    const select = async (name, value) => until(() => evaluate(`(() => {
      const node = document.querySelector(${JSON.stringify('select[name=' + name + ']')})
      const option = [...(node?.options ?? [])].find(item => item.value && (item.value === ${JSON.stringify(value)} || item.textContent.includes(${JSON.stringify(value)})))
      if (!option || node.matches(':disabled') || !node.getClientRects().length) return false
      node.value = option.value
      node.dispatchEvent(new Event('change', { bubbles: true }))
      return true
    })()`), 'enabled selector ' + name)
    const dialog = (title) => until(() => evaluate(`document.querySelector('dialog[open] h2')?.textContent === ${JSON.stringify(title)}`), 'dialog ' + title)
    const section = (name) => click('.org-sections a', name)
    const submit = () => click('dialog[open] button[type=submit]')
    await visit('/projects')
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await text('No projects are available in this workspace.')
    if (overview) {
      const press = async (key, virtualKey) => {
        await command('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: virtualKey,
          ...(key === 'Enter' ? { text: '\r' } : {}) })
        await command('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: virtualKey })
      }
      await evaluate("document.querySelector('.skip-link').focus()")
      await press('Enter', 13)
      await until(() => evaluate("document.activeElement.id === 'main-content' && !location.hash"), 'skip link focuses main content')
      for (const selector of ['.mobile-navigation', '.account-menu']) {
        const disclosure = JSON.stringify(selector)
        const summary = JSON.stringify(selector + ' summary')
        if (!await evaluate(`document.querySelector(${summary})?.getClientRects().length`)) continue
        await evaluate(`document.querySelector(${summary}).focus()`)
        await press('Enter', 13)
        await until(() => evaluate(`document.querySelector(${disclosure}).open`), 'keyboard disclosure opens')
        await press('Tab', 9)
        await press('Escape', 27)
        await until(() => evaluate(`!document.querySelector(${disclosure}).open &&
          document.activeElement === document.querySelector(${summary})`), 'Escape closes disclosure and restores focus')
      }
    }

    await click('main a', 'Create project')
    await title('Create project')
    await fill('name', 'Flood response drill')
    await click('main button[type=submit]')
    await title('Flood response drill')
    if (overview) {
      await text('Project Leader')
      await text('No tasks match this view.')
      await click('.briefing-disclosure summary', 'Oldest pending reviews')
      await text('No submissions are awaiting review.')
    }
    await section('Milestones')
    await text('No milestones have been created.')
    await click('main button', 'Create milestone')
    await dialog('Create milestone')
    await fill('name', 'Site readiness')
    await submit()
    await until(() => evaluate("document.querySelector('main section h2')?.textContent === 'Site readiness'"), 'created milestone')
    await section('Tasks')
    await text('No tasks are available.')
    await click('main button', 'Create task')
    await dialog('Create task')
    await fill('title', 'Inspect temporary barrier')
    await select('assignee', fixture.email)
    await select('milestone', 'Site readiness')
    await submit()
    await until(() => evaluate("document.querySelector('main section h2')?.textContent === 'Inspect temporary barrier'"), 'created task')
    await text('Task created')
    await click('main button', 'Edit task')
    await dialog('Save task')
    await select('priority', 'high')
    await submit()
    await until(() => evaluate("Array.from(document.querySelectorAll('main dl > div')).some(row => row.querySelector('dt')?.textContent === 'Priority' && row.querySelector('dd')?.textContent === 'High')"), 'saved task priority')
    await text('Task details changed')
    await section('Milestones')
    await click('tbody a', 'Site readiness')
    await click('main button', 'Edit milestone')
    await dialog('Save milestone')
    await select('status', 'completed')
    await submit()
    await until(() => evaluate("document.querySelector('dialog[open] [role=alert]')?.textContent.includes('remaining tasks')"), 'incomplete tasks prevent milestone completion')
    await click('dialog[open] button[aria-label="Close dialog"]')
    await click('dialog[open] button', 'Discard changes')
    await until(() => evaluate("!document.querySelector('dialog[open]')"), 'discarded milestone edit')
    await section('Tasks')
    await text('Inspect temporary barrier')
    await click('main button', 'Board')
    await click('.work-lane li button', 'Change status')
    await dialog('Change status')
    await select('status', 'in_progress')
    await submit()
    await until(() => evaluate("[...document.querySelectorAll('.work-lane')].some(lane => lane.querySelector('h3').textContent.startsWith('In progress') && lane.querySelector('li a')?.textContent === 'Inspect temporary barrier')"), 'task moved after server confirmation')
    await click('.work-lane li a', 'Inspect temporary barrier')
    await text('Status changed')
    if (overview) {
      await click('main a', 'Open task activity')
      await text('Status changed')
      await click('main a', 'Open associated task')
      await text('Status changed')
      await section('Overview')
      await click('.briefing-disclosure summary', 'Active milestones')
      await click('.briefing-records a', 'Site readiness')
      await text('Archive milestone')
      await section('Overview')
      await click('.briefing-records a', 'Inspect temporary barrier')
      await text('Status changed')
    }
    await section('Milestones')
    await click('tbody a', 'Site readiness')
    await click('main button', 'Archive milestone')
    await dialog('Archive milestone')
    await submit()
    await until(() => evaluate("Array.from(document.querySelectorAll('main section p')).some(node => node.textContent === 'Planned · Archived')"), 'milestone archived')
    await section('Tasks')
    await until(() => evaluate("Array.from(document.querySelectorAll('tbody tr')).some(row => row.textContent.includes('Inspect temporary barrier') && row.textContent.includes('Site readiness'))"), 'archived milestone retains associated task')
    const mobile = await evaluate("Boolean(document.querySelector('.mobile-navigation summary')?.getClientRects().length)")
    if (mobile) await click('.mobile-navigation:not([open]) summary')
    await click(mobile ? '.mobile-navigation[open] nav button' : '.rail-nav button', 'Projects')
    await title('Projects')
    await click('tbody a', 'Flood response drill')
    await section('Settings')
    await click('main button', 'Archive project')
    await dialog('Archive project')
    await submit()
    await text('Archived records are read-only.')
    await section('Tasks')
    await text('Inspect temporary barrier')
    if (await evaluate("Array.from(document.querySelectorAll('main button')).some(button => button.textContent === 'Create task')")) {
      throw new Error('Archived project still offers task creation')
    }
    if (overview) {
      await section('Activity')
      await click('.briefing-records a', 'Inspect temporary barrier')
      await text('Status changed')
      await text('Archived records are read-only.')
      const path = (await evaluate('location.pathname')).replace(/[^/]+$/, '00000000-0000-4000-8000-000000000000')
      await visit(path)
      await title('Sign in to BuildTrace')
      await login(fixture.password)
      await text('Could not load records')
      if (await evaluate("Boolean(document.querySelector('.project-trace li, .project-trace a'))")) {
        throw new Error('Unavailable task exposed historical records or a resource link')
      }
    }
  } else if (fixture.scenario === 'projects') {
    const ready = (selector, checkpoint) => until(() => evaluate(`[...document.querySelectorAll(${JSON.stringify(selector)})].some(node =>
      !node.matches(':disabled') && node.getClientRects().length > 0)`), checkpoint)
    const memberRow = 'tbody tr'
    const memberId = JSON.stringify(fixture.member)
    const rowForMember = `[...document.querySelectorAll('${memberRow}')].find(row =>
      [...row.querySelectorAll('.project-kind')].some(cell => cell.textContent === ${memberId}))`
    const memberControl = (selector, label) => `(() => {
      const node = Array.from((${rowForMember})?.querySelectorAll(${JSON.stringify(selector)}) ?? [])
        .find(control => !${JSON.stringify(label ?? '')} || control.textContent.trim() === ${JSON.stringify(label ?? '')})
      if (!node || node.matches(':disabled') || !node.getClientRects().length) return false
      node.click()
      return true
    })()`
    await visit('/projects')
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await title('Projects')
    await text('No projects are available in this workspace.')
    await click('a[href="/projects/new"]')
    await title('Create project')
    await ready('main input[name=name]', 'independent project form')
    await fill('name', 'Dispatch readiness trial')
    await evaluate(`(() => {
      const select = document.querySelector('select[name=type]')
      select.value = 'corporate'
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })()`)
    await click('main button[type=submit]')
    await title('Dispatch readiness trial')
    await text('Project Manager')
    await click('.org-sections a[href$="/members"]')
    await click('main button', 'Add project member')
    await ready('dialog[open] input[name=account]', 'add member form')
    await fill('account', fixture.member)
    await click('dialog button[type=submit]')
    await until(() => evaluate(memberControl('summary')), 'manage the newly added member')
    await until(() => evaluate(memberControl('button', 'Transfer leadership')), 'transfer leadership for the newly added member')
    await until(() => evaluate("document.querySelector('dialog[open] h2')?.textContent === 'Transfer project leadership'"), 'leadership confirmation')
    await click('dialog button[type=submit]')
    await until(() => evaluate(`[...document.querySelectorAll('tbody tr')].some(row =>
      row.textContent.includes(${JSON.stringify(fixture.member)}) && row.textContent.includes('Project Manager'))`), 'successor leadership')
    await click('.org-sections a[href$="/history"]')
    await until(() => evaluate("document.querySelectorAll('.project-trace li').length === 4"), 'four separate role episodes')
    await click('.org-sections a[href$="/settings"]')
    await text('Project settings are read-only for your current access.')
    const mobile = await evaluate("Boolean(document.querySelector('.mobile-navigation summary')?.getClientRects().length)")
    if (mobile) await click('.mobile-navigation:not([open]) summary')
    await click(mobile ? '.mobile-navigation[open] nav button' : '.rail-nav button', 'Workspaces')
    await title('Workspaces')
    await text('You have no organization memberships.')
    await click('a[href="/organizations/new"]')
    await ready('main input[name=name]', 'organization creation form')
    await fill('name', 'Field Research Office')
    await click('main button[type=submit]')
    await title('Field Research Office')
    await click('main a', 'View authorized projects')
    await text('No projects are available in this workspace.')
    await click('main a', 'Create project')
    await ready('main input[name=name]', 'organization project form')
    await until(() => evaluate("Boolean(document.querySelector('select[name=ownership]')?.value)"), 'linked ownership selected')
    await fill('name', 'Water monitoring protocol')
    await click('main button[type=submit]')
    await title('Water monitoring protocol')
    await text('Project Leader')
    await text('Field Research Office')
    await click('.org-sections a[href$="/settings"]')
    await click('main button', 'Archive project')
    await until(() => evaluate("document.querySelector('dialog[open] h2')?.textContent === 'Archive project'"), 'archive confirmation')
    await click('dialog button[type=submit]')
    await text('Archived records are read-only.')
    await text('Project settings are read-only for your current access.')
  } else if (fixture.scenario === 'organizations') {
    await visit('/organizations')
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await title('Workspaces')
    await text('You have no organization memberships.')
    await click('a[href="/organizations/new"]')
    await fill('name', 'Civic Research Office')
    await click('button[type=submit]')
    await title('Civic Research Office')
    await text('Organization Owner')
    await click('.org-sections a[href$="/departments"]')
    await text('No departments yet.')
    await click('main button', 'Create department')
    await until(() => evaluate("Boolean(document.querySelector('dialog[open]'))"))
    await fill('name', 'Field Research')
    await click('dialog button[type=submit]')
    await text('Field Research')
    await click('.org-sections a[href$="/teams"]')
    await text('No teams yet.')
    await click('main button', 'Create team')
    await until(() => evaluate("Boolean(document.querySelector('dialog[open]'))"))
    await fill('name', 'Survey Operations')
    await click('dialog button[type=submit]')
    await text('Survey Operations')
    await click('.org-sections a[href$="/members"]')
    await until(() => evaluate("Array.from(document.querySelectorAll('table tbody tr')).some(row => row.textContent.includes('Organization Owner'))"), 'owner in the members register')
    await click('.org-sections a[href$="/invitations"]')
    await click('main button', 'Issue or replace invitation')
    await until(() => evaluate("Boolean(document.querySelector('dialog[open]'))"))
    await fill('email', 'phase63-invitee@example.com')
    await click('dialog button[type=submit]')
    await text('Invitation delivery is unavailable.')
    await click('dialog button[aria-label="Close dialog"]')
    await text('Discard your unsaved changes?')
    await click('dialog button', 'Discard changes')
    const organizationPath = await evaluate("location.pathname.split('/').slice(0,3).join('/')")
    await click('.org-sections a[href$="/settings"]')
    await click('main button', 'Archive organization')
    await until(() => evaluate("Boolean(document.querySelector('dialog[open]'))"))
    await click('dialog button[type=submit]')
    await text('This organization is archived.')
    await evaluate("const select = document.querySelector('.rail select'); select.value = 'independent'; select.dispatchEvent(new Event('change', {bubbles:true}))")
    await title('Independent workspace')
    await until(() => evaluate(`[...document.querySelector('.rail select').options].some(option => option.value === ${JSON.stringify(organizationPath.split('/').at(-1))})`))
    await evaluate(`document.querySelector('.rail select').value = ${JSON.stringify(organizationPath.split('/').at(-1))}; document.querySelector('.rail select').dispatchEvent(new Event('change', {bubbles:true}))`)
    await title('Civic Research Office')
    await text('This organization is archived.')
    await evaluate("const link = document.createElement('a'); link.href = '/organizations/00000000-0000-0000-0000-000000000000/overview'; document.body.append(link); link.click()")
    await title('Sign in to BuildTrace')
    await login(fixture.password)
    await title('Organization unavailable')
  } else {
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
  }
  await new Promise((resolve) => process.stdout.write('LIVE BROWSER PASS\n', resolve))
} catch (error) {
  // Emit only driver-generated diagnostic text. Evaluated expressions can contain fixture credentials.
  const message = error instanceof Error ? error.message : 'Unexpected browser failure'
  if (fixture.scenario === 'notifications' && socket?.readyState === WebSocket.OPEN) {
    const diagnostic = await deadline(new Promise((resolve) => {
      const diagnosticId = 999999
      socket.addEventListener('message', function diagnosticListener({ data }) {
        const result = JSON.parse(data)
        if (result.id !== diagnosticId) return
        socket.removeEventListener('message', diagnosticListener)
        resolve(result.result?.result?.value)
      })
      socket.send(JSON.stringify({ id: diagnosticId, method: 'Runtime.evaluate', params: {
        expression: `JSON.stringify({ centre: !!document.querySelector('.notification-centre'),
          rows: document.querySelectorAll('.notification-register li').length,
          accessDenied: document.body.textContent.includes('no longer have access'),
          loadError: !!document.querySelector('main [role=alert]'),
          taskPath: location.pathname.includes('/tasks/'),
          retry: document.body.textContent.includes('Try again') })`,
        returnByValue: true,
      } }))
    }), 'notification diagnostics', 1000).catch(() => undefined)
    if (diagnostic) process.stderr.write(diagnostic + '\n')
  }
  await new Promise((resolve) => process.stderr.write(`${message}\n`, resolve))
  process.exitCode = 1
} finally {
  socket?.close()
  chrome.kill()
  clearTimeout(watchdog)
}
// A DevTools socket undergoing its closing handshake must not keep the smoke process alive.
process.exit(process.exitCode ?? 0)

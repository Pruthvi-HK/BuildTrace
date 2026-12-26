import { spawn } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

async function until(check, checkpoint = 'browser startup') {
  for (let i = 0; i < 80; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch { /* The browser or page may still be starting. */ }
    await delay(75)
  }
  throw new Error(`Timed out waiting for ${checkpoint}`)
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
    await until(() => evaluate(`location.pathname === ${JSON.stringify(path)} && Boolean(document.querySelector('h1'))`), 'page navigation')
  }
  const title = (value) => until(() => evaluate(`document.querySelector('h1')?.textContent === ${JSON.stringify(value)}`), 'expected page heading')
  const text = (value) => until(() => evaluate(`document.querySelector('main')?.textContent.includes(${JSON.stringify(value)})`), 'expected page content')
  async function click(selector, label) {
    const find = label === undefined
      ? `document.querySelector(${JSON.stringify(selector)})`
      : `[...document.querySelectorAll(${JSON.stringify(selector)})].find(node => node.textContent.trim() === ${JSON.stringify(label)})`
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
  async function login(password) {
    await fill('email', fixture.email)
    await fill('password', password)
    await click('button[type=submit]')
  }

  if (fixture.scenario === 'work') {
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
    await click('main a', 'Create project')
    await title('Create project')
    await fill('name', 'Flood response drill')
    await click('main button[type=submit]')
    await title('Flood response drill')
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
  console.log('LIVE BROWSER PASS')
} finally {
  socket?.close()
  chrome.kill()
}

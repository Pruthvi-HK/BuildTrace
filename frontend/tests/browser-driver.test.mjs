import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'

const driver = readFileSync(new URL('./live-account-smoke.mjs', import.meta.url), 'utf8')

test('DevTools deadline rejects an unanswered request and cancels its timer on success', async () => {
  const start = driver.indexOf('function deadline(')
  const end = driver.indexOf('async function until(', start)
  let cancelled = 0
  const deadline = runInNewContext(driver.slice(start, end) + '\ndeadline', {
    setTimeout,
    clearTimeout(timer) { cancelled++; clearTimeout(timer) },
  })
  assert.equal(await deadline(Promise.resolve('response'), 'DevTools', 1000), 'response')
  await assert.rejects(deadline(new Promise(() => {}), 'DevTools checkpoint', 0), /Timed out during DevTools checkpoint/)
  assert.equal(cancelled, 2)
})

test('browser driver terminates with the recorded status after closing its resources', () => {
  const cleanup = driver.slice(driver.lastIndexOf('} finally {') + '} finally {'.length)
  for (const exitCode of [undefined, 1]) {
    const observed = []
    runInNewContext(cleanup.replace(/^}/m, ''), {
      socket: { close: () => observed.push('socket') },
      chrome: { kill: () => observed.push('chrome') },
      watchdog: 1,
      clearTimeout: () => observed.push('watchdog'),
      process: { exitCode, exit: (code) => observed.push(code) },
    })
    assert.deepEqual(observed, ['socket', 'chrome', 'watchdog', exitCode ?? 0])
  }
})

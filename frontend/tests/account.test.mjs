import assert from 'node:assert/strict'
import test from 'node:test'
import { createApiClient } from '../src/api/client.ts'
import { accountApi, accountMessage } from '../src/account/api.ts'
import { createSession } from '../src/account/session.ts'
import { afterLogin, requiresSession, resolveRoute } from '../src/account/routes.ts'

const identity = { id: 'synthetic', email: 'member@example.test', created_at: '2026-12-01' }
const bearer = () => Response.json({ token_type: 'bearer', access_token: 'fixture' })

test('OAuth sign-in publishes the account only after authenticated identity verification', async () => {
  const snapshots = []
  const session = createSession((state) => snapshots.push(state), async (path, request) => {
    if (path.endsWith('/login')) {
      assert.deepEqual([...request.body], [['username', identity.email], ['password', 'fixture-password']])
      assert.equal(request.headers.has('Authorization'), false)
      return bearer()
    }
    assert.equal(path, '/api/v1/auth/me')
    assert.equal(request.headers.get('Authorization'), 'Bearer fixture')
    assert.deepEqual(snapshots.map((state) => state.state), ['authenticating'])
    return Response.json(identity)
  })
  assert.equal(await session.login(identity.email, 'fixture-password'), true)
  assert.equal(snapshots.at(-1).account.email, identity.email)
  session.logout()
  assert.deepEqual(snapshots.at(-1), { state: 'signed-out' })
})

test('logout and caller cancellation fence a deferred sign-in', async () => {
  for (const reason of ['logout', 'route']) {
    const snapshots = []
    const caller = new AbortController()
    let deliver
    const session = createSession((state) => snapshots.push(state), () => new Promise((resolve) => { deliver = resolve }))
    const pending = session.login(identity.email, 'fixture-password', caller.signal)
    if (reason === 'logout') session.logout()
    else caller.abort()
    deliver(bearer())
    if (reason === 'logout') assert.equal(await pending, false)
    else await assert.rejects(pending, { name: 'AbortError' })
    assert.deepEqual(snapshots.map((state) => state.state), ['authenticating', 'signed-out'])
  }
})

test('credential reauthentication failure preserves session, protected denial ends it', async () => {
  const snapshots = []
  const session = createSession((state) => snapshots.push(state), async (path) => {
    if (path.endsWith('/login')) return bearer()
    if (path.endsWith('/me')) return Response.json(identity)
    if (path.endsWith('/password')) return Response.json({ detail: { code: 'current_password_invalid' } }, { status: 401 })
    return new Response(null, { status: 401 })
  })
  await session.login(identity.email, 'fixture-password')
  await assert.rejects(session.api.changePassword('wrong', 'replacement'), (error) => {
    assert.equal(accountMessage(error), 'Check your current password and try again.')
    return true
  })
  assert.equal(snapshots.at(-1).state, 'authenticated')
  await assert.rejects(session.api.lifecycle('deactivation', 'fixture-password'))
  assert.deepEqual(snapshots.at(-1), { state: 'expired' })
})

test('purpose-specific account calls use JSON and public operations omit bearer credentials', async () => {
  const sent = []
  const client = createApiClient({ request: async (path, request) => {
    sent.push([path, JSON.parse(request.body), request.headers.get('Authorization')])
    const status = path.endsWith('/register') ? 201 : /requests|anonymization/.test(path) ? 202 : 204
    return status === 204 ? new Response(null, { status }) : Response.json({}, { status })
  } })
  client.setToken('fixture')
  const api = accountApi(client)
  await api.register(identity.email, 'password')
  for (const purpose of ['claim', 'recovery', 'reactivation']) {
    await api.request(purpose, identity.email)
    await api.redeem(purpose, 'code', 'new-password')
  }
  await api.requestEmail(identity.email, 'password')
  await api.confirmEmail(identity.email, 'code')
  await api.lifecycle('anonymization', 'password')
  assert.deepEqual(sent.map(([path]) => path), [
    '/api/v1/auth/register', '/api/v1/auth/email-claim-requests', '/api/v1/auth/email-claims',
    '/api/v1/auth/recovery-requests', '/api/v1/auth/recovery-redemptions', '/api/v1/auth/reactivation-requests',
    '/api/v1/auth/reactivations', '/api/v1/auth/email-change-requests', '/api/v1/auth/email-change-confirmations',
    '/api/v1/account/anonymization',
  ])
  assert.ok(sent.slice(0, 7).every((entry) => entry[2] === null))
  assert.deepEqual(sent.at(-1)[1], { current_password: 'password', confirmation: true })
})

test('routing protects account actions and rejects untrusted continuations', () => {
  assert.equal(requiresSession(resolveRoute('/anonymize')), true)
  assert.equal(requiresSession(resolveRoute('/reset-password')), false)
  for (const path of ['//external.test', 'https://external.test', '/account?next=//external.test']) {
    assert.equal(resolveRoute(path), undefined)
    assert.equal(afterLogin(resolveRoute(path)), '/account')
  }
})

test('redemption never reflects an untrusted error response', async () => {
  const api = accountApi(createApiClient({ request: async () =>
    Response.json({ detail: { code: 'account_token_invalid', token: 'sensitive' } }, { status: 400 }),
  }))
  await assert.rejects(api.redeem('recovery', 'fixture-code', 'replacement'), (error) => {
    assert.equal(accountMessage(error), 'This code could not be used. Request a new code.')
    assert.doesNotMatch(String(error), /sensitive/)
    return true
  })
})

test('failed or superseded identity lookup cannot retain credentials or publish the old account', async () => {
  const snapshots = []
  const headers = []
  let deferIdentity
  let lookup = 0
  const session = createSession((state) => snapshots.push(state), async (path, request) => {
    if (path.endsWith('/login')) return bearer()
    headers.push(request.headers.get('Authorization'))
    if (++lookup === 1) return new Response(null, { status: 503 })
    if (lookup === 3) return new Promise((resolve) => { deferIdentity = resolve })
    return Response.json(identity)
  })
  await assert.rejects(session.login(identity.email, 'fixture-password'))
  await session.api.me()
  assert.equal(headers.at(-1), null)
  const oldLogin = session.login(identity.email, 'fixture-password')
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(typeof deferIdentity, 'function')
  assert.equal(await session.login(identity.email, 'fixture-password'), true)
  deferIdentity(Response.json({ ...identity, email: 'old@example.test' }))
  assert.equal(await oldLogin, false)
  assert.equal(snapshots.at(-1).account.email, identity.email)
})

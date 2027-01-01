import { test } from 'node:test'
import assert from 'node:assert/strict'
import { decodeCapabilities } from '../src/api/capabilities.ts'

const bits = { account_delivery: false, evidence: false, notifications: false, github: false }

test('deployment capabilities expose only recognized server flags', () => {
  const response = { profile: 'demonstration', ...bits, internal: 'ignored' }
  assert.deepEqual(decodeCapabilities(response), { profile: 'demonstration', ...bits })
  assert.equal(decodeCapabilities({ ...response, profile: 'production' }).profile, 'production')
})

test('deployment capability contract rejects malformed or incomplete input', () => {
  for (const input of [null, {}, { ...bits, profile: 'demo' }, { ...bits, profile: 'demonstration', evidence: 'false' }]) {
    assert.throws(() => decodeCapabilities(input), TypeError)
  }
})

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { Networks } from '@stellar/stellar-sdk'
import { accountSalt, predictAddress, validateKey } from './address.mjs'

const [factory, ...vectors] = readFileSync(
  new URL('../../contracts/factory/src/address_vectors.txt', import.meta.url),
  'utf8'
)
  .trim()
  .split(/\r?\n/)
  .map((line) => line.split(' '))

test('the helper gives the addresses the contract is tested against', () => {
  assert.equal(vectors.length, 100)
  for (const [key, salt, address] of vectors) {
    const input = {
      factory: factory[0],
      publicKey: Buffer.from(key, 'hex'),
      salt: Buffer.from(salt, 'hex'),
      networkPassphrase: Networks.TESTNET,
    }
    assert.equal(predictAddress(input), address)
  }
})

test('the salt never changes', () => {
  assert.equal(accountSalt(0).toString('hex'), 'cea04a74c58e75ea0a9a2eb94a34f17631a9258bdae97a31a897a2c078540cf0')
  assert.equal(accountSalt(1).toString('hex'), 'a076c14f2cf071bbdc16486377e2c4f7cf1019c6d4e28dfcd4f3ffdf7116c058')
})

test('a key off the curve is refused', () => {
  const key = Buffer.from(vectors[0][0], 'hex')
  validateKey(key)
  key[64] ^= 1
  assert.throws(() => validateKey(key), /curve/)
  assert.throws(() => validateKey(key.subarray(1)), /uncompressed/)
})

// Writes the addresses the factory's tests compare against: 100 random passkeys.
import { createECDH, randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { Networks, StrKey } from '@stellar/stellar-sdk'
import { accountSalt, predictAddress } from './address.mjs'

const factory = StrKey.encodeContract(randomBytes(32))
const lines = [factory]
for (let i = 0; i < 100; i++) {
  const publicKey = createECDH('prime256v1').generateKeys()
  const salt = i < 50 ? accountSalt(i) : randomBytes(32)
  const address = predictAddress({ factory, publicKey, salt, networkPassphrase: Networks.TESTNET })
  lines.push([publicKey.toString('hex'), salt.toString('hex'), address].join(' '))
}
writeFileSync(
  new URL('../../contracts/factory/src/address_vectors.txt', import.meta.url),
  `${lines.join('\n')}\n`
)

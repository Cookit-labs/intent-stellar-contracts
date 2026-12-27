import { ECDH, createHash } from 'node:crypto'
import { Address, StrKey, xdr } from '@stellar/stellar-sdk'

const sha256 = (...parts) => {
  const hash = createHash('sha256')
  for (const part of parts) hash.update(part)
  return hash.digest()
}

/**
 * The salt for a user's nth account. This must never change: every address
 * depends on it, including ones that hold money and are not deployed yet.
 */
export function accountSalt(index = 0) {
  const number = Buffer.alloc(4)
  number.writeUInt32BE(index)
  return sha256('intent.smart-account.v1', number)
}

/** Throws unless `key` is an uncompressed point on the P-256 curve. */
export function validateKey(key) {
  if (key.length !== 65 || key[0] !== 0x04) throw new Error('not an uncompressed P-256 key')
  try {
    ECDH.convertKey(key, 'prime256v1')
  } catch {
    throw new Error('not a point on the P-256 curve')
  }
}

/** The address the factory's `predict_address` returns, without asking the network. */
export function predictAddress({ factory, publicKey, salt, networkPassphrase }) {
  validateKey(publicKey)
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: sha256(networkPassphrase),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({
          address: new Address(factory).toScAddress(),
          salt: sha256(publicKey, salt),
        })
      ),
    })
  )
  return StrKey.encodeContract(sha256(preimage.toXdr()))
}

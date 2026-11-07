import { sha256 as nobleSha256, sha384 as nobleSha384, sha512 as nobleSha512 } from '@noble/hashes/sha2.js'
import { base64, stringToBytes } from '@owf/identity-common'
import { CryptoError } from './crypto-error'

export type HashInput = string | ArrayBuffer | Uint8Array

const toBytes = (data: HashInput): Uint8Array => {
  if (typeof data === 'string') {
    return stringToBytes(data)
  }
  // A Uint8Array is hashed over its own bytes: for a subarray or a Node.js Buffer, data.buffer is larger than the view.
  if (data instanceof Uint8Array) {
    return data
  }
  return new Uint8Array(data)
}

export const sha256 = (text: HashInput): Uint8Array => {
  return nobleSha256(toBytes(text))
}

export const sha384 = (text: HashInput): Uint8Array => {
  return nobleSha384(toBytes(text))
}

export const sha512 = (text: HashInput): Uint8Array => {
  return nobleSha512(toBytes(text))
}

type HasherAlgorithm = 'sha256' | 'sha384' | 'sha512' | (string & {})

const toCryptoAlg = (hashAlg: HasherAlgorithm): string =>
  // To cover sha-256, sha256, SHA-256, SHA256
  hashAlg.replace('-', '').toLowerCase()

export const hasher = (data: HashInput, algorithm: HasherAlgorithm = 'sha256'): Uint8Array => {
  const alg = toCryptoAlg(algorithm)

  switch (alg) {
    case 'sha256':
      return sha256(data)
    case 'sha384':
      return sha384(data)
    case 'sha512':
      return sha512(data)
    default:
      throw new CryptoError(`Unsupported algorithm: ${algorithm}`, {
        code: 'unsupported',
      })
  }
}

export type IntegrityAlgorithm = 'sha256' | 'sha384' | 'sha512'

/**
 * Compute a W3C Subresource Integrity (SRI) string for the given data.
 *
 * @see https://www.w3.org/TR/SRI/
 *
 * @example
 * ```typescript
 * import { integrity } from '@owf/crypto'
 *
 * const sri = integrity('hello world')
 * // => "sha256-uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek="
 * ```
 */
export const integrity = (data: HashInput, algorithm: IntegrityAlgorithm = 'sha256'): string => {
  const hash = hasher(data, algorithm)
  return `${algorithm}-${base64.encode(hash)}`
}

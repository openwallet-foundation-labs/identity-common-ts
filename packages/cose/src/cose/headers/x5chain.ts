import { compareBytes, errorMessageValue } from '@owf/identity-common'
import type { AnyTypedMap } from '../../utils/typed-map.js'
import { CoseError } from '../error.js'
import { type DigestAlgorithm, HashAlgorithm, RegisteredCwtHeaderClaimKey } from './defaults.js'
import type { ProtectedHeaders } from './protected-headers.js'
import type { UnprotectedHeaders } from './unprotected-headers.js'

const x5tPath = ['protectedHeaders', RegisteredCwtHeaderClaimKey.X5T]

export type X5ChainContext = {
  digest: (input: { digestAlgorithm: DigestAlgorithm; bytes: Uint8Array }) => Promise<Uint8Array> | Uint8Array
}

/**
 * The `x5chain` of a COSE structure, provided its end-entity certificate is integrity protected, as
 * RFC 9360 requires: read from the protected header, or else from the unprotected header when a
 * protected `x5t` matches its leaf. The unprotected header is not covered by the signature, so
 * without that binding the certificate could be replaced by another one for the same key.
 *
 * Only a SHA-256 `x5t` is supported.
 *
 * @returns the chain, leaf first, or `undefined` when neither header has an `x5chain`.
 * @throws CoseError at `['protectedHeaders', 34]` if the `x5chain` is in the unprotected header but no protected
 *   `x5t` binds its leaf: `missing_value` without an `x5t`, `invalid_type` for one that is not a COSE_CertHash,
 *   `unsupported` for another hash algorithm than SHA-256, and `invalid_value` for one that does not match
 *   the leaf.
 */
export async function getIntegrityProtectedX5Chain(
  {
    protectedHeaders,
    unprotectedHeaders,
  }: { protectedHeaders: ProtectedHeaders<AnyTypedMap>; unprotectedHeaders: UnprotectedHeaders<AnyTypedMap> },
  ctx: X5ChainContext
): Promise<Array<Uint8Array> | undefined> {
  const protectedX5Chain = normalizeX5Chain(protectedHeaders.headers.get(RegisteredCwtHeaderClaimKey.X5Chain))
  if (protectedX5Chain) return protectedX5Chain

  const x5chain = normalizeX5Chain(unprotectedHeaders.headers.get(RegisteredCwtHeaderClaimKey.X5Chain))
  if (!x5chain) return undefined

  if (!(await verifyX5t({ protectedHeaders }, x5chain[0], ctx))) {
    throw new CoseError('The x5chain is in the unprotected header, but the protected header has no x5t that binds it', {
      code: 'missing_value',
      path: x5tPath,
      context: { expected: 'COSE_CertHash' },
    })
  }

  return x5chain
}

/**
 * Checks the protected `x5t` of a COSE structure, if present, against the end-entity certificate of
 * its `x5chain` (RFC 9360). Only a SHA-256 `x5t` is supported.
 *
 * @returns whether the protected header has an `x5t`.
 * @throws CoseError at `['protectedHeaders', 34]` if the `x5t` is malformed (`invalid_type`), not SHA-256
 *   (`unsupported`), or doesn't match `leaf` (`invalid_value`).
 */
export async function verifyX5t(
  { protectedHeaders }: { protectedHeaders: ProtectedHeaders<AnyTypedMap> },
  leaf: Uint8Array,
  ctx: X5ChainContext
): Promise<boolean> {
  const x5t = protectedHeaders.headers.get(RegisteredCwtHeaderClaimKey.X5T)
  if (x5t === undefined) return false
  if (!Array.isArray(x5t) || x5t.length !== 2 || !(x5t[1] instanceof Uint8Array)) {
    throw new CoseError('The x5t of the protected header is not a valid COSE_CertHash', {
      code: 'invalid_type',
      path: x5tPath,
      context: { expected: 'COSE_CertHash' },
    })
  }

  const [hashAlgorithm, expectedHash] = x5t as [unknown, Uint8Array]
  if (hashAlgorithm !== HashAlgorithm.SHA256) {
    throw new CoseError(
      `The x5t of the protected header uses hash algorithm '${errorMessageValue(String(hashAlgorithm))}', only SHA-256 (-16) is supported`,
      { code: 'unsupported', path: x5tPath }
    )
  }

  const leafHash = await ctx.digest({ digestAlgorithm: 'SHA-256', bytes: leaf })
  if (!compareBytes(leafHash, expectedHash)) {
    throw new CoseError('The x5t of the protected header does not match the leaf of the x5chain', {
      code: 'invalid_value',
      path: x5tPath,
    })
  }

  return true
}

/** COSE_X509 carries either a single certificate or a chain of them (RFC 9360). */
function normalizeX5Chain(x5chain: unknown): Array<Uint8Array> | undefined {
  const chain = x5chain instanceof Uint8Array ? [x5chain] : x5chain
  if (!Array.isArray(chain) || chain.length === 0 || !chain.every((c) => c instanceof Uint8Array)) return undefined
  return chain
}

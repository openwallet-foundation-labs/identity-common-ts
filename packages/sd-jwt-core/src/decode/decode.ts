import type { BaseSchema } from '@owf/identity-common'
import { decodeJwt as decodeJoseJwt, decodeJwtHeader, type zJwtHeader, type zJwtPayload } from '@owf/jose'
import type z from 'zod'
import {
  DEFAULT_SECURE_HASH_ALGORITHMS,
  encodePathSegment,
  type HashAlgorithm,
  type HasherAndAlg,
  type HasherAndAlgSync,
  IANA_HASH_ALGORITHMS,
  SD_DIGEST,
  SD_LIST_KEY,
  SD_SEPARATOR,
  type SdJwtHashOptions,
  type SdJwtHashSyncOptions,
} from '../types'
import { Disclosure, SdJwtError } from '../utils'

export interface DecodeJwtOptions<
  HeaderSchema extends BaseSchema = typeof zJwtHeader,
  PayloadSchema extends BaseSchema = typeof zJwtPayload,
> {
  /** Schema the header is validated with, on top of `zJwtHeader`. */
  headerSchema?: HeaderSchema

  /** Schema the payload is validated with, on top of `zJwtPayload`. */
  payloadSchema?: PayloadSchema
}

/**
 * Decodes a compact JWT with `@owf/jose`, without verifying its signature. The header and payload are
 * typed from the schemas they are validated with.
 *
 * The header and payload are validated against the registered JWT header parameters and claims (and
 * the schemas passed), so an `alg` of `none` in any casing, a malformed `crit` or a string `exp` is
 * rejected here. Whether the `crit` parameters are understood is a question for verification, so it
 * is not asked when a token is only decoded.
 *
 * @throws JoseParseError if the JWT is not well-formed, or `JoseValidationError` if it does not
 *   validate against the schemas.
 */
export const decodeJwt = <
  HeaderSchema extends BaseSchema = typeof zJwtHeader,
  PayloadSchema extends BaseSchema = typeof zJwtPayload,
>(
  jwt: string,
  options?: DecodeJwtOptions<HeaderSchema, PayloadSchema>
): { header: z.infer<HeaderSchema>; payload: z.infer<PayloadSchema>; signature: string } => {
  const { header } = decodeJwtHeader({ jwt })
  const decoded = decodeJoseJwt({
    jwt,
    headerSchema: options?.headerSchema,
    payloadSchema: options?.payloadSchema,
    understoodCriticalParameters: header.crit,
  })

  return {
    header: decoded.header as z.infer<HeaderSchema>,
    payload: decoded.payload as z.infer<PayloadSchema>,
    signature: decoded.signature,
  }
}

// Split the sdjwt into 3 parts: jwt, disclosures and keybinding jwt. each part is base64url encoded
// It's separated by the ~ character
//
// If there is no keybinding jwt, the third part will be undefined
// If there are no disclosures, the second part will be an empty array
export const splitSdJwt = (sdjwt: string): { jwt: string; disclosures: string[]; kbJwt?: string } => {
  const [encodedJwt, ...encodedDisclosures] = sdjwt.split(SD_SEPARATOR)
  if (encodedDisclosures.length === 0) {
    throw new SdJwtError('Invalid SD-JWT: missing SD-JWT separator')
  }

  const encodedKeyBindingJwt = encodedDisclosures.pop()
  return {
    jwt: encodedJwt,
    disclosures: encodedDisclosures,
    kbJwt: encodedKeyBindingJwt || undefined,
  }
}

/**
 * The part of a presentation that `sd_hash` is computed over: the issuer-signed JWT and the
 * disclosures, up to and including the last `~`, exactly as they were received.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9901#section-4.3.1
 */
export const getSdJwtWithoutKeyBinding = (sdjwt: string): string => {
  // Validates that it is an SD-JWT at all
  splitSdJwt(sdjwt)
  return sdjwt.slice(0, sdjwt.lastIndexOf(SD_SEPARATOR) + 1)
}

// Decode the sdjwt into the jwt, disclosures and keybinding jwt
// jwt, disclosures and keybinding jwt are also decoded
export const decodeSdJwt = async (
  sdjwt: string,
  { hasher, allowedHashAlgorithms }: SdJwtHashOptions
): Promise<DecodedSdJwt> => {
  const { jwt: encodedJwt, disclosures: encodedDisclosures, kbJwt: encodedKeyBindingJwt } = splitSdJwt(sdjwt)
  const jwt = decodeJwt(encodedJwt)
  const kbJwt = encodedKeyBindingJwt ? decodeJwt(encodedKeyBindingJwt) : undefined

  const { _sd_alg } = getSdAlgAndPayload(jwt.payload, { allowedHashAlgorithms })

  const disclosures = await Promise.all(
    encodedDisclosures.map((ed) => Disclosure.fromEncode(ed, { alg: _sd_alg, hasher }))
  )

  return {
    jwt,
    disclosures,
    kbJwt,
  }
}

export const decodeSdJwtSync = (
  sdjwt: string,
  { hasher, allowedHashAlgorithms }: SdJwtHashSyncOptions
): DecodedSdJwt => {
  const { jwt: encodedJwt, disclosures: encodedDisclosures, kbJwt: encodedKeyBindingJwt } = splitSdJwt(sdjwt)
  const jwt = decodeJwt(encodedJwt)
  const kbJwt = encodedKeyBindingJwt ? decodeJwt(encodedKeyBindingJwt) : undefined

  const { _sd_alg } = getSdAlgAndPayload(jwt.payload, { allowedHashAlgorithms })

  const disclosures = encodedDisclosures.map((ed) => Disclosure.fromEncodeSync(ed, { alg: _sd_alg, hasher }))

  return {
    jwt,
    disclosures,
    kbJwt,
  }
}

// Get the claims from jwt and disclosures
// The digested values are matched with the disclosures and the claims are extracted
export const getClaims = async <T = Record<string, unknown>>(
  rawPayload: Record<string, unknown>,
  disclosures: Array<Disclosure>,
  options: SdJwtHashOptions
): Promise<T> => {
  const { unpackedObj } = await unpack(rawPayload, disclosures, options)
  // The caller supplies T to match their expected shape
  return unpackedObj as T
}

export const getClaimsSync = <T = Record<string, unknown>>(
  rawPayload: Record<string, unknown>,
  disclosures: Array<Disclosure>,
  options: SdJwtHashSyncOptions
): T => {
  const { unpackedObj } = unpackSync(rawPayload, disclosures, options)
  // The caller supplies T to match their expected shape
  return unpackedObj as T
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

const unpackArray = (
  arr: Array<unknown>,
  map: Record<string, Disclosure>,
  prefix = '',
  seenDigests?: Set<string>
): { unpackedObj: unknown; disclosureKeymap: Record<string, string> } => {
  const keys: Record<string, string> = {}
  const unpackedArray: unknown[] = []
  arr.forEach((item, idx) => {
    if (isRecord(item)) {
      const hash = item[SD_LIST_KEY]
      if (SD_LIST_KEY in item) {
        if (Object.keys(item).length !== 1 || typeof hash !== 'string') {
          throw new SdJwtError('Invalid array disclosure placeholder')
        }
        // RFC 9901 Section 7.1 step 4: reject duplicate digests
        if (seenDigests) {
          if (seenDigests.has(hash)) {
            throw new SdJwtError('Duplicate digest found in SD-JWT payload')
          }
          seenDigests.add(hash)
        }
        const disclosed = map[hash]
        if (disclosed) {
          if (typeof disclosed.key === 'string') {
            throw new SdJwtError('Object-property disclosure cannot be used as an array element')
          }
          const presentKey = prefix ? `${prefix}.${idx}` : `${idx}`
          keys[presentKey] = hash

          const clonedValue =
            typeof disclosed.value === 'object' && disclosed.value !== null
              ? JSON.parse(JSON.stringify(disclosed.value))
              : disclosed.value

          const { unpackedObj, disclosureKeymap: disclosureKeys } = unpackObjInternal(
            clonedValue,
            map,
            presentKey,
            seenDigests
          )
          unpackedArray.push(unpackedObj)
          Object.assign(keys, disclosureKeys)
        }
      } else {
        const newKey = prefix ? `${prefix}.${idx}` : `${idx}`
        const { unpackedObj, disclosureKeymap: disclosureKeys } = unpackObjInternal(item, map, newKey, seenDigests)
        unpackedArray.push(unpackedObj)
        Object.assign(keys, disclosureKeys)
      }
    } else if (Array.isArray(item)) {
      const newKey = prefix ? `${prefix}.${idx}` : `${idx}`
      const { unpackedObj, disclosureKeymap: disclosureKeys } = unpackObjInternal(item, map, newKey, seenDigests)
      unpackedArray.push(unpackedObj)
      Object.assign(keys, disclosureKeys)
    } else {
      unpackedArray.push(item)
    }
  })
  return { unpackedObj: unpackedArray, disclosureKeymap: keys }
}

export const unpackObj = (obj: unknown, map: Record<string, Disclosure>) => {
  const copiedObj = JSON.parse(JSON.stringify(obj))
  const seenDigests = new Set<string>()
  const result = unpackObjInternal(copiedObj, map, '', seenDigests)

  // RFC 9901 Section 7.1 step 5: reject unreferenced disclosures
  const mapDigests = Object.keys(map)
  const unusedDigests = mapDigests.filter((d) => !seenDigests.has(d))
  if (unusedDigests.length > 0) {
    throw new SdJwtError('Unreferenced disclosure(s) detected in SD-JWT')
  }

  return result
}

const unpackObjInternal = (
  obj: unknown,
  map: Record<string, Disclosure>,
  prefix = '',
  seenDigests?: Set<string>
): { unpackedObj: unknown; disclosureKeymap: Record<string, string> } => {
  const keys: Record<string, string> = {}
  if (typeof obj === 'object' && obj !== null) {
    if (Array.isArray(obj)) {
      return unpackArray(obj, map, prefix, seenDigests)
    }

    const record = obj as Record<string, unknown>
    for (const key in record) {
      if (prefix && key === '_sd_alg') {
        throw new SdJwtError('Nested _sd_alg is not allowed')
      }
      if (key !== SD_DIGEST && key !== SD_LIST_KEY && typeof record[key] === 'object') {
        const escapedKey = encodePathSegment(key)
        const newKey = prefix ? `${prefix}.${escapedKey}` : escapedKey
        const { unpackedObj, disclosureKeymap: disclosureKeys } = unpackObjInternal(
          record[key],
          map,
          newKey,
          seenDigests
        )
        record[key] = unpackedObj
        Object.assign(keys, disclosureKeys)
      }
    }

    const { _sd, ...payload } = record as Record<string, unknown> & {
      _sd?: Array<string>
    }
    const claims: Record<string, unknown> = {}
    if (_sd !== undefined) {
      if (!Array.isArray(_sd) || !_sd.every((hash) => typeof hash === 'string')) {
        throw new SdJwtError('Invalid _sd claim: expected array of strings')
      }
      for (const hash of _sd) {
        // RFC 9901 Section 7.1 step 4: reject duplicate digests
        if (seenDigests) {
          if (seenDigests.has(hash)) {
            throw new SdJwtError('Duplicate digest found in SD-JWT payload')
          }
          seenDigests.add(hash)
        }
        const disclosed = map[hash]
        if (disclosed) {
          if (typeof disclosed.key !== 'string') {
            throw new SdJwtError('Array disclosure cannot be used as an object property')
          }
          // RFC 9901 Section 7.1 step 3c.ii.3: reject if claim name already exists
          if (disclosed.key in payload) {
            throw new SdJwtError(`Disclosed claim name "${disclosed.key}" conflicts with existing payload key`)
          }
          if (disclosed.key in claims) {
            throw new SdJwtError(`Disclosed claim name "${disclosed.key}" conflicts with another disclosure`)
          }

          const escapedKey = encodePathSegment(disclosed.key)
          const presentKey = prefix ? `${prefix}.${escapedKey}` : escapedKey
          keys[presentKey] = hash

          const clonedValue =
            typeof disclosed.value === 'object' && disclosed.value !== null
              ? JSON.parse(JSON.stringify(disclosed.value))
              : disclosed.value

          const { unpackedObj, disclosureKeymap: disclosureKeys } = unpackObjInternal(
            clonedValue,
            map,
            presentKey,
            seenDigests
          )
          claims[disclosed.key] = unpackedObj
          Object.assign(keys, disclosureKeys)
        }
      }
    }

    const unpackedObj = Object.assign(payload, claims)
    return { unpackedObj, disclosureKeymap: keys }
  }
  return { unpackedObj: obj, disclosureKeymap: keys }
}

// Creates a mapping of the digests of the disclosures to the actual disclosures
export const createHashMapping = async (disclosures: Array<Disclosure>, hash: HasherAndAlg) => {
  const map: Record<string, Disclosure> = {}
  for (let i = 0; i < disclosures.length; i++) {
    const disclosure = disclosures[i]
    const digest = await disclosure.digest(hash)
    if (digest in map) {
      throw new SdJwtError('Duplicate disclosure digest detected')
    }
    map[digest] = disclosure
  }
  return map
}

export const createHashMappingSync = (disclosures: Array<Disclosure>, hash: HasherAndAlgSync) => {
  const map: Record<string, Disclosure> = {}
  for (let i = 0; i < disclosures.length; i++) {
    const disclosure = disclosures[i]
    const digest = disclosure.digestSync(hash)
    if (digest in map) {
      throw new SdJwtError('Duplicate disclosure digest detected')
    }
    map[digest] = disclosure
  }
  return map
}

// Extract _sd_alg. If it is not present, it is assumed to be sha-256
export const getSdAlgAndPayload = (
  SdJwtPayload: Record<string, unknown>,
  { allowedHashAlgorithms = DEFAULT_SECURE_HASH_ALGORITHMS }: Pick<SdJwtHashOptions, 'allowedHashAlgorithms'> = {}
) => {
  const { _sd_alg, ...payload } = SdJwtPayload
  if (_sd_alg === undefined) {
    return { _sd_alg: 'sha-256', payload }
  }
  if (typeof _sd_alg !== 'string') {
    throw new SdJwtError('Invalid _sd_alg: expected string')
  }
  if (!IANA_HASH_ALGORITHMS.includes(_sd_alg as (typeof IANA_HASH_ALGORITHMS)[number])) {
    throw new SdJwtError(`Invalid _sd_alg: ${_sd_alg}`)
  }
  if (!allowedHashAlgorithms.includes(_sd_alg as HashAlgorithm)) {
    throw new SdJwtError(`Disallowed _sd_alg: ${_sd_alg}`)
  }
  return { _sd_alg, payload }
}

// Match the digests of the disclosures with the claims and extract the claims
// unpack function use unpackObjInternal and unpackArray to recursively unpack the claims
// Since getSdAlgAndPayload create new object So we don't need to clone it again
export const unpack = async (
  SdJwtPayload: Record<string, unknown>,
  disclosures: Array<Disclosure>,
  { hasher, allowedHashAlgorithms }: SdJwtHashOptions
) => {
  const { _sd_alg, payload } = getSdAlgAndPayload(SdJwtPayload, { allowedHashAlgorithms })
  const hash = { hasher, alg: _sd_alg }
  const map = await createHashMapping(disclosures, hash)

  return unpackObj(payload, map)
}

export const unpackSync = (
  SdJwtPayload: Record<string, unknown>,
  disclosures: Array<Disclosure>,
  { hasher, allowedHashAlgorithms }: SdJwtHashSyncOptions
) => {
  const { _sd_alg, payload } = getSdAlgAndPayload(SdJwtPayload, { allowedHashAlgorithms })
  const hash = { hasher, alg: _sd_alg }
  const map = createHashMappingSync(disclosures, hash)

  return unpackObj(payload, map)
}

// This is the type of the object that is returned by the decodeSdJwt function
// It is a combination of the decoded jwt, the disclosures and the keybinding jwt
export type DecodedSdJwt = {
  jwt: {
    header: Record<string, unknown>
    payload: Record<string, unknown> // raw payload of sd-jwt
    signature: string
  }
  disclosures: Array<Disclosure>
  kbJwt?: {
    header: Record<string, unknown>
    payload: Record<string, unknown>
    signature: string
  }
}

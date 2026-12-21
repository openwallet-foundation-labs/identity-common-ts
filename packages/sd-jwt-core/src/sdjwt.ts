import { type BaseSchema, parseWithErrorHandling, prefixIssuePaths } from '@owf/identity-common'
import { JoseValidationError } from '@owf/jose'
import type z from 'zod'
import { createHashMapping, type DecodeJwtOptions, getSdAlgAndPayload, splitSdJwt, unpack } from './decode'
import { createDecoy } from './decoy'
import { Jwt } from './jwt'
import { KbJwt } from './kbjwt'
import { transformPresentationFrame } from './present'
import {
  type DisclosureFrame,
  encodePathSegment,
  type HashAlgorithm,
  type Hasher,
  type HasherAndAlg,
  type PresentationFrame,
  type SaltGenerator,
  SD_DECOY,
  SD_DIGEST,
  SD_LIST_KEY,
  SD_SEPARATOR,
  type SdJwtCompact,
} from './types'
import { Disclosure, SdJwtError } from './utils'
import { type DisclosedPayload, zSdJwtHeader, zSdJwtPayload } from './z-sd-jwt'

const createDisclosureSalt = async (saltGenerator: SaltGenerator, seenSalts: Set<string>) => {
  const salt = await saltGenerator(16)
  if (typeof salt !== 'string') {
    throw new SdJwtError('SaltGenerator must return a string')
  }
  if (seenSalts.has(salt)) {
    throw new SdJwtError('Duplicate disclosure salt detected')
  }
  seenSalts.add(salt)
  return salt
}

const addDisclosureDigest = (digest: string, seenDigests: Set<string>) => {
  if (seenDigests.has(digest)) {
    throw new SdJwtError('Duplicate disclosure digest detected')
  }
  seenDigests.add(digest)
}

export type SdJwtData<HeaderSchema extends BaseSchema, PayloadSchema extends BaseSchema> = {
  jwt?: Jwt<HeaderSchema, PayloadSchema>
  disclosures?: Array<Disclosure>
  kbJwt?: KbJwt
}

export interface DecodeSdJwtOptions<
  HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
  PayloadSchema extends BaseSchema = typeof zSdJwtPayload,
> {
  /**
   * Schema the header of the issuer-signed JWT is validated with, and typed from. `zSdJwtHeader` is
   * always applied as well.
   *
   * @default zSdJwtHeader
   */
  headerSchema?: HeaderSchema

  /**
   * Schema the payload of the issuer-signed JWT is validated with, and typed from — as it is signed,
   * with digests in place of the selectively disclosable claims. `zSdJwtPayload` is always applied as
   * well.
   *
   * @default zSdJwtPayload
   */
  payloadSchema?: PayloadSchema

  /**
   * The `_sd_alg` values that are accepted.
   *
   * @default DEFAULT_SECURE_HASH_ALGORITHMS
   */
  allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
}

/**
 * An SD-JWT: the issuer-signed JWT, the disclosures, and the key binding JWT when it is a presentation
 * with key binding. The issuer-signed JWT is typed from the schemas it is decoded with.
 */
export class SdJwt<
  HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
  PayloadSchema extends BaseSchema = typeof zSdJwtPayload,
> {
  public jwt?: Jwt<HeaderSchema, PayloadSchema>
  public disclosures?: Array<Disclosure>
  public kbJwt?: KbJwt

  constructor(data?: SdJwtData<HeaderSchema, PayloadSchema>) {
    this.jwt = data?.jwt
    this.disclosures = data?.disclosures
    this.kbJwt = data?.kbJwt
  }

  public static async decodeSdJwt<
    HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
    PayloadSchema extends BaseSchema = typeof zSdJwtPayload,
  >(
    sdjwt: SdJwtCompact,
    hasher: Hasher,
    options?: DecodeSdJwtOptions<HeaderSchema, PayloadSchema>
  ): Promise<{
    jwt: Jwt<HeaderSchema, PayloadSchema>
    disclosures: Array<Disclosure>
    kbJwt?: KbJwt
  }> {
    const { jwt: encodedJwt, disclosures: encodedDisclosures, kbJwt: encodedKeyBindingJwt } = splitSdJwt(sdjwt)

    const jwt = SdJwt.extractJwtFromParts(encodedJwt, options)
    const kbJwt = encodedKeyBindingJwt ? SdJwt.decodeKbJwt(encodedKeyBindingJwt) : undefined

    const { _sd_alg } = getSdAlgAndPayload(jwt.payload as Record<string, unknown>, options?.allowedHashAlgorithms)

    const disclosures = await Promise.all(
      encodedDisclosures.map((ed) => Disclosure.fromEncode(ed, { alg: _sd_alg, hasher }))
    )

    return {
      jwt,
      disclosures,
      kbJwt,
    }
  }

  /** Decodes the key binding JWT, with its issues under `kbJwt` to tell them from those of the issuer-signed JWT. */
  private static decodeKbJwt(encodedKbJwt: string): KbJwt {
    try {
      return KbJwt.fromKbEncode(encodedKbJwt)
    } catch (error) {
      if (!(error instanceof JoseValidationError)) throw error
      throw new JoseValidationError('Invalid Key Binding JWT', { issues: prefixIssuePaths('kbJwt', error.issues) })
    }
  }

  /**
   * Decodes the issuer-signed JWT, validating it with the schemas passed and — when those are not the
   * SD-JWT schemas themselves — with `zSdJwtHeader` and `zSdJwtPayload`, so that a schema describing a
   * profile cannot leave the rules of an SD-JWT unchecked.
   */
  private static extractJwtFromParts<HeaderSchema extends BaseSchema, PayloadSchema extends BaseSchema>(
    encodedJwt: string,
    options?: DecodeJwtOptions<HeaderSchema, PayloadSchema>
  ): Jwt<HeaderSchema, PayloadSchema> {
    const jwt = Jwt.fromEncode(encodedJwt, {
      headerSchema: options?.headerSchema ?? (zSdJwtHeader as BaseSchema as HeaderSchema),
      payloadSchema: options?.payloadSchema ?? (zSdJwtPayload as BaseSchema as PayloadSchema),
    })

    if (options?.headerSchema && (options.headerSchema as BaseSchema) !== zSdJwtHeader) {
      parseWithErrorHandling(zSdJwtHeader, jwt.header, 'Invalid SD-JWT header', JoseValidationError)
    }
    if (options?.payloadSchema && (options.payloadSchema as BaseSchema) !== zSdJwtPayload) {
      parseWithErrorHandling(zSdJwtPayload, jwt.payload, 'Invalid SD-JWT payload', JoseValidationError)
    }

    return jwt
  }

  public static async extractJwt<
    HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
    PayloadSchema extends BaseSchema = typeof zSdJwtPayload,
  >(
    encodedSdJwt: SdJwtCompact,
    options?: DecodeJwtOptions<HeaderSchema, PayloadSchema>
  ): Promise<Jwt<HeaderSchema, PayloadSchema>> {
    const { jwt } = splitSdJwt(encodedSdJwt)
    return SdJwt.extractJwtFromParts(jwt, options)
  }

  public static async fromEncode<
    HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
    PayloadSchema extends BaseSchema = typeof zSdJwtPayload,
  >(
    encodedSdJwt: SdJwtCompact,
    hasher: Hasher,
    options?: DecodeSdJwtOptions<HeaderSchema, PayloadSchema>
  ): Promise<SdJwt<HeaderSchema, PayloadSchema>> {
    const { jwt, disclosures, kbJwt } = await SdJwt.decodeSdJwt(encodedSdJwt, hasher, options)

    return new SdJwt<HeaderSchema, PayloadSchema>({
      jwt,
      disclosures,
      kbJwt,
    })
  }

  private get rawPayload(): Record<string, unknown> {
    if (!this.jwt?.payload || !this.disclosures) {
      throw new SdJwtError('Invalid sd-jwt: jwt or disclosures is missing')
    }
    return this.jwt.payload as Record<string, unknown>
  }

  public async present<T extends Record<string, unknown>>(
    presentFrame: PresentationFrame<T> | undefined,
    hasher: Hasher,
    allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
  ): Promise<SdJwtCompact> {
    const disclosures = await this.getPresentDisclosures(presentFrame, hasher, allowedHashAlgorithms)
    const presentSdJwt = new SdJwt({
      jwt: this.jwt,
      disclosures,
      kbJwt: this.kbJwt,
    })
    return presentSdJwt.encodeSdJwt()
  }

  public async getPresentDisclosures<T extends Record<string, unknown>>(
    presentFrame: PresentationFrame<T> | undefined,
    hasher: Hasher,
    allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
  ): Promise<Disclosure<unknown>[]> {
    const payload = this.rawPayload
    const disclosures = this.disclosures ?? []
    const { _sd_alg: alg } = getSdAlgAndPayload(payload, allowedHashAlgorithms)
    const hash = { alg, hasher }
    const hashmap = await createHashMapping(disclosures, hash)
    const { disclosureKeymap } = await unpack(payload, disclosures, hasher, allowedHashAlgorithms)

    const keys = presentFrame
      ? transformPresentationFrame(presentFrame)
      : await this.presentableKeys(hasher, allowedHashAlgorithms)
    return keys.map((k) => hashmap[disclosureKeymap[k]]).filter((d) => d !== undefined)
  }

  public encodeSdJwt(): SdJwtCompact {
    const data: string[] = []

    if (!this.jwt) {
      throw new SdJwtError('Invalid sd-jwt: jwt is missing')
    }

    const encodedJwt = this.jwt.encodeJwt()
    data.push(encodedJwt)

    if (this.disclosures && this.disclosures.length > 0) {
      const encodeddisclosures = this.disclosures.map((dc) => dc.encode()).join(SD_SEPARATOR)
      data.push(encodeddisclosures)
    }

    data.push(this.kbJwt ? this.kbJwt.encodeJwt() : '')
    return data.join(SD_SEPARATOR)
  }

  public async keys(hasher: Hasher, allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>): Promise<string[]> {
    return listKeys(await this.getClaims<Record<string, unknown>>(hasher, allowedHashAlgorithms)).sort()
  }

  public async presentableKeys(
    hasher: Hasher,
    allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
  ): Promise<string[]> {
    const { disclosureKeymap } = await unpack(this.rawPayload, this.disclosures ?? [], hasher, allowedHashAlgorithms)
    return Object.keys(disclosureKeymap).sort()
  }

  /**
   * The claims of the SD-JWT once the disclosures are processed, typed from the payload schema of the
   * issuer-signed JWT.
   */
  public async getClaims<T = DisclosedPayload<z.infer<PayloadSchema>>>(
    hasher: Hasher,
    allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
  ): Promise<T> {
    const { unpackedObj } = await unpack(this.rawPayload, this.disclosures ?? [], hasher, allowedHashAlgorithms)
    return unpackedObj as T
  }
}

export const listKeys = (obj: Record<string, unknown>, prefix = '') => {
  const keys: string[] = []
  for (const key in obj) {
    if (obj[key] === undefined) continue
    const escapedKey = encodePathSegment(key)
    const newKey = prefix ? `${prefix}.${escapedKey}` : escapedKey
    keys.push(newKey)

    const value = obj[key]
    if (value && typeof value === 'object') {
      keys.push(...listKeys(value as Record<string, unknown>, newKey))
    }
  }
  return keys
}

export const pack = async <T extends Record<string, unknown>>(
  claims: T,
  disclosureFrame: DisclosureFrame<T> | undefined,
  hash: HasherAndAlg,
  saltGenerator: SaltGenerator,
  seenSalts = new Set<string>(),
  seenDigests = new Set<string>()
): Promise<{
  packedClaims: Record<string, unknown> | Array<Record<string, unknown>>
  disclosures: Array<Disclosure>
}> => {
  if (!disclosureFrame) {
    return {
      packedClaims: claims,
      disclosures: [],
    }
  }

  const sd = disclosureFrame[SD_DIGEST] ?? []
  const decoyCount = disclosureFrame[SD_DECOY] ?? 0

  if (Array.isArray(claims)) {
    const packedClaims: Array<Record<typeof SD_LIST_KEY, string>> = []
    const disclosures: Array<Disclosure> = []
    const recursivePackedClaims: Record<number, unknown> = {}

    for (const key in disclosureFrame) {
      if (key !== SD_DIGEST) {
        const idx = Number.parseInt(key, 10)
        const packed = await pack<Record<string, unknown>>(
          claims[idx],
          disclosureFrame[idx] as DisclosureFrame<Record<string, unknown>> | undefined,
          hash,
          saltGenerator,
          seenSalts,
          seenDigests
        )
        recursivePackedClaims[idx] = packed.packedClaims
        disclosures.push(...packed.disclosures)
      }
    }

    for (let i = 0; i < claims.length; i++) {
      const claim = recursivePackedClaims[i] ? recursivePackedClaims[i] : claims[i]
      /** This part is set discloure for array items.
       *  The example of disclosureFrame of an Array is
       *
       *  const claims = {
       *    array: ['a', 'b', 'c']
       *  }
       *
       *  diclosureFrame: DisclosureFrame<typeof claims> = {
       *    array: {
       *      _sd: [0, 2]
       *    }
       *  }
       *
       *  It means that we want to disclose the first and the third item of the array
       *
       *  So If the index `i` is in the disclosure list(sd), then we create a disclosure for the claim
       */
      // @ts-expect-error
      if (sd.includes(i)) {
        const salt = await createDisclosureSalt(saltGenerator, seenSalts)
        const disclosure = new Disclosure([salt, claim])
        const digest = await disclosure.digest(hash)
        addDisclosureDigest(digest, seenDigests)
        packedClaims.push({ [SD_LIST_KEY]: digest })
        disclosures.push(disclosure)
      } else {
        packedClaims.push(claim)
      }
    }
    for (let j = 0; j < decoyCount; j++) {
      const decoyDigest = await createDecoy(hash, saltGenerator)
      addDisclosureDigest(decoyDigest, seenDigests)
      packedClaims.push({ [SD_LIST_KEY]: decoyDigest })
    }
    return { packedClaims, disclosures }
  }

  const packedClaims: Record<string, unknown> = {}
  const disclosures: Array<Disclosure> = []
  const recursivePackedClaims: Record<string, unknown> = {}

  for (const key in disclosureFrame) {
    if (key !== SD_DIGEST) {
      const packed = await pack(
        // @ts-expect-error
        claims[key],
        disclosureFrame[key],
        hash,
        saltGenerator,
        seenSalts,
        seenDigests
      )
      recursivePackedClaims[key] = packed.packedClaims
      disclosures.push(...packed.disclosures)
    }
  }

  const _sd: string[] = []

  for (const key in claims) {
    const claim = recursivePackedClaims[key] ? recursivePackedClaims[key] : claims[key]
    if (sd.includes(key)) {
      const salt = await createDisclosureSalt(saltGenerator, seenSalts)
      const disclosure = new Disclosure([salt, key, claim])
      const digest = await disclosure.digest(hash)
      addDisclosureDigest(digest, seenDigests)

      _sd.push(digest)
      disclosures.push(disclosure)
    } else {
      packedClaims[key] = claim
    }
  }

  for (let j = 0; j < decoyCount; j++) {
    const decoyDigest = await createDecoy(hash, saltGenerator)
    addDisclosureDigest(decoyDigest, seenDigests)
    _sd.push(decoyDigest)
  }

  if (_sd.length > 0) {
    packedClaims[SD_DIGEST] = _sd.sort()
  }
  return { packedClaims, disclosures }
}

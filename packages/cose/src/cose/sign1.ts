import { errorMessageValue } from '@owf/identity-common'
import z from 'zod'
import {
  type AnyCborStructure,
  CborStructure,
  type CborStructureStaticThis,
  cborDecode,
  cborEncode,
  type EncodedStructureType,
} from '../cbor'
import { addExtension } from '../cbor/cbor-x'
import { zUint8Array } from '../utils/zod'
import { CoseError } from './error'
import {
  type ProtectedHeaderOptions,
  ProtectedHeaders,
  RegisteredCwtHeaderClaimKey,
  SignatureAlgorithm,
  type UnprotectedHeaderOptions,
  UnprotectedHeaders,
  zProtectedHeadersEncoded,
  zUnprotectedHeaders,
} from './headers'
import { type CoseKey, CoseKeyParameter, Curve, coseKeyToJwkClaim, EcKeyParameter, KeyType } from './key'

export const zSign1Encoded = z.tuple([
  // protected headers
  zProtectedHeadersEncoded,
  // unprotected headers
  zUnprotectedHeaders,
  // payload
  zUint8Array.nullable(),
  // signature
  zUint8Array,
])

export const zSign1Decoded = z.object({
  protectedHeaders: z.instanceof(ProtectedHeaders),
  unprotectedHeaders: z.instanceof(UnprotectedHeaders),
  payload: zSign1Encoded.def.items[2],
  signature: zSign1Encoded.def.items[3],
})

export type Sign1EncodedStructure = z.infer<typeof zSign1Encoded>
export type Sign1DecodedStructure = z.infer<typeof zSign1Decoded>

// Only the numbers, as `Object.values` of a numeric enum also returns its names
const signatureAlgorithms = Object.values(SignatureAlgorithm).filter(
  (value): value is SignatureAlgorithm => typeof value === 'number'
)

const ecdsaCurves = [
  Curve['P-256'],
  Curve['P-384'],
  Curve['P-521'],
  Curve.BrainpoolP256r1,
  Curve.BrainpoolP320r1,
  Curve.BrainpoolP384r1,
  Curve.BrainpoolP512r1,
]
const eddsaCurves = [Curve.Ed25519, Curve.Ed448]

/**
 * The key type and curves each signature algorithm accepts: RFC 9053 § 2.1 and § 2.2 for the
 * polymorphic ECDSA and EdDSA algorithms, and RFC 9864 § 2.1 and § 2.2 for the fully-specified
 * ones, which fix the curve. RFC 9053 § 2.1 leaves other ECDSA curves to later documents, which
 * ISO/IEC 18013-5 is for the brainpool curves. The ML-DSA algorithms use an AKP key (RFC 9964 § 3),
 * which has no curve. RSA keys have no `KeyType`, so the RSA algorithms are not listed.
 */
const signatureAlgorithmKeys = new Map<
  SignatureAlgorithm,
  { keyType: KeyType.Ec | KeyType.Okp; curves: Curve[] } | { keyType: KeyType.Akp }
>([
  [SignatureAlgorithm.ES256, { keyType: KeyType.Ec, curves: ecdsaCurves }],
  [SignatureAlgorithm.ES384, { keyType: KeyType.Ec, curves: ecdsaCurves }],
  [SignatureAlgorithm.ES512, { keyType: KeyType.Ec, curves: ecdsaCurves }],
  [SignatureAlgorithm.ESP256, { keyType: KeyType.Ec, curves: [Curve['P-256']] }],
  [SignatureAlgorithm.ESP384, { keyType: KeyType.Ec, curves: [Curve['P-384']] }],
  [SignatureAlgorithm.ESP512, { keyType: KeyType.Ec, curves: [Curve['P-521']] }],
  [SignatureAlgorithm.ESB256, { keyType: KeyType.Ec, curves: [Curve.BrainpoolP256r1] }],
  [SignatureAlgorithm.ESB320, { keyType: KeyType.Ec, curves: [Curve.BrainpoolP320r1] }],
  [SignatureAlgorithm.ESB384, { keyType: KeyType.Ec, curves: [Curve.BrainpoolP384r1] }],
  [SignatureAlgorithm.ESB512, { keyType: KeyType.Ec, curves: [Curve.BrainpoolP512r1] }],
  [SignatureAlgorithm.EdDSA, { keyType: KeyType.Okp, curves: eddsaCurves }],
  [SignatureAlgorithm.Ed25519, { keyType: KeyType.Okp, curves: [Curve.Ed25519] }],
  [SignatureAlgorithm.Ed448, { keyType: KeyType.Okp, curves: [Curve.Ed448] }],
  [SignatureAlgorithm['ML-DSA-44'], { keyType: KeyType.Akp }],
  [SignatureAlgorithm['ML-DSA-65'], { keyType: KeyType.Akp }],
  [SignatureAlgorithm['ML-DSA-87'], { keyType: KeyType.Akp }],
])

const keyTypeNames = { [KeyType.Ec]: 'EC2', [KeyType.Okp]: 'OKP' }

/**
 * Rejects a key the algorithm is not defined for, rather than leaving it to the context, which may
 * pick the curve from the key alone. For an EC2 or OKP key only the key type and curve are compared:
 * the key is valid for every algorithm that accepts them, whatever its own `alg`. An AKP key is only
 * valid for its own `alg`, which specifies the format of the key (RFC 9964 § 3).
 */
const assertKeyMatchesAlgorithm = (key: CoseKey, algorithm?: SignatureAlgorithm) => {
  if (algorithm === undefined) return
  const requirement = signatureAlgorithmKeys.get(algorithm)
  if (!requirement) return

  const message =
    requirement.keyType === KeyType.Akp
      ? `Algorithm ${SignatureAlgorithm[algorithm]} requires an AKP key with alg ${SignatureAlgorithm[algorithm]}`
      : `Algorithm ${SignatureAlgorithm[algorithm]} requires an ${keyTypeNames[requirement.keyType]} key on curve ${requirement.curves.map((curve) => Curve[curve]).join(' or ')}`
  if (key.keyType !== requirement.keyType) {
    throw new CoseError(message, {
      code: 'invalid_value',
      path: ['key', CoseKeyParameter.KeyType],
      context: { allowed: [requirement.keyType] },
    })
  }

  if (requirement.keyType === KeyType.Akp) {
    if (key.algorithm !== algorithm) {
      throw new CoseError(message, {
        code: 'invalid_value',
        path: ['key', CoseKeyParameter.Algorithm],
        context: { allowed: [algorithm] },
      })
    }
    return
  }

  if (key.curve === undefined || !requirement.curves.includes(key.curve)) {
    throw new CoseError(message, {
      code: 'invalid_value',
      // The curve is -1 for both EC2 and OKP keys
      path: ['key', EcKeyParameter.Curve],
      context: { allowed: requirement.curves },
    })
  }
}

const detachedPayloadNotAllowed = () =>
  new CoseError('Cannot provide detachedPayload when the Sign1 already contains an embedded payload', {
    code: 'invalid_argument',
    context: { argument: 'detachedPayload' },
  })

const payloadMissing = () =>
  new CoseError('The Sign1 has a detached payload, so detachedPayload must be provided', {
    code: 'invalid_argument',
    context: { argument: 'detachedPayload' },
  })

export type Sign1Context = {
  sign: (options: { toBeSigned: Uint8Array; key: CoseKey; algorithm: SignatureAlgorithm }) => Promise<Uint8Array>
  verify: (options: {
    toBeVerified: Uint8Array
    signature: Uint8Array
    key: CoseKey
    algorithm?: SignatureAlgorithm
  }) => Promise<boolean>
}

export type Sign1Options = {
  protectedHeaders?: ProtectedHeaders | ProtectedHeaderOptions['protectedHeaders']
  unprotectedHeaders?: UnprotectedHeaders | UnprotectedHeaderOptions['unprotectedHeaders']

  /**
   * The embedded payload. Pass `null` to explicitly signal a detached payload
   * (the encoded structure will contain null, and you must supply the payload
   * via `detachedPayload` when calling `sign()` / `verifySignature()` / `toBeSigned()`).
   */
  payload: Uint8Array | null

  signature?: Uint8Array
}

export class Sign1 extends CborStructure<Sign1EncodedStructure, Sign1DecodedStructure> {
  public static tag = 18
  protected override _tag = Sign1.tag

  public static override get encodingSchema() {
    return z.codec(zSign1Encoded, zSign1Decoded, {
      encode: (decoded) => {
        if (decoded.signature.length === 0) {
          throw new CoseError('Signature has not been set. Required for encoding the sign1 structure', {
            code: 'invalid_argument',
            context: { argument: 'signature' },
          })
        }

        return [
          decoded.protectedHeaders.encodedStructure,
          decoded.unprotectedHeaders.encodedStructure,
          decoded.payload,
          decoded.signature,
        ] satisfies Sign1EncodedStructure
      },
      decode: ([protectedHeaders, unprotected, payload, signature]) => ({
        protectedHeaders: ProtectedHeaders.fromEncodedStructure(protectedHeaders),
        unprotectedHeaders: UnprotectedHeaders.fromEncodedStructure(unprotected),
        payload,
        signature,
      }),
    })
  }

  public get protectedHeaders() {
    return this.structure.protectedHeaders
  }

  public get unprotectedHeaders() {
    return this.structure.unprotectedHeaders
  }

  public get payload() {
    return this.structure.payload
  }

  public get signature() {
    return this.structure.signature
  }

  public get certificateChain() {
    return this.x5chain ?? []
  }

  public get certificate() {
    const [certificate] = this.certificateChain

    if (!certificate) {
      throw new CoseError('The Sign1 has no x5chain, so it carries no certificate', { code: 'key_not_found' })
    }

    return certificate
  }

  /**
   * Returns the Sig_Structure bytes that are signed/verified.
   *
   * @param options.detachedPayload - The detached payload to use. Must be provided when
   *   the Sign1 was created with a detached payload (i.e. `payload` field is null).
   *   Cannot be provided when the Sign1 already contains an embedded payload.
   * @param options.externalAad - Externally supplied data covered by the signature. It is not part
   *   of the COSE structure, so it has to be provided identically wherever the Sig_Structure is
   *   built: `sign()`, `verifySignature()` and here.
   */
  public toBeSigned(options?: { detachedPayload?: Uint8Array; externalAad?: Uint8Array }): Uint8Array {
    const embeddedPayload = this.payload
    const detachedPayload = options?.detachedPayload

    if (embeddedPayload && detachedPayload) {
      throw detachedPayloadNotAllowed()
    }

    const payload = embeddedPayload ?? detachedPayload

    if (!payload) {
      throw payloadMissing()
    }

    return Sign1.toBeSigned({
      payload,
      protectedHeaders: this.protectedHeaders,
      externalAad: options?.externalAad,
    })
  }

  /**
   * Decodes CBOR bytes into a Sign1 instance.
   * Uses the encodingSchema's decode() method to validate and transform the decoded data.
   */
  public static decode<T extends AnyCborStructure>(this: CborStructureStaticThis<T>, bytes: Uint8Array): T {
    const rawStructure = cborDecode(bytes)

    // May feel weird, but using new this makes TypeScript understand we may return a subclass
    return new this(
      // NOTE: If decoded with Sign1 tag, the cbor decoder already transforms to the class instances
      // In that case we create new instance based on the decoded structure, to ensure we create the
      // instance based on this (and ensure extended classes work)
      // biome-ignore lint/complexity/noThisInStatic: this check is intentional for subclass support
      rawStructure instanceof Sign1 && rawStructure.constructor === this
        ? rawStructure.decodedStructure
        : // biome-ignore lint/complexity/noThisInStatic: this.fromEncodedStructure is intentional for subclass support
          this.fromEncodedStructure(
            (rawStructure instanceof Sign1 ? rawStructure.encodedStructure : rawStructure) as EncodedStructureType<T>
          ).decodedStructure
    ) as unknown as T
  }

  public static toBeSigned(options: {
    payload: Uint8Array
    protectedHeaders: ProtectedHeaders
    externalAad?: Uint8Array
  }) {
    const toBeSigned = [
      'Signature1',
      options.protectedHeaders.encodedStructure,
      options.externalAad ?? new Uint8Array(),
      options.payload,
    ]

    return cborEncode(toBeSigned)
  }

  public get algorithm(): SignatureAlgorithm | undefined {
    const algorithm = this.protectedHeaders.headers?.get(RegisteredCwtHeaderClaimKey.Algorithm) as
      | SignatureAlgorithm
      | undefined
    if (algorithm && !signatureAlgorithms.includes(algorithm)) {
      throw new CoseError(`The algorithm ${errorMessageValue(algorithm)} of the Sign1 is not a signature algorithm`, {
        code: 'unsupported',
        path: ['protectedHeaders', RegisteredCwtHeaderClaimKey.Algorithm],
        context: { supported: signatureAlgorithms },
      })
    }

    return algorithm
  }

  public get jwaAlgorithm(): keyof typeof SignatureAlgorithm | undefined {
    const alg = this.algorithm
    if (!alg) return undefined

    const jwaAlg = coseKeyToJwkClaim.algorithm(alg)
    if (!jwaAlg) {
      throw new CoseError(`Cose algorithm ${alg} does not have a corresponding JWA alg`, {
        code: 'unsupported',
        path: ['protectedHeaders', RegisteredCwtHeaderClaimKey.Algorithm],
      })
    }

    return jwaAlg
  }

  public get x5chain() {
    // TODO: typed keys for headers
    // FIXME: why are we looking at unprotected header for x5c?
    const x5chain =
      (this.protectedHeaders.headers?.get(RegisteredCwtHeaderClaimKey.X5Chain) as
        | Uint8Array
        | Uint8Array[]
        | undefined) ??
      (this.unprotectedHeaders.headers?.get(RegisteredCwtHeaderClaimKey.X5Chain) as
        | Uint8Array
        | Uint8Array[]
        | undefined)

    if (!x5chain?.[0]) {
      return undefined
    }

    return Array.isArray(x5chain) ? x5chain : [x5chain]
  }

  public async verifySignature(
    { key, detachedPayload, externalAad }: { key: CoseKey; detachedPayload?: Uint8Array; externalAad?: Uint8Array },
    ctx: Pick<Sign1Context, 'verify'>
  ) {
    const embeddedPayload = this.payload
    if (embeddedPayload && detachedPayload) {
      throw detachedPayloadNotAllowed()
    }

    const algorithm = this.algorithm
    assertKeyMatchesAlgorithm(key, algorithm)

    return await ctx.verify({
      toBeVerified: this.toBeSigned({ detachedPayload, externalAad }),
      signature: this.signature,
      key,
      algorithm,
    })
  }

  public static create(options: Sign1Options) {
    const protectedHeaders =
      options.protectedHeaders instanceof ProtectedHeaders
        ? options.protectedHeaders
        : ProtectedHeaders.create({ protectedHeaders: options.protectedHeaders })

    const unprotectedHeaders =
      options.unprotectedHeaders instanceof UnprotectedHeaders
        ? options.unprotectedHeaders
        : UnprotectedHeaders.create({ unprotectedHeaders: options.unprotectedHeaders })

    const sign1 = new this({
      protectedHeaders,
      unprotectedHeaders,
      payload: options.payload,
      signature: options.signature ?? new Uint8Array(),
    })

    return sign1
  }

  public async sign(
    options: {
      externalAad?: Uint8Array
      signingKey: CoseKey
      algorithm?: SignatureAlgorithm
      detachedPayload?: Uint8Array
    },
    ctx: Pick<Sign1Context, 'sign'>
  ) {
    const embeddedPayload = this.payload
    const { detachedPayload } = options

    if (embeddedPayload && detachedPayload) {
      throw detachedPayloadNotAllowed()
    }

    const payload = embeddedPayload ?? detachedPayload
    if (!payload) {
      throw payloadMissing()
    }

    const signatureAlgorithm = options.algorithm ?? options.signingKey.algorithm

    if (!signatureAlgorithm) {
      throw new CoseError(
        'Could not establish signature algorithm. Either provide it in the options directly, or provide it in the signingKey',
        { code: 'invalid_argument', context: { argument: 'algorithm' } }
      )
    }

    if (!signatureAlgorithms.includes(signatureAlgorithm as SignatureAlgorithm)) {
      throw new CoseError('algorithm provided in the options or key is not a valid signing algorithm', {
        code: 'invalid_argument',
        context: { argument: 'algorithm' },
      })
    }

    assertKeyMatchesAlgorithm(options.signingKey, signatureAlgorithm as SignatureAlgorithm)

    this.structure.signature = await ctx.sign({
      toBeSigned: Sign1.toBeSigned({
        payload,
        protectedHeaders: this.protectedHeaders,
        externalAad: options.externalAad,
      }),
      key: options.signingKey,
      algorithm: signatureAlgorithm as SignatureAlgorithm,
    })

    return this
  }
}

addExtension({
  Class: Sign1,
  tag: Sign1.tag,
  encode(instance: Sign1, encodeFn: (obj: unknown) => Uint8Array) {
    return encodeFn(instance)
  },
  decode: (encoded) => Sign1.fromEncodedStructure(encoded as Sign1EncodedStructure),
})

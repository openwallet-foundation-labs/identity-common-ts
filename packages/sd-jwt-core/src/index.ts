import { type BaseSchema, parseWithErrorHandling, parseWithSchema, validationErrorMessage } from '@owf/identity-common'
import {
  decodeJwtHeader,
  JoseError,
  type JwsSigner,
  type JwsSignerMethod,
  type JwsSignerWithJwk,
  type JwtConfirmation,
  type JwtPayload,
  jwsHeaderFromSigner,
  jwsSignerFromHeader,
  type SignJwsCallback,
  signGeneralJws,
  verifyJwtClaims,
  zJwtPayload,
} from '@owf/jose'
import z from 'zod'
import { getSdAlgAndPayload, getSdJwtWithoutKeyBinding, unpack } from './decode'
import { FlattenJson } from './flattenJson'
import { GeneralJson } from './generalJson'
import { getJwtTimeValidationOptions, Jwt, type JwtVerifyOptions, type VerifierOptions } from './jwt'
import { KbJwt } from './kbjwt'
import { type DecodeSdJwtOptions, listKeys, pack, SdJwt } from './sdjwt'
import {
  DEFAULT_SECURE_HASH_ALGORITHMS,
  type DisclosureFrame,
  decodePath,
  type Extensible,
  type Hasher,
  IANA_HASH_ALGORITHMS,
  KB_JWT_TYP,
  type KbOptions,
  type PresentationFrame,
  type SafeVerifyResult,
  SD_DECOY,
  SD_DIGEST,
  SD_LIST_KEY,
  type SdJwtCompact,
  type SdJwtConfig,
  type VerificationError,
  type VerificationErrorCode,
} from './types'
import { ensureError, SdJwtError, uint8ArrayToBase64Url } from './utils'
import { toSdJwtError } from './utils/error-mapping'
import type { KbJwtHeader, KbJwtPayload } from './z-kb-jwt'
import { zSdJwtDecodedPayload, zSdJwtHeader, zSdJwtPayload } from './z-sd-jwt'

export * from './decode'
export * from './decoy'
export * from './flattenJson'
export * from './generalJson'
export * from './jwt'
export * from './kbjwt'
export * from './present'
export * from './sdjwt'
// Re-export all types, utils, decode, and present functionality
export * from './types'
export * from './utils'
export * from './z-kb-jwt'
export * from './z-sd-jwt'

export type SdJwtPayload = Record<string, unknown>

/** The verified key binding JWT of a presentation. */
export type VerifiedKeyBinding = {
  payload: KbJwtPayload
  header: KbJwtHeader

  /** The holder, with the key the key binding JWT was verified with. */
  signer: JwsSignerWithJwk
}

/**
 * The options of an {@link SdJwtInstance}: its configuration, and the schemas the instance issues and
 * verifies with, which type the claims and headers it takes and returns.
 */
export type SdJwtInstanceOptions<
  HeaderSchema extends BaseSchema,
  DecodedPayloadSchema extends BaseSchema,
> = SdJwtConfig & {
  /**
   * Schema the header of the issuer-signed JWT is validated with, before it is signed and when it is
   * decoded. `zSdJwtHeader` is always applied as well.
   *
   * @default zSdJwtHeader
   */
  headerSchema?: HeaderSchema

  /**
   * Schema the claims are validated with: before they are packed into digests and disclosures when an
   * SD-JWT is issued, and once the disclosures are processed when one is verified. A claim that is
   * required here has to be issued, and has to be disclosed.
   *
   * What it returns is what is issued, so it can fill in a default, but it must not remove a claim it
   * is given: `issue` rejects a schema that does, such as a `z.object` that is not `.loose()`. When
   * verifying, `requiredClaimKeys` and key binding use the claims as they were disclosed.
   *
   * The payload as it is signed — with digests in place of the selectively disclosable claims — is
   * always validated with the SD-JWT payload schema of the profile, `zSdJwtPayload` for a plain SD-JWT.
   *
   * @default zSdJwtDecodedPayload
   */
  decodedPayloadSchema?: DecodedPayloadSchema
}

/** The options of {@link SdJwtInstance.issue}. */
export type SdJwtIssueOptions<HeaderSchema extends BaseSchema> = {
  /** Header parameters to add to the header of the issuer-signed JWT. */
  header?: Partial<z.input<HeaderSchema>>

  /**
   * The signer. The header parameters that identify it — `kid`, `jwk`, `x5c`, `trust_chain` — are
   * added to the header. Defaults to a `custom` signer with `signAlg`.
   */
  signer?: JwsSigner
}

/** The claims that can be issued for the decoded payload schema of an instance. */
export type SdJwtIssuePayload<DecodedPayloadSchema extends BaseSchema> =
  // A schema typed as any schema — `BaseSchema` itself — has an `any` input, which would make the
  // disclosure frame of the payload infinitely deep. Any claims can be issued for it.
  0 extends 1 & z.input<DecodedPayloadSchema> ? Extensible : z.input<DecodedPayloadSchema> & Extensible

/** The result of verifying an SD-JWT. */
export type VerifiedSdJwt<HeaderSchema extends BaseSchema, DecodedPayloadSchema extends BaseSchema> = {
  /** The claims of the SD-JWT, after the disclosures are processed and validated. */
  payload: z.infer<DecodedPayloadSchema>

  /** The header of the issuer-signed JWT. */
  header: z.infer<HeaderSchema>

  /** The key binding JWT, when key binding was verified. */
  kb?: VerifiedKeyBinding

  /** The issuer, with the key the issuer-signed JWT was verified with. */
  signer: JwsSignerWithJwk
}

/**
 * Internal utility function to validate that a payload does not contain reserved field names.
 */
function validateReservedFieldsInternal(payload: Record<string, unknown>): void {
  const reservedFields = new Set([SD_DIGEST, '_sd_alg', SD_DECOY, SD_LIST_KEY])

  const visit = (node: unknown, path: Array<string | number>) => {
    if (!node || typeof node !== 'object') {
      return
    }

    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      const keyPath = [...path, Array.isArray(node) ? Number(key) : key]
      if (reservedFields.has(key)) {
        throw new SdJwtError(`Reserved field name "${key}" is not allowed`, { code: 'not_allowed', path: keyPath })
      }
      visit(value, keyPath)
    }
  }

  visit(payload, [])
}

/** The configuration with `newConfig` applied over it, also within the `keyBinding` options. */
const mergeConfig = (config: SdJwtConfig, newConfig: SdJwtConfig): SdJwtConfig => ({
  ...config,
  ...newConfig,
  keyBinding: { ...config.keyBinding, ...newConfig.keyBinding },
})

/** The issue of an option or callback of the configuration that is missing or can't be used */
const invalidArgument = (argument: string, path: Array<string | number> = []) =>
  ({ code: 'invalid_argument', path, context: { argument } }) as const

/** A disclosure frame: `_sd` lists the claims to make selectively disclosable, and any other key is the frame of a claim */
const zDisclosureFrame: z.ZodType = z.lazy(() =>
  z
    .object({
      [SD_DIGEST]: z.array(z.union([z.string(), z.number()])).optional(),
      [SD_DECOY]: z.number().int().nonnegative().optional(),
    })
    .catchall(zDisclosureFrame.optional())
)

/** Rejects a disclosure frame that is not one, e.g. with an `_sd` that is not an array. */
function assertDisclosureFrame(disclosureFrame: unknown) {
  const result = parseWithSchema(zDisclosureFrame.optional(), disclosureFrame)
  if (!result.success) {
    const message = validationErrorMessage('Invalid disclosure frame', result.issues)
    throw new SdJwtError(message, invalidArgument('disclosureFrame'))
  }
}

/** Validates the hash algorithm configuration, which both instance classes share. */
function validateHashAlgorithmConfig(userConfig: SdJwtConfig): void {
  if (userConfig.hashAlg && !IANA_HASH_ALGORITHMS.includes(userConfig.hashAlg)) {
    throw new SdJwtError(`Invalid hash algorithm: ${userConfig.hashAlg}`, invalidArgument('hashAlg'))
  }
  const allowedDisclosureHashAlgorithms = userConfig.allowedDisclosureHashAlgorithms ?? DEFAULT_SECURE_HASH_ALGORITHMS
  if (userConfig.hashAlg && !allowedDisclosureHashAlgorithms.includes(userConfig.hashAlg)) {
    throw new SdJwtError(`Disallowed hash algorithm: ${userConfig.hashAlg}`, invalidArgument('hashAlg'))
  }
}

/**
 * The options the issuer-signed JWT is verified with. Its claims are verified once the disclosures are
 * processed, as a disclosure can carry a time claim too.
 */
const issuerSignedJwtVerifyOptions = (options?: VerifierOptions): JwtVerifyOptions => ({
  allowedAlgorithms: options?.allowedIssuerAlgorithms,
  allowSymmetricAlgorithms: options?.allowSymmetricAlgorithms,
  understoodCriticalParameters: options?.understoodCriticalParameters,
  checkExpirationTime: false,
  checkNotBefore: false,
  checkIssuedAt: false,
  errorMessage: 'Verify Error: Invalid JWT Signature.',
})

/** An issuer-signed JWT as it was received, and the signer it was verified with. */
type VerifiedIssuerSignature = {
  jwt: string
  signer: JwsSigner
}

/**
 * The paths of the claims in `claims` that `validated` no longer has, see `listKeys`. A claim the
 * decoded payload schema fills in is not a concern, one it removes is.
 */
const removedClaimPaths = (claims: Record<string, unknown>, validated: unknown): string[] => {
  const kept = new Set(
    validated !== null && typeof validated === 'object' ? listKeys(validated as Record<string, unknown>) : []
  )
  return listKeys(claims).filter((path) => !kept.has(path))
}

/** Signs a key binding JWT with `keyBinding.signJws`, else `signJws`. */
async function createKeyBindingJwt(userConfig: SdJwtConfig, options: KbOptions, sdHash: string) {
  const signJws = userConfig.keyBinding?.signJws ?? userConfig.signJws
  if (!signJws) {
    throw new SdJwtError('Key Binding Signer not found', invalidArgument('keyBinding.signJws', ['kbJwt']))
  }

  let signer = options.signer
  if (!signer) {
    if (!userConfig.keyBinding?.signAlg) {
      throw new SdJwtError('Key Binding sign algorithm not specified', invalidArgument('keyBinding.signAlg', ['kbJwt']))
    }
    signer = { method: 'custom', alg: userConfig.keyBinding.signAlg }
  }

  const kbJwt = new KbJwt({
    header: { typ: KB_JWT_TYP },
    payload: { ...options.payload, sd_hash: sdHash },
  })

  await kbJwt.sign({ signJws, signer })
  return kbJwt
}

/** An `SdJwt` that was not decoded or created with an issuer-signed JWT */
const missingIssuerSignedJwt = () =>
  new SdJwtError('Invalid SD JWT', { code: 'missing_value', context: { expected: 'an issuer-signed JWT' } })

/**
 * Computes the `sd_hash` over the issuer-signed JWT and disclosures of a presentation, as received.
 */
async function calculateSdHash(
  sdJwtWithoutKeyBinding: string,
  sdjwt: SdJwt<BaseSchema, BaseSchema>,
  hasher: Hasher,
  allowedHashAlgorithms: SdJwtConfig['allowedDisclosureHashAlgorithms']
) {
  if (!sdjwt.jwt?.payload) throw missingIssuerSignedJwt()
  const { _sd_alg } = getSdAlgAndPayload(sdjwt.jwt.payload, { allowedHashAlgorithms })
  return uint8ArrayToBase64Url(await hasher(sdJwtWithoutKeyBinding, _sd_alg))
}

/**
 * Verifies the key binding JWT of a presentation with `keyBinding.verifyJws`, else `verifyJws`, and that its
 * `sd_hash` is over the presentation it was received with.
 */
async function verifyKeyBindingOfPresentation({
  userConfig,
  sdjwt,
  sdJwtWithoutKeyBinding,
  cnf,
  hasher,
  nonce,
  options,
}: {
  userConfig: SdJwtConfig
  sdjwt: SdJwt<BaseSchema, BaseSchema>
  sdJwtWithoutKeyBinding: string
  cnf: JwtConfirmation | undefined
  hasher: Hasher
  nonce: string
  options?: VerifierOptions
}): Promise<VerifiedKeyBinding> {
  if (!sdjwt.kbJwt) {
    throw new SdJwtError('Key Binding JWT not exist', {
      code: 'missing_value',
      path: ['kbJwt'],
      context: { expected: 'a Key Binding JWT' },
    })
  }
  const verifyJws = userConfig.keyBinding?.verifyJws ?? userConfig.verifyJws
  if (!verifyJws) {
    throw new SdJwtError('Key Binding Verifier not found', invalidArgument('keyBinding.verifyJws', ['kbJwt']))
  }

  // Only the options of the key binding JWT and the time options apply to it: the expected issuer,
  // subject, audience, vct and maximum age, and the issuer algorithms allowed, are about the credential.
  const kb = await sdjwt.kbJwt.verifyKb({
    verifyJws,
    cnf,
    nonce,
    hasher,
    expectedAudience: options?.keyBinding?.expectedAudience,
    allowedAlgorithms: options?.keyBinding?.allowedAlgorithms,
    maxAgeSeconds: options?.keyBinding?.maxAgeSeconds,
    ...getJwtTimeValidationOptions(options),
  })

  const sdHash = await calculateSdHash(
    sdJwtWithoutKeyBinding,
    sdjwt,
    hasher,
    userConfig.allowedDisclosureHashAlgorithms
  )
  // RFC 9901 Section 7.3 step 5.g
  if (sdHash !== kb.payload.sd_hash) {
    throw new SdJwtError('Invalid sd_hash in Key Binding JWT', {
      code: 'claim_value_mismatch',
      path: ['kbJwt', 'sd_hash'],
      context: { expected: [sdHash], actual: kb.payload.sd_hash },
      details: { expected: sdHash, received: kb.payload.sd_hash },
    })
  }

  return kb
}

/**
 * Verifies `vct` against the expected value(s), the way `@owf/jose` verifies `iss`, `sub` and `aud`:
 * a credential that does not carry a `vct` does not have the expected one either.
 */
function verifyExpectedVct(claims: Record<string, unknown>, expectedVct: string | string[] | undefined) {
  if (expectedVct === undefined) return

  const expectedValues = Array.isArray(expectedVct) ? expectedVct : [expectedVct]
  const quoted = expectedValues.map((value) => `'${value}'`).join(', ')

  if (claims.vct === undefined) {
    throw new SdJwtError('Verify Error:', {
      code: 'claim_missing',
      path: ['vct'],
      message: `The token has no 'vct' claim, which is required to match the expected value ${quoted}`,
    })
  }
  if (typeof claims.vct !== 'string' || !expectedValues.includes(claims.vct)) {
    throw new SdJwtError('Verify Error:', {
      code: 'claim_value_mismatch',
      path: ['vct'],
      message: `The 'vct' claim '${String(claims.vct)}' does not match the expected value ${quoted}`,
      context: { expected: expectedValues, actual: claims.vct },
    })
  }
}

/** The claims of an SD-JWT once its disclosures are processed, and the paths of the disclosed claims. */
type DisclosedClaims = {
  claims: Record<string, unknown>

  /** The registered claims among them, validated with `zJwtPayload`. */
  registeredClaims: JwtPayload
  disclosedClaimPaths: string[]
}

/** Processes the disclosures of an SD-JWT into its claims, and validates the registered claims among them. */
async function processDisclosures(
  sdjwt: SdJwt<BaseSchema, BaseSchema>,
  hasher: Hasher,
  allowedHashAlgorithms: SdJwtConfig['allowedDisclosureHashAlgorithms']
): Promise<DisclosedClaims> {
  if (!sdjwt.jwt?.payload) throw missingIssuerSignedJwt()

  const { unpackedObj, disclosureKeymap } = await unpack(sdjwt.jwt.payload, sdjwt.disclosures ?? [], {
    hasher,
    allowedHashAlgorithms,
  })
  const claims = unpackedObj as Record<string, unknown>

  // A disclosed claim can carry a registered claim too, so they are validated after disclosure, and reported
  // as the JWT `@owf/jose` verifies, see `SdJwtError.code`
  let registeredClaims: z.infer<typeof zJwtPayload>
  try {
    registeredClaims = parseWithErrorHandling(
      zJwtPayload,
      claims,
      'Verify Error: the registered claims of the SD-JWT are not valid',
      JoseError
    )
  } catch (error) {
    throw toSdJwtError(error)
  }
  return { claims, registeredClaims, disclosedClaimPaths: Object.keys(disclosureKeymap) }
}

/**
 * Binds the signer an issuer-signed JWT was verified with to the `iss` of the claims.
 *
 * `@owf/jose` establishes the signer from the header together with the `iss` of the payload it
 * verifies, which binds a did signer to that `iss`. A selectively disclosable `iss` is only a digest in
 * that payload, so once the disclosures are processed the signer is established again with the `iss`
 * of the claims: the signer that was verified has to be the one `@owf/jose` establishes when `iss` is
 * in the clear.
 */
function assertSignerBoundToIssuer({
  jwt,
  signer,
  issuer,
  allowedSignerMethods,
}: VerifiedIssuerSignature & {
  issuer: string | undefined
  allowedSignerMethods?: ReadonlyArray<JwsSignerMethod>
}) {
  // The header as validated against the registered header parameters, which is what the signer was
  // established from when the signature was verified
  let header: ReturnType<typeof decodeJwtHeader>['header']
  let boundSigner: JwsSigner
  try {
    header = decodeJwtHeader({ jwt }).header
    boundSigner = jwsSignerFromHeader({ header, issuer, allowedSignerMethods })
  } catch (error) {
    if (!(error instanceof JoseError)) throw error
    throw new SdJwtError(`Verify Error: the signer of the issuer-signed JWT is not the issuer its 'iss' claim names.`, {
      issues: error.issues,
      cause: error,
    })
  }

  // Of all signers, only a did signer is established from `iss`
  const didUrlOf = (candidate: JwsSigner) => (candidate.method === 'did' ? candidate.didUrl : undefined)
  if (boundSigner.method !== signer.method || didUrlOf(boundSigner) !== didUrlOf(signer)) {
    throw new SdJwtError(
      `Verify Error: the issuer-signed JWT was verified as a '${signer.method}' signer, but with its 'iss' claim '${issuer}' the header identifies a '${boundSigner.method}' signer.`,
      { code: 'key_not_found', context: { kid: header.kid } }
    )
  }
}

/**
 * Verifies the claims of an SD-JWT once its disclosures are processed: no reserved names, the signer
 * of every signature against `iss`, the time claims and the maximum age, and the expected audience,
 * issuer, subject and vct.
 */
function verifyDisclosedClaims({
  claims,
  registeredClaims,
  signatures,
  options,
}: Pick<DisclosedClaims, 'claims' | 'registeredClaims'> & {
  /** The issuer-signed JWT of every signature, with the signer it was verified with. */
  signatures: ReadonlyArray<VerifiedIssuerSignature>
  options?: VerifierOptions
}) {
  // Validate that unpacked claims do not contain reserved field names
  validateReservedFieldsInternal(claims)

  for (const signature of signatures) {
    assertSignerBoundToIssuer({
      ...signature,
      issuer: registeredClaims.iss,
      allowedSignerMethods: options?.allowedIssuerSignerMethods,
    })
  }

  try {
    verifyJwtClaims(registeredClaims, {
      ...getJwtTimeValidationOptions(options),
      expectedAudience: options?.expectedAudience,
      expectedIssuer: options?.expectedIssuer,
      expectedSubject: options?.expectedSubject,
      maxAgeSeconds: options?.maxAgeSeconds,
      errorMessage: 'Verify Error:',
    })
  } catch (error) {
    throw toSdJwtError(error)
  }
  verifyExpectedVct(claims, options?.expectedVct)
}

/**
 * Rejects claims that do not have every key of `requiredClaimKeys`, with a `claim_missing` issue for each.
 * The keys are paths as `presentableKeys` returns them.
 */
function assertRequiredClaimKeys(claims: Record<string, unknown>, requiredClaimKeys: string[] | undefined) {
  const keys = listKeys(claims)
  const missingKeys = requiredClaimKeys?.filter((key) => !keys.includes(key)) ?? []
  if (missingKeys.length === 0) return

  throw new SdJwtError(`Missing required claim keys: ${missingKeys.join(', ')}`, {
    issues: missingKeys.map((key) => ({
      severity: 'error',
      code: 'claim_missing',
      path: decodePath(key),
      message: `The claim '${key}' is required`,
    })),
  })
}

/**
 * The code `safeVerify` reports for an error decoding an SD-JWT. Decoding validates the header of a JWT,
 * so an `alg` it rejects, such as `none`, is a JWT that is not valid rather than a signature that does not
 * verify. Any other error is about the SD-JWT around the JWTs, such as a hasher that throws.
 */
const decodeErrorToCode = (error: Error): VerificationErrorCode => {
  if (!(error instanceof SdJwtError)) return 'INVALID_SD_JWT'
  return error.code === 'INVALID_JWT_SIGNATURE' && !error.findIssue('invalid_crit') ? 'INVALID_JWT_FORMAT' : error.code
}

/**
 * Issues, presents and verifies SD-JWTs in compact serialization.
 *
 * The claims are validated with the `decodedPayloadSchema` the instance is created with — before they
 * are issued, and once they are disclosed — and the header with its `headerSchema`. The claims and
 * headers the instance takes and returns are typed from them. The payload as it is signed is always
 * validated with the standard SD-JWT payload schema.
 */
export class SdJwtInstance<
  HeaderSchema extends BaseSchema = typeof zSdJwtHeader,
  DecodedPayloadSchema extends BaseSchema = typeof zSdJwtDecodedPayload,
> {
  //header type
  protected type?: string

  public static readonly defaultHashAlg = 'sha-256'

  protected userConfig: SdJwtConfig = {}
  protected readonly headerSchema: HeaderSchema
  protected readonly decodedPayloadSchema: DecodedPayloadSchema

  /**
   * The schema of the payload as it is signed, with digests in place of the selectively disclosable
   * claims. It is the schema of the profile, not of a specific credential, so a profile overrides it
   * rather than it being configurable.
   */
  protected readonly signedPayloadSchema: BaseSchema = zSdJwtPayload

  constructor(options?: SdJwtInstanceOptions<HeaderSchema, DecodedPayloadSchema>) {
    const { headerSchema, decodedPayloadSchema, ...userConfig } = options ?? {}
    validateHashAlgorithmConfig(userConfig)

    this.userConfig = userConfig
    this.headerSchema = headerSchema ?? (zSdJwtHeader as BaseSchema as HeaderSchema)
    this.decodedPayloadSchema = decodedPayloadSchema ?? (zSdJwtDecodedPayload as BaseSchema as DecodedPayloadSchema)
  }

  /**
   * Validates the header of the issuer-signed JWT beyond its schema, before it is signed and once it
   * is decoded. A profile uses this to apply its own rules when the header schema was replaced by a
   * narrower one. A `JoseError` it throws is reported as a header that does not validate.
   */
  protected validateIssuerSignedJwtHeader(_header: unknown): void {
    return
  }

  /** Validates the claims with the decoded payload schema. */
  private parseClaims(claims: unknown, errorMessage: string): z.infer<DecodedPayloadSchema> {
    return parseWithErrorHandling(this.decodedPayloadSchema, claims, errorMessage, SdJwtError)
  }

  /**
   * Validates the header of the issuer-signed JWT with {@link validateIssuerSignedJwtHeader}, reporting a
   * `JoseError` it throws as the JWT that `@owf/jose` decodes.
   */
  private validateHeader(header: unknown): void {
    try {
      this.validateIssuerSignedJwtHeader(header)
    } catch (error) {
      throw toSdJwtError(error)
    }
  }

  /**
   * Validates the paths of the claims that were selectively disclosed, e.g. to reject a disclosure
   * for a claim a profile requires to be always visible. Paths are dot separated, see
   * `presentableKeys`.
   */
  protected validateDisclosedClaimPaths(_disclosedClaimPaths: string[]): void {
    return
  }

  protected get allowedHashAlgorithms() {
    return this.userConfig.allowedDisclosureHashAlgorithms ?? DEFAULT_SECURE_HASH_ALGORITHMS
  }

  protected get decodeOptions(): Omit<DecodeSdJwtOptions<HeaderSchema, BaseSchema>, 'hasher'> {
    return {
      headerSchema: this.headerSchema,
      payloadSchema: this.signedPayloadSchema,
      allowedHashAlgorithms: this.allowedHashAlgorithms,
    }
  }

  private requireHasher(): Hasher {
    if (!this.userConfig.hasher) {
      throw new SdJwtError('Hasher not found', invalidArgument('hasher'))
    }
    return this.userConfig.hasher
  }

  /** Decodes an SD-JWT with the schemas of this instance. */
  private async decodeSdJwt(encodedSdJwt: SdJwtCompact, hasher: Hasher): Promise<SdJwt<HeaderSchema, BaseSchema>> {
    const sdjwt = await SdJwt.fromEncode(encodedSdJwt, { ...this.decodeOptions, hasher })
    this.validateHeader(sdjwt.jwt?.header)
    return sdjwt
  }

  public async issue<Payload extends SdJwtIssuePayload<DecodedPayloadSchema>>(
    payload: Payload,
    disclosureFrame?: DisclosureFrame<Payload>,
    options?: SdJwtIssueOptions<HeaderSchema>
  ): Promise<SdJwtCompact> {
    const hasher = this.requireHasher()

    if (!this.userConfig.saltGenerator) {
      throw new SdJwtError('SaltGenerator not found', invalidArgument('saltGenerator'))
    }
    const signJws = this.userConfig.signJws
    if (!signJws) {
      throw new SdJwtError('Signer not found', invalidArgument('signJws'))
    }
    let signer = options?.signer
    if (!signer) {
      if (!this.userConfig.signAlg) {
        throw new SdJwtError('sign alogrithm not specified', invalidArgument('signAlg'))
      }
      signer = { method: 'custom', alg: this.userConfig.signAlg }
    }

    // Resolving the frame type of a payload typed from a schema is expensive, and nothing below needs it
    const frame = disclosureFrame as DisclosureFrame<Extensible> | undefined

    this.validateReservedFields(payload)
    assertDisclosureFrame(frame)
    this.validateDisclosureFrame(frame)

    // The claims are validated before they are packed, the same way they are once disclosed, so that an
    // SD-JWT this instance issues is one it would also accept. What is packed is the validated value.
    parseWithErrorHandling(zJwtPayload, payload, 'Unable to issue the SD-JWT, invalid claims', SdJwtError)
    const claims = this.parseClaims(payload, 'Unable to issue the SD-JWT, invalid claims') as Extensible

    // A schema may fill in a claim, but not drop one: a schema that strips the claims it does not
    // describe would otherwise issue an SD-JWT without them, and without the disclosures the frame asks for.
    const removedClaims = removedClaimPaths(payload, claims)
    if (removedClaims.length > 0) {
      throw new SdJwtError(
        `Unable to issue the SD-JWT, the decodedPayloadSchema removes the claim(s) ${removedClaims
          .map((path) => `'${path}'`)
          .join(', ')}. Use a schema that keeps the claims it does not describe, e.g. with .loose().`,
        invalidArgument('decodedPayloadSchema')
      )
    }

    const hashAlg = this.userConfig.hashAlg ?? SdJwtInstance.defaultHashAlg
    if (!this.allowedHashAlgorithms.includes(hashAlg)) {
      throw new SdJwtError(`Disallowed hash algorithm: ${hashAlg}`, invalidArgument('hashAlg'))
    }

    const { packedClaims, disclosures } = await pack(
      claims,
      frame,
      { hasher, alg: hashAlg },
      this.userConfig.saltGenerator
    )

    const optionHeader = options?.header ?? {}
    const customHeader = this.userConfig.omitTyp ? optionHeader : { typ: this.type, ...optionHeader }
    const header = { ...jwsHeaderFromSigner(signer), ...customHeader }
    const jwtPayload = {
      ...packedClaims,
      _sd_alg: frame ? hashAlg : undefined,
    }

    // Validated against the same schemas the SD-JWT is decoded with. `omitTyp` explicitly asks for a
    // header without the `typ` a profile requires, so only the header rules of an SD-JWT apply then.
    if (!this.userConfig.omitTyp) {
      this.validateHeader(header)
    }
    if ((this.headerSchema as BaseSchema) !== zSdJwtHeader) {
      parseWithErrorHandling(zSdJwtHeader, header, 'Unable to issue the SD-JWT, invalid header', SdJwtError)
    }
    const jwt = new Jwt<BaseSchema, BaseSchema>({
      header,
      payload: jwtPayload,
      headerSchema: this.userConfig.omitTyp ? zSdJwtHeader : this.headerSchema,
      payloadSchema: this.signedPayloadSchema,
    })
    await jwt.sign({ signJws, signer })

    const sdJwt = new SdJwt({
      jwt,
      disclosures,
    })

    return sdJwt.encodeSdJwt()
  }

  /**
   * Validates if the payload contains any reserved claim names. If so it will throw an error.
   * @param payload
   * @returns
   */
  protected validateReservedFields(payload: Record<string, unknown>) {
    validateReservedFieldsInternal(payload)
  }

  protected validateDisclosureFrame(_disclosureFrame?: DisclosureFrame<Extensible>) {
    return
  }

  public async present<T extends Record<string, unknown>>(
    encodedSdJwt: string,
    presentationFrame?: PresentationFrame<T>,
    options?: {
      kb?: KbOptions
    }
  ): Promise<SdJwtCompact> {
    const hasher = this.requireHasher()

    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    if (sdjwt.kbJwt) {
      throw new SdJwtError('Holder cannot present an SD-JWT with KB-JWT', { code: 'not_allowed', path: ['kbJwt'] })
    }

    const presentSdJwtWithoutKb = await sdjwt.present(presentationFrame, {
      hasher,
      allowedHashAlgorithms: this.allowedHashAlgorithms,
    })

    if (!options?.kb) {
      return presentSdJwtWithoutKb
    }

    const sdHash = await calculateSdHash(presentSdJwtWithoutKb, sdjwt, hasher, this.allowedHashAlgorithms)
    const kbJwt = await createKeyBindingJwt(this.userConfig, options.kb, sdHash)

    // The presentation without a key binding JWT ends in `~`, which is exactly what `sd_hash` is over
    return `${presentSdJwtWithoutKb}${kbJwt.encodeJwt()}`
  }

  /** Verifies the signature over the issuer-signed JWT. The claims are verified once disclosed. */
  protected async verifyIssuerSignedJwt(sdjwt: SdJwt<HeaderSchema, BaseSchema>, options?: VerifierOptions) {
    if (!sdjwt.jwt) throw missingIssuerSignedJwt()
    const verifyJws = this.userConfig.verifyJws
    if (!verifyJws) {
      throw new SdJwtError('Verifier not found', invalidArgument('verifyJws'))
    }

    const { header, signer } = await sdjwt.jwt.verify(
      { verifyJws, allowedSignerMethods: options?.allowedIssuerSignerMethods },
      issuerSignedJwtVerifyOptions(options)
    )
    return { header, signer, jwt: sdjwt.jwt.encodeJwt() }
  }

  /**
   * Verifies the claims once the disclosures are processed: the rules of the profile, the signer of the
   * issuer-signed JWT against `iss`, the time claims, the expected audience, issuer, subject and vct,
   * and the decoded payload schema.
   */
  private verifyClaims(
    { claims, registeredClaims, disclosedClaimPaths }: DisclosedClaims,
    signature: VerifiedIssuerSignature,
    options?: VerifierOptions
  ): z.infer<DecodedPayloadSchema> {
    verifyDisclosedClaims({ claims, registeredClaims, signatures: [signature], options })
    this.validateDisclosedClaimPaths(disclosedClaimPaths)

    return this.parseClaims(claims, 'Verify Error: Invalid SD JWT claims')
  }

  // This function is for verifying the SD JWT
  // If requiredClaimKeys is provided, it will check if the required claim keys are presentation in the SD JWT
  // If requireKeyBindings is true, it will check if the key binding JWT is presentation and verify it
  public async verify(
    encodedSdJwt: string,
    options?: VerifierOptions
  ): Promise<VerifiedSdJwt<HeaderSchema, DecodedPayloadSchema>> {
    const hasher = this.requireHasher()

    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    const verified = await this.verifyIssuerSignedJwt(sdjwt, options)
    const { header, signer } = verified
    const disclosed = await processDisclosures(sdjwt, hasher, this.allowedHashAlgorithms)
    const payload = this.verifyClaims(disclosed, verified, options)

    // The claims as they were disclosed: the decoded payload schema can fill in a claim that was not
    // disclosed, and strip one that was
    assertRequiredClaimKeys(disclosed.claims, options?.requiredClaimKeys)

    if (!options?.keyBinding?.nonce) {
      return { payload, header, signer }
    }

    const kb = await verifyKeyBindingOfPresentation({
      userConfig: this.userConfig,
      sdjwt,
      sdJwtWithoutKeyBinding: getSdJwtWithoutKeyBinding(encodedSdJwt),
      cnf: disclosed.registeredClaims.cnf,
      hasher,
      nonce: options.keyBinding.nonce,
      options,
    })

    return { payload, header, kb, signer }
  }

  /**
   * Safe verification that collects all errors instead of failing fast.
   * Returns a result object with either the verified data or an array of all errors.
   *
   * @param encodedSdJwt - The encoded SD-JWT to verify
   * @param options - Verification options
   * @returns A SafeVerifyResult containing either success data or collected errors
   */
  public async safeVerify(
    encodedSdJwt: string,
    options?: VerifierOptions
  ): Promise<SafeVerifyResult<VerifiedSdJwt<HeaderSchema, DecodedPayloadSchema>>> {
    const errors: VerificationError[] = []

    // Helper to add errors
    const addError = (code: VerificationErrorCode, message: string, details?: unknown) => {
      errors.push({ code, message, details })
    }

    // Check basic configuration first
    if (!this.userConfig.hasher) {
      addError('HASHER_NOT_FOUND', 'Hasher not found')
    }
    if (!this.userConfig.verifyJws) {
      addError('VERIFIER_NOT_FOUND', 'Verifier not found')
    }

    // If basic config is missing, return early
    if (errors.length > 0 || !this.userConfig.hasher) {
      return { success: false, errors }
    }

    const hasher = this.userConfig.hasher

    // Try to decode and validate the SD-JWT
    let sdjwt: SdJwt<HeaderSchema, BaseSchema> | undefined
    let verified: (VerifiedIssuerSignature & { header: z.infer<HeaderSchema>; signer: JwsSignerWithJwk }) | undefined
    let disclosed: DisclosedClaims | undefined
    let payload: z.infer<DecodedPayloadSchema> | undefined

    try {
      sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    } catch (e) {
      const error = ensureError(e)
      addError(decodeErrorToCode(error), `Failed to decode SD-JWT: ${error.message}`, error)
    }

    // Validate signature and claims, the same way `verify` does
    if (sdjwt) {
      try {
        verified = await this.verifyIssuerSignedJwt(sdjwt, options)
        disclosed = await processDisclosures(sdjwt, hasher, this.allowedHashAlgorithms)
        payload = this.verifyClaims(disclosed, verified, options)
      } catch (e) {
        const error = ensureError(e)
        addError(error instanceof SdJwtError ? error.code : 'UNKNOWN_ERROR', error.message, error)
      }
    }

    // Check required claim keys, against the claims as they were disclosed
    if (sdjwt && options?.requiredClaimKeys) {
      try {
        const keys = disclosed
          ? listKeys(disclosed.claims)
          : await sdjwt.keys({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
        const missingKeys = options.requiredClaimKeys.filter((k) => !keys.includes(k))
        if (missingKeys.length > 0) {
          addError('MISSING_REQUIRED_CLAIMS', `Missing required claim keys: ${missingKeys.join(', ')}`, { missingKeys })
        }
      } catch (e) {
        const error = ensureError(e)
        addError('UNKNOWN_ERROR', `Failed to check required claims: ${error.message}`, error)
      }
    }

    // Verify key binding if requested. It is verified once the issuer-signed JWT is and its disclosures
    // are processed, also when a claim did not verify, so that the errors of both are reported.
    let kb: VerifiedKeyBinding | undefined
    if (options?.keyBinding?.nonce && sdjwt) {
      if (!sdjwt.kbJwt) {
        addError('KEY_BINDING_JWT_MISSING', 'Key Binding JWT not exist')
      } else if (disclosed) {
        try {
          kb = await verifyKeyBindingOfPresentation({
            userConfig: this.userConfig,
            sdjwt,
            sdJwtWithoutKeyBinding: getSdJwtWithoutKeyBinding(encodedSdJwt),
            cnf: disclosed.registeredClaims.cnf,
            hasher,
            nonce: options.keyBinding.nonce,
            options,
          })
        } catch (e) {
          const error = ensureError(e)
          // The issues of the key binding JWT are below `kbJwt`, which gives them the KEY_BINDING_* codes. An
          // error thrown by the verification callback, and an option the key binding JWT cannot be verified
          // with, such as a maximum age of NaN, are classified as they are for the credential.
          const code = error instanceof SdJwtError ? error.code : 'KEY_BINDING_SIGNATURE_INVALID'
          if (code === 'KEY_BINDING_SD_HASH_INVALID') {
            addError(code, error.message, (error as SdJwtError).details)
          } else {
            addError(code, `Key binding verification failed: ${error.message}`, error)
          }
        }
      }
    }

    // Return result
    if (errors.length > 0 || !payload || !verified) {
      return { success: false, errors }
    }

    return {
      success: true,
      data: { payload, header: verified.header, signer: verified.signer, ...(kb && { kb }) },
    }
  }

  /**
   * This function is for validating the SD JWT
   * Checking signature, if provided the iat and exp when provided and return its the claims
   * @param encodedSdJwt
   * @param options
   * @returns
   */
  public async validate(
    encodedSdJwt: string,
    options?: VerifierOptions
  ): Promise<Omit<VerifiedSdJwt<HeaderSchema, DecodedPayloadSchema>, 'kb'>> {
    const hasher = this.requireHasher()

    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    const verified = await this.verifyIssuerSignedJwt(sdjwt, options)
    const disclosed = await processDisclosures(sdjwt, hasher, this.allowedHashAlgorithms)
    const payload = this.verifyClaims(disclosed, verified, options)

    return { payload, header: verified.header, signer: verified.signer }
  }

  public config(newConfig: SdJwtConfig) {
    this.userConfig = mergeConfig(this.userConfig, newConfig)
  }

  public encode(sdJwt: SdJwt<BaseSchema, BaseSchema>): SdJwtCompact {
    return sdJwt.encodeSdJwt()
  }

  public decode(encodedSdJwt: SdJwtCompact) {
    const hasher = this.requireHasher()
    return this.decodeSdJwt(encodedSdJwt, hasher)
  }

  public async keys(encodedSdJwt: SdJwtCompact) {
    const hasher = this.requireHasher()
    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    return sdjwt.keys({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }

  public async presentableKeys(encodedSdJwt: SdJwtCompact) {
    const hasher = this.requireHasher()
    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    return sdjwt.presentableKeys({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }

  public async getClaims(encodedSdJwt: SdJwtCompact) {
    const hasher = this.requireHasher()
    const sdjwt = await this.decodeSdJwt(encodedSdJwt, hasher)
    return sdjwt.getClaims({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }

  public toFlattenJson(encodedSdJwt: SdJwtCompact) {
    return FlattenJson.fromEncode(encodedSdJwt)
  }

  public toGeneralJson(encodedSdJwt: SdJwtCompact) {
    return GeneralJson.fromEncode(encodedSdJwt)
  }
}

/** A signature to add to a general JSON serialized SD-JWT. */
export type GeneralJsonSignerOptions = {
  /** The signer. `alg` is taken from it, and the header parameters that identify it are added. */
  signer: JwsSigner

  /** Header parameters to add to the protected header. */
  header?: Record<string, unknown>
}

export class SdJwtGeneralJsonInstance<ExtendedPayload extends SdJwtPayload> {
  //header type
  protected type?: string

  public static readonly defaultHashAlg = 'sha-256'

  protected userConfig: SdJwtConfig = {}

  constructor(userConfig?: SdJwtConfig) {
    if (userConfig) {
      validateHashAlgorithmConfig(userConfig)
      this.userConfig = userConfig
    }
  }

  protected get allowedHashAlgorithms() {
    return this.userConfig.allowedDisclosureHashAlgorithms ?? DEFAULT_SECURE_HASH_ALGORITHMS
  }

  protected get decodeOptions(): Omit<DecodeSdJwtOptions, 'hasher'> {
    return { allowedHashAlgorithms: this.allowedHashAlgorithms }
  }

  private requireHasher(): Hasher {
    if (!this.userConfig.hasher) {
      throw new SdJwtError('Hasher not found', invalidArgument('hasher'))
    }
    return this.userConfig.hasher
  }

  private requireSignJws(): SignJwsCallback {
    if (!this.userConfig.signJws) {
      throw new SdJwtError('Signer not found', invalidArgument('signJws'))
    }
    return this.userConfig.signJws
  }

  public async issue<Payload extends ExtendedPayload>(
    payload: Payload,
    disclosureFrame: DisclosureFrame<Payload> | undefined,
    options: {
      /** The signatures over the credential, one per signer. */
      signatures: Array<GeneralJsonSignerOptions>
    }
  ): Promise<GeneralJson> {
    const hasher = this.requireHasher()

    if (!this.userConfig.saltGenerator) {
      throw new SdJwtError('SaltGenerator not found', invalidArgument('saltGenerator'))
    }
    const signJws = this.requireSignJws()
    if (options.signatures.length === 0) {
      throw new SdJwtError('At least one signature is required', invalidArgument('signatures'))
    }

    this.validateReservedFields(payload)
    assertDisclosureFrame(disclosureFrame)
    this.validateDisclosureFrame(disclosureFrame as DisclosureFrame<Extensible> | undefined)
    // Before they are packed, as `verify` validates the claims once disclosed
    parseWithErrorHandling(zJwtPayload, payload, 'Unable to issue the SD-JWT, invalid claims', SdJwtError)

    const hashAlg = this.userConfig.hashAlg ?? SdJwtInstance.defaultHashAlg

    const { packedClaims, disclosures } = await pack(
      payload,
      disclosureFrame,
      { hasher, alg: hashAlg },
      this.userConfig.saltGenerator
    )

    const jwtPayload = {
      ...packedClaims,
      _sd_alg: disclosureFrame ? hashAlg : undefined,
    }

    // Validated as the payload and headers of an issuer-signed JWT, as `decode` validates them
    const signedPayload = parseWithErrorHandling(
      zSdJwtPayload,
      jwtPayload,
      'Unable to sign the JWT, invalid claims set',
      SdJwtError
    )
    const [first, ...rest] = options.signatures.map(({ signer, header }) => {
      const protectedHeader = parseWithErrorHandling(
        zSdJwtHeader,
        { typ: this.type, ...jwsHeaderFromSigner(signer), ...header, alg: signer.alg },
        'Unable to sign the JWT, invalid header',
        SdJwtError
      )
      // RFC 7519: the claims set of a JWT is base64url encoded
      if (protectedHeader.b64 === false) {
        throw new SdJwtError(`Unable to sign the JWT, its header sets 'b64' to false.`, {
          code: 'unsupported',
          path: ['b64'],
        })
      }
      return { protectedHeader, signer }
    })

    const { jws } = await signGeneralJws({
      payload: signedPayload,
      signatures: [first, ...rest],
      signJwsCallback: signJws,
    }).catch((error: unknown) => {
      throw toSdJwtError(error)
    })

    return new GeneralJson({
      // jose leaves the payload out only when it is detached
      payload: jws.payload as string,
      disclosures: disclosures.map((disclosure) => disclosure.encode()),
      signatures: jws.signatures.map(({ protected: protectedHeader, signature }) => ({
        protected: protectedHeader,
        signature,
      })),
    })
  }

  /**
   * Validates if the payload contains any reserved claim names. If so it will throw an error.
   * @param payload
   * @returns
   */
  protected validateReservedFields(payload: Record<string, unknown>) {
    validateReservedFieldsInternal(payload)
  }

  protected validateDisclosureFrame(_disclosureFrame?: DisclosureFrame<Extensible>) {
    return
  }

  public async present<T extends Record<string, unknown>>(
    generalJson: GeneralJson,
    presentationFrame?: PresentationFrame<T>,
    options?: {
      kb?: KbOptions
    }
  ): Promise<GeneralJson> {
    const hasher = this.requireHasher()
    const encodedSdJwt = generalJson.toEncoded(0)
    const sdjwt = await SdJwt.fromEncode(encodedSdJwt, { ...this.decodeOptions, hasher })
    if (sdjwt.kbJwt) {
      throw new SdJwtError('Holder cannot present an SD-JWT with KB-JWT', { code: 'not_allowed', path: ['kbJwt'] })
    }

    const disclosures = await sdjwt.getPresentDisclosures(presentationFrame, {
      hasher,
      allowedHashAlgorithms: this.allowedHashAlgorithms,
    })
    const encodedDisclosures = disclosures.map((d) => d.encode())
    const presentedGeneralJson = new GeneralJson({
      payload: generalJson.payload,
      disclosures: encodedDisclosures,
      signatures: generalJson.signatures,
    })

    if (!options?.kb) {
      return presentedGeneralJson
    }

    const presentSdJwtWithoutKb = await sdjwt.present(presentationFrame, {
      hasher,
      allowedHashAlgorithms: this.allowedHashAlgorithms,
    })
    const sdHash = await calculateSdHash(presentSdJwtWithoutKb, sdjwt, hasher, this.allowedHashAlgorithms)

    const kbJwt = await createKeyBindingJwt(this.userConfig, options.kb, sdHash)
    presentedGeneralJson.kb_jwt = kbJwt.encodeJwt()
    return presentedGeneralJson
  }

  // This function is for verifying the SD JWT
  // If requiredClaimKeys is provided, it will check if the required claim keys are presentation in the SD JWT
  // If requireKeyBindings is true, it will check if the key binding JWT is presentation and verify it
  public async verify(generalJson: GeneralJson, options?: VerifierOptions) {
    const hasher = this.requireHasher()

    const { payload, headers, signers, sdjwt, registeredClaims } = await this.verifyIssuerSigned(generalJson, options)

    assertRequiredClaimKeys(payload, options?.requiredClaimKeys)

    if (!options?.keyBinding?.nonce) {
      return { payload, headers, signers }
    }

    const kb = await verifyKeyBindingOfPresentation({
      userConfig: this.userConfig,
      sdjwt,
      sdJwtWithoutKeyBinding: getSdJwtWithoutKeyBinding(generalJson.toEncoded(0)),
      cnf: registeredClaims.cnf,
      hasher,
      nonce: options.keyBinding.nonce,
      options,
    })

    return { payload, headers, signers, kb }
  }

  // This function is for validating the SD JWT
  // Just checking signature and return its the claims
  public async validate(generalJson: GeneralJson, options?: VerifierOptions) {
    const { payload, headers, signers } = await this.verifyIssuerSigned(generalJson, options)
    return { payload, headers, signers }
  }

  /** Verifies the signatures and the claims as `validate` does, and returns the SD-JWT and its registered claims too. */
  private async verifyIssuerSigned(generalJson: GeneralJson, options?: VerifierOptions) {
    const hasher = this.requireHasher()
    const verifyJws = this.userConfig.verifyJws
    if (!verifyJws) {
      throw new SdJwtError('Verifier not found', invalidArgument('verifyJws'))
    }

    if (generalJson.signatures.length === 0) {
      throw new SdJwtError('Invalid JSON', {
        code: 'too_small',
        path: ['signatures'],
        context: { minimum: 1, inclusive: true, origin: 'array' },
      })
    }

    // Each signature is verified as the compact JWT it is equivalent to, so that the header is
    // validated and the algorithm policy is applied before the callback is called, the same way as
    // for a compact SD-JWT.
    const results = await Promise.all(
      generalJson.signatures.map(async ({ protected: encodedHeader, signature }) => {
        const jwt = Jwt.fromEncode(`${encodedHeader}.${generalJson.payload}.${signature}`, {
          headerSchema: zSdJwtHeader,
          payloadSchema: zSdJwtPayload,
        })
        const { header, signer } = await jwt.verify(
          { verifyJws, allowedSignerMethods: options?.allowedIssuerSignerMethods },
          issuerSignedJwtVerifyOptions(options)
        )
        return { header, signer, jwt: jwt.encodeJwt() }
      })
    )

    const encodedSdJwt = generalJson.toEncoded(0)
    const sdjwt = await SdJwt.fromEncode(encodedSdJwt, { ...this.decodeOptions, hasher })
    const { claims, registeredClaims } = await processDisclosures(sdjwt, hasher, this.allowedHashAlgorithms)
    // Every signature is bound to the `iss` of the claims, as each establishes its own signer
    verifyDisclosedClaims({ claims, registeredClaims, signatures: results, options })

    return {
      payload: claims as ExtendedPayload,
      headers: results.map((r) => r.header),
      signers: results.map((r) => r.signer),
      sdjwt,
      registeredClaims,
    }
  }

  public config(newConfig: SdJwtConfig) {
    this.userConfig = mergeConfig(this.userConfig, newConfig)
  }

  public encode(sdJwt: GeneralJson, index: number): SdJwtCompact {
    return sdJwt.toEncoded(index)
  }

  public decode(encodedSdJwt: SdJwtCompact) {
    return GeneralJson.fromEncode(encodedSdJwt)
  }

  public async keys(generalSdjwt: GeneralJson) {
    const hasher = this.requireHasher()
    const sdjwt = await SdJwt.fromEncode(generalSdjwt.toEncoded(0), { ...this.decodeOptions, hasher })
    return sdjwt.keys({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }

  public async presentableKeys(generalSdjwt: GeneralJson) {
    const hasher = this.requireHasher()
    const sdjwt = await SdJwt.fromEncode(generalSdjwt.toEncoded(0), { ...this.decodeOptions, hasher })
    return sdjwt.presentableKeys({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }

  public async getClaims(generalSdjwt: GeneralJson) {
    const hasher = this.requireHasher()
    const sdjwt = await SdJwt.fromEncode(generalSdjwt.toEncoded(0), { ...this.decodeOptions, hasher })
    return sdjwt.getClaims({ hasher, allowedHashAlgorithms: this.allowedHashAlgorithms })
  }
}

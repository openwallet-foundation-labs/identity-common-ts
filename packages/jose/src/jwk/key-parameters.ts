import {
  addValidationIssue,
  base64url,
  ecCoordinateLengths,
  mlDsaPublicKeyLengths,
  mlDsaSeedLength,
  okpKeyLengths,
  zBase64Url,
} from '@owf/identity-common'
import type z from 'zod'

/** The JWK as far as the common schema validated it. The parameters of the key type are validated here. */
type JwkParameters = { kty: string } & Record<string, unknown>

interface ParameterOptions {
  /** The object that holds the parameter: the JWK, or an entry of `oth`. */
  parameters: Record<string, unknown>
  name: string
  path?: (string | number)[]
  required?: boolean

  /** The number of bytes `subject`, a curve or an algorithm, requires. */
  length?: number
  subject?: string

  /** Whether the value is a Base64urlUInt (RFC 7518 section 2). */
  isUnsignedInteger?: boolean
}

// Maps, as `crv` and `alg` are untrusted and can be the name of a property of every object
const ecLengths = new Map<unknown, number>(Object.entries(ecCoordinateLengths))
const okpLengths = new Map<unknown, number>(Object.entries(okpKeyLengths))
const mlDsaLengths = new Map<unknown, number>(Object.entries(mlDsaPublicKeyLengths))

const addMissingIssue = (ctx: z.RefinementCtx, kty: string, name: string, path: (string | number)[] = []) =>
  addValidationIssue(ctx, {
    code: 'missing_value',
    path: [...path, name],
    message: `Expected '${name}', which a jwk with kty '${kty}' requires`,
    context: { expected: 'string' },
  })

/** Adds an issue when a parameter is missing, or is not the base64url encoding of the bytes it has to be. */
function validateParameter(ctx: z.RefinementCtx, kty: string, options: ParameterOptions) {
  const { parameters, name, path = [], required, length, subject, isUnsignedInteger } = options

  const value = parameters[name]
  if (value === undefined) {
    if (required) addMissingIssue(ctx, kty, name, path)
    return
  }

  const encoded = zBase64Url.min(1).safeParse(value)
  if (!encoded.success) {
    addValidationIssue(ctx, {
      code: 'invalid_format',
      path: [...path, name],
      message: 'Expected a non-empty unpadded base64url encoded string',
      context: { format: 'base64url' },
    })
    return
  }

  const bytes = base64url.decode(encoded.data)
  if (length !== undefined && bytes.length !== length) {
    addValidationIssue(ctx, {
      code: 'invalid_value',
      path: [...path, name],
      message: `Expected ${length} bytes for ${subject}`,
    })
  }

  if (isUnsignedInteger && bytes.length > 1 && bytes[0] === 0) {
    addValidationIssue(ctx, {
      code: 'invalid_value',
      path: [...path, name],
      message: 'Expected an integer without leading zero bytes',
    })
  }
}

/**
 * RFC 7518 section 6.2.1.1 and RFC 8037 section 2: `crv` is required. Another specification can register
 * more curves, so only a curve that is known to be one of another key type is rejected.
 */
function validateCurve(
  ctx: z.RefinementCtx,
  jwk: JwkParameters,
  lengths: ReadonlyMap<unknown, number>,
  otherLengths: ReadonlyMap<unknown, number>
) {
  if (jwk.crv === undefined) {
    addMissingIssue(ctx, jwk.kty, 'crv')
  } else if (otherLengths.has(jwk.crv)) {
    addValidationIssue(ctx, {
      code: 'invalid_value',
      path: ['crv'],
      message: `Expected a curve of kty '${jwk.kty}'`,
      context: { allowed: [...lengths.keys()] as string[] },
    })
  }
}

/** RFC 7518 section 6.2, and RFC 8812 section 3.1 for secp256k1. */
function validateEcKey(ctx: z.RefinementCtx, jwk: JwkParameters) {
  validateCurve(ctx, jwk, ecLengths, okpLengths)

  const length = ecLengths.get(jwk.crv)
  const options = { parameters: jwk, length, subject: String(jwk.crv) }
  validateParameter(ctx, jwk.kty, { ...options, name: 'x', required: true })
  // Only required for the known curves: the specification of another curve defines its parameters
  validateParameter(ctx, jwk.kty, { ...options, name: 'y', required: length !== undefined })
  validateParameter(ctx, jwk.kty, { ...options, name: 'd' })
}

/** RFC 8037 section 2. */
function validateOkpKey(ctx: z.RefinementCtx, jwk: JwkParameters) {
  validateCurve(ctx, jwk, okpLengths, ecLengths)

  const options = { parameters: jwk, length: okpLengths.get(jwk.crv), subject: String(jwk.crv) }
  validateParameter(ctx, jwk.kty, { ...options, name: 'x', required: true })
  validateParameter(ctx, jwk.kty, { ...options, name: 'd' })
}

const rsaCrtParameters = ['p', 'q', 'dp', 'dq', 'qi']

/** RFC 7518 section 6.3. */
function validateRsaKey(ctx: z.RefinementCtx, jwk: JwkParameters) {
  const options = { parameters: jwk, isUnsignedInteger: true }
  for (const name of ['n', 'e']) validateParameter(ctx, jwk.kty, { ...options, name, required: true })

  // Section 6.3.2: `d` is required for a private key, and the others are all present or all absent
  const hasCrtParameters = [...rsaCrtParameters, 'oth'].some((name) => jwk[name] !== undefined)
  for (const name of ['d', ...rsaCrtParameters]) {
    validateParameter(ctx, jwk.kty, { ...options, name, required: hasCrtParameters })
  }

  if (!Array.isArray(jwk.oth)) return

  // Section 6.3.2.7: omitted for a key with two primes
  if (jwk.oth.length === 0) {
    addValidationIssue(ctx, {
      code: 'too_small',
      path: ['oth'],
      message: 'Expected at least one other prime',
      context: { minimum: 1, inclusive: true, origin: 'array' },
    })
  }
  for (const [index, parameters] of jwk.oth.entries()) {
    for (const name of ['r', 'd', 't']) {
      validateParameter(ctx, jwk.kty, { ...options, parameters, name, path: ['oth', index], required: true })
    }
  }
}

/** RFC 9964 sections 3 to 5. The sizes are only known for ML-DSA, and `alg` can be another algorithm. */
function validateAkpKey(ctx: z.RefinementCtx, jwk: JwkParameters) {
  if (jwk.alg === undefined) addMissingIssue(ctx, jwk.kty, 'alg')

  const publicKeyLength = mlDsaLengths.get(jwk.alg)
  const options = { parameters: jwk, subject: String(jwk.alg) }
  validateParameter(ctx, jwk.kty, { ...options, name: 'pub', length: publicKeyLength, required: true })
  validateParameter(ctx, jwk.kty, {
    ...options,
    name: 'priv',
    length: publicKeyLength === undefined ? undefined : mlDsaSeedLength,
  })
}

/**
 * Validates the parameters of a JWK against its key type. A `kty` this package does not know is accepted,
 * as the meaning of its parameters is not known.
 */
export function validateKeyParameters(jwk: JwkParameters, ctx: z.RefinementCtx): void {
  switch (jwk.kty) {
    case 'EC':
      validateEcKey(ctx, jwk)
      break
    case 'OKP':
      validateOkpKey(ctx, jwk)
      break
    case 'RSA':
      validateRsaKey(ctx, jwk)
      break
    case 'oct':
      // RFC 7518 section 6.4
      validateParameter(ctx, jwk.kty, { parameters: jwk, name: 'k', required: true })
      break
    case 'AKP':
      validateAkpKey(ctx, jwk)
      break
  }
}

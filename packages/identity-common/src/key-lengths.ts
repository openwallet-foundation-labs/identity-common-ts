/**
 * The sizes in bytes of the parameters of a key, which a JWK and a COSE key have in common, by the
 * name of the curve or the algorithm.
 */

/**
 * The size of `x` and `y` of an EC key, which keep their leading zeros. The private key `d` of a JWK
 * has the same size.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-6.2
 * @see https://www.rfc-editor.org/rfc/rfc8812#section-3.1
 * @see https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
 */
export const ecCoordinateLengths = { 'P-256': 32, 'P-384': 48, 'P-521': 66, secp256k1: 32 } as const

/**
 * The size of the public key `x` and the private key `d` of an OKP key.
 *
 * @see https://www.rfc-editor.org/rfc/rfc8032#section-5
 * @see https://www.rfc-editor.org/rfc/rfc7748#section-6
 */
export const okpKeyLengths = { X25519: 32, X448: 56, Ed25519: 32, Ed448: 57 } as const

/**
 * The size of the public key `pub` of an AKP key with ML-DSA.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9964#section-5
 */
export const mlDsaPublicKeyLengths = { 'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 } as const

/**
 * The size of the private key `priv` of an AKP key, which is the seed for every ML-DSA algorithm.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9964#section-4
 */
export const mlDsaSeedLength = 32

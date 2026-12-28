import { describe, expect, test } from 'vitest'
import { validateHaipClientMetadata } from '../haip.js'

const encryptionKey = { kty: 'EC', crv: 'P-256', x: 'x', y: 'y', alg: 'ECDH-ES', use: 'enc' }
const clientMetadata: Parameters<typeof validateHaipClientMetadata>[0] = {
  vp_formats_supported: { mso_mdoc: {} },
  encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
  jwks: { keys: [encryptionKey] },
}

describe('validateHaipClientMetadata', () => {
  test('accepts metadata that follows HAIP 1.0', () => {
    expect(validateHaipClientMetadata(clientMetadata)).toEqual({ valid: true, issues: [] })
  })

  test.each([
    ['no HAIP credential format', { vp_formats_supported: { ldp_vc: {} } }, 'vp_formats_supported'],
    [
      'only one of the enc values',
      { encrypted_response_enc_values_supported: ['A256GCM'] },
      'encrypted_response_enc_values_supported',
    ],
    ['no keys', { jwks: undefined }, 'jwks'],
    ['no P-256 key', { jwks: { keys: [{ ...encryptionKey, crv: 'P-384' }] } }, 'jwks'],
    ['no alg in the key', { jwks: { keys: [{ ...encryptionKey, alg: undefined }] } }, 'jwks'],
  ])('rejects metadata with %s', (_, changes, path) => {
    expect(validateHaipClientMetadata({ ...clientMetadata, ...changes })).toMatchObject({
      valid: false,
      issues: [{ path: [path], requirement: 'HAIP 1.0 Section 5' }],
    })
  })
})

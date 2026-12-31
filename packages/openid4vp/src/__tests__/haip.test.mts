import { describe, expect, test } from 'vitest'
import { resolveOpenid4vpAuthorizationRequest } from '../authorization-request/resolve-authorization-request.js'
import { validateHaipAuthorizationRequest, validateHaipClientMetadata } from '../haip.js'

const encryptionKey = {
  kty: 'EC',
  crv: 'P-256',
  x: 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4',
  y: '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM',
  alg: 'ECDH-ES',
  use: 'enc',
}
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
    ['no credential formats', { vp_formats_supported: undefined }, 'vp_formats_supported', 'missing_value'],
    ['no HAIP credential format', { vp_formats_supported: { ldp_vc: {} } }, 'vp_formats_supported', 'invalid_value'],
    [
      'no enc values',
      { encrypted_response_enc_values_supported: undefined },
      'encrypted_response_enc_values_supported',
      'missing_value',
    ],
    [
      'only A256GCM',
      { encrypted_response_enc_values_supported: ['A256GCM'] },
      'encrypted_response_enc_values_supported',
      'invalid_value',
    ],
    [
      'only A128GCM',
      { encrypted_response_enc_values_supported: ['A128GCM'] },
      'encrypted_response_enc_values_supported',
      'invalid_value',
    ],
    ['no keys', { jwks: undefined }, 'jwks', 'missing_value'],
    ['no P-256 key', { jwks: { keys: [{ ...encryptionKey, crv: 'P-384' }] } }, 'jwks', 'invalid_value'],
    ['no alg in the key', { jwks: { keys: [{ ...encryptionKey, alg: undefined }] } }, 'jwks', 'invalid_value'],
  ])('rejects metadata with %s', (_, changes, path, code) => {
    const { valid, issues } = validateHaipClientMetadata({ ...clientMetadata, ...changes })
    expect(valid).toBe(false)
    expect(issues).toHaveLength(1)
    expect(issues).toMatchObject([{ code, path: [path], requirement: 'HAIP 1.0 Section 5' }])
  })
})

describe('validateHaipAuthorizationRequest', () => {
  type Request = Parameters<typeof validateHaipAuthorizationRequest>[0]

  const payload = {
    response_type: 'vp_token',
    response_mode: 'direct_post.jwt',
    client_id: 'x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk',
    response_uri: 'https://verifier.example/response',
    nonce: 'nonce',
    dcql_query: { credentials: [{ id: 'pid', format: 'mso_mdoc' }] },
    client_metadata: clientMetadata,
  }
  const dcApi = { response_mode: 'dc_api.jwt', response_uri: undefined }
  const byReference = { sendBy: 'reference' }

  const issuesOf = (changes: object, jar: object | undefined = byReference) =>
    validateHaipAuthorizationRequest({ authorizationRequestPayload: { ...payload, ...changes }, jar } as Request).issues
  const unsignedIssuesOf = (changes: object) =>
    validateHaipAuthorizationRequest({
      authorizationRequestPayload: { ...payload, ...changes },
      jar: undefined,
    } as Request).issues

  test('accepts requests that follow HAIP 1.0', () => {
    expect(issuesOf({})).toEqual([])
    expect(issuesOf({ dcql_query: undefined, scope: 'com.example.pid' })).toEqual([])
    expect(issuesOf(dcApi, { sendBy: 'value' })).toEqual([])
    expect(unsignedIssuesOf({ ...dcApi, client_id: undefined })).toEqual([])
  })

  test('accepts the result of resolveOpenid4vpAuthorizationRequest', async () => {
    const notCalled = () => {
      throw new Error('Not expected to be called')
    }
    const { client_id: _clientId, response_uri: _responseUri, ...dcApiPayload } = payload
    const resolved = await resolveOpenid4vpAuthorizationRequest({
      authorizationRequestPayload: { ...dcApiPayload, response_mode: 'dc_api.jwt' },
      responseMode: { type: 'dc_api', expectedOrigin: 'https://verifier.example' },
      callbacks: { verifyJws: notCalled, decryptJwe: notCalled, hash: notCalled, fetch: notCalled },
    })
    expect(validateHaipAuthorizationRequest(resolved)).toEqual({ valid: true, issues: [] })
  })

  test.each([
    ['no response mode', { response_mode: undefined }, 'missing_value', 'response_mode', '5.1'],
    ['an unencrypted response', { response_mode: 'direct_post' }, 'invalid_value', 'response_mode', '5.1'],
    ['an unencrypted DC API response', { ...dcApi, response_mode: 'dc_api' }, 'invalid_value', 'response_mode', '5.2'],
    [
      'an interactive authorization response',
      { response_mode: 'iae_post.jwt' },
      'invalid_value',
      'response_mode',
      '5.1',
    ],
    ['another client identifier prefix', { client_id: 'x509_san_dns:a.example' }, 'invalid_value', 'client_id', '5'],
    ['no DCQL query', { dcql_query: undefined, presentation_definition: {} }, 'missing_value', 'dcql_query', '5'],
    ['no client metadata', { client_metadata: undefined }, 'missing_value', 'client_metadata', '5'],
    [
      'a deviation in the client metadata',
      { client_metadata: { ...clientMetadata, jwks: undefined } },
      'missing_value',
      'client_metadata.jwks',
      '5',
    ],
  ])('rejects a signed request with %s', (_, changes, code, path, section) => {
    const issues = issuesOf(changes)
    expect(issues).toHaveLength(1)
    expect(issues).toMatchObject([
      {
        code,
        path: ['authorizationRequestPayload', ...path.split('.')],
        requirement: `HAIP 1.0 Section ${section}`,
      },
    ])
  })

  test('requires a signed request with request_uri in the redirect flow', () => {
    expect(unsignedIssuesOf({})).toMatchObject([
      { code: 'missing_value', path: ['jar'], requirement: 'HAIP 1.0 Section 5.1' },
    ])
    expect(issuesOf({}, { sendBy: 'value' })).toMatchObject([
      { code: 'invalid_value', path: ['jar', 'sendBy'], requirement: 'HAIP 1.0 Section 5.1' },
    ])
  })
})

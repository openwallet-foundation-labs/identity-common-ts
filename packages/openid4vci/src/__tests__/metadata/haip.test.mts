import { describe, expect, test } from 'vitest'
import { validateHaipIssuerMetadata } from '../../metadata/haip.js'

type IssuerMetadata = Parameters<typeof validateHaipIssuerMetadata>[0]

const configuration = {
  format: 'dc+sd-jwt',
  vct: 'https://issuer.example/pid',
  scope: 'pid',
  cryptographic_binding_methods_supported: ['jwk'],
  proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
}
const credentialIssuer: IssuerMetadata['credentialIssuer'] = {
  credential_issuer: 'https://issuer.example',
  credential_endpoint: 'https://issuer.example/credential',
  nonce_endpoint: 'https://issuer.example/nonce',
  credential_configurations_supported: { pid: configuration },
}
const authorizationServer: IssuerMetadata['authorizationServers'][number] = {
  issuer: 'https://issuer.example',
  token_endpoint: 'https://issuer.example/token',
  authorization_endpoint: 'https://issuer.example/authorize',
  pushed_authorization_request_endpoint: 'https://issuer.example/par',
  code_challenge_methods_supported: ['S256'],
  dpop_signing_alg_values_supported: ['ES256'],
  authorization_response_iss_parameter_supported: true,
  token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
}

const issuePaths = (
  issuer: Partial<IssuerMetadata['credentialIssuer']>,
  server: Partial<IssuerMetadata['authorizationServers'][number]> = {}
) =>
  validateHaipIssuerMetadata({
    credentialIssuer: { ...credentialIssuer, ...issuer },
    authorizationServers: [{ ...authorizationServer, ...server }],
  }).issues.map(({ path }) => path.join('.'))

const withConfiguration = (changes: object) => ({
  credential_configurations_supported: { pid: { ...configuration, ...changes } },
})

describe('validateHaipIssuerMetadata', () => {
  test('accepts metadata that follows HAIP 1.0', () => {
    expect(validateHaipIssuerMetadata({ credentialIssuer, authorizationServers: [authorizationServer] })).toEqual({
      valid: true,
      issues: [],
    })
  })

  test('reports the requirement of a deviation', () => {
    expect(
      validateHaipIssuerMetadata({
        credentialIssuer: { ...credentialIssuer, nonce_endpoint: undefined },
        authorizationServers: [authorizationServer],
      })
    ).toMatchObject({
      valid: false,
      issues: [{ severity: 'error', code: 'missing_value', requirement: 'HAIP 1.0 Section 4.1' }],
    })
  })

  const configurationPath = 'credentialIssuer.credential_configurations_supported'
  test.each([
    ['no HAIP credential format', withConfiguration({ format: 'jwt_vc_json' }), configurationPath],
    ['no scope', withConfiguration({ scope: undefined }), `${configurationPath}.pid.scope`],
    [
      'no ES256 for key proofs',
      withConfiguration({ proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['EdDSA'] } } }),
      `${configurationPath}.pid.proof_types_supported.jwt.proof_signing_alg_values_supported`,
    ],
  ])('rejects a credential issuer with %s', (_, issuer, path) => {
    expect(issuePaths(issuer)).toEqual([path])
  })

  test('does not require a nonce endpoint without key binding', () => {
    expect(
      issuePaths({
        nonce_endpoint: undefined,
        ...withConfiguration({ cryptographic_binding_methods_supported: undefined, proof_types_supported: undefined }),
      })
    ).toEqual([])
  })

  test.each([
    [{ dpop_signing_alg_values_supported: undefined }, 'dpop_signing_alg_values_supported'],
    [{ code_challenge_methods_supported: ['plain'] }, 'code_challenge_methods_supported'],
    [{ code_challenge_methods_supported: undefined }, 'code_challenge_methods_supported'],
    [{ pushed_authorization_request_endpoint: undefined }, 'pushed_authorization_request_endpoint'],
    [{ authorization_response_iss_parameter_supported: undefined }, 'authorization_response_iss_parameter_supported'],
    [{ token_endpoint_auth_methods_supported: ['none'] }, 'token_endpoint_auth_methods_supported'],
    [
      { client_attestation_pop_signing_alg_values_supported: ['ES384'] },
      'client_attestation_pop_signing_alg_values_supported',
    ],
  ])('rejects an authorization server with %o', (server, member) => {
    expect(issuePaths({}, server)).toEqual([`authorizationServers.0.${member}`])
  })

  test.each([
    ['dpop_signing_alg_values_supported', []],
    ['code_challenge_methods_supported', ['plain']],
    ['authorization_response_iss_parameter_supported', false],
  ])('tells an absent %s from one with an invalid value', (member, invalid) => {
    const codes = (value: unknown) =>
      validateHaipIssuerMetadata({
        credentialIssuer,
        authorizationServers: [{ ...authorizationServer, [member]: value }],
      }).issues.map(({ code }) => code)

    expect(codes(undefined)).toEqual(['missing_value'])
    expect(codes(invalid)).toEqual(['invalid_value'])
  })

  test('does not require PAR and iss without an authorization endpoint', () => {
    expect(
      issuePaths(
        {},
        {
          authorization_endpoint: undefined,
          pushed_authorization_request_endpoint: undefined,
          authorization_response_iss_parameter_supported: undefined,
        }
      )
    ).toEqual([])
  })

  test('requires an authorization server with the authorization code grant', () => {
    const preAuthorizedCodeOnly = {
      ...authorizationServer,
      grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'],
      code_challenge_methods_supported: undefined,
    }
    expect(issuePaths({}, preAuthorizedCodeOnly)).toEqual(['authorizationServers'])
    expect(
      validateHaipIssuerMetadata({
        credentialIssuer,
        authorizationServers: [preAuthorizedCodeOnly, authorizationServer],
      }).valid
    ).toBe(true)
  })
})

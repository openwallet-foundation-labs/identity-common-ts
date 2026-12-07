import { describe, expect, test } from 'vitest'
import { parseAccessTokenRequest } from '../../access-token/parse-access-token-request'
import { Oauth2ServerErrorResponseError } from '../../error/Oauth2ServerErrorResponseError'
import type { AuthorizationServerMetadata } from '../../index'
import {
  authorizationCodeGrantIdentifier,
  clientCredentialsGrantIdentifier,
  preAuthorizedCodeGrantIdentifier,
  refreshTokenGrantIdentifier,
} from '../../z-grant-type'

const baseAuthorizationServerMetadata = {
  issuer: 'https://oauth2-auth-server.com',
  token_endpoint: 'https://oauth2-auth-server.com/token',
} satisfies AuthorizationServerMetadata

function oauth2ErrorOf(parse: () => unknown) {
  try {
    parse()
  } catch (error) {
    expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
    return error as Oauth2ServerErrorResponseError
  }
  throw new Error('Expected an Oauth2ServerErrorResponseError to be thrown')
}

describe('Parse Access Token Request', () => {
  // RFC 6749 Section 5.2: error_description is one line, without the issues
  test('handles invalid structure', () => {
    const error = oauth2ErrorOf(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {},
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    )

    expect(error.errorResponse).toEqual({
      error: 'invalid_request',
      error_description: 'Error occurred during validation of authorization request.',
    })
    expect(error.message).toContain('\n  - ')
  })

  // RFC 6749 Section 5.2: error_description only allows printable ASCII without '"' and '\'
  test('handles unknown grant_type, without the grant type of the request in the error', () => {
    const error = oauth2ErrorOf(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: 'something "unknown"\n',
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    )

    expect(error.errorResponse).toEqual({
      error: 'unsupported_grant_type',
      error_description: 'The grant type is not supported',
    })
    expect(error.message).not.toContain('something')
  })

  test('handles unknown grant_type not in grant_types_supported, without the grant type of the request in the error', () => {
    const error = oauth2ErrorOf(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: 'something "unknown"\n',
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
        authorizationServerMetadata: {
          ...baseAuthorizationServerMetadata,
          grant_types_supported: [authorizationCodeGrantIdentifier],
        },
      })
    )

    expect(error.errorResponse).toEqual({
      error: 'unsupported_grant_type',
      error_description: `The grant type is not supported by the authorization server. Supported grant types are: ${authorizationCodeGrantIdentifier}`,
    })
    expect(error.message).not.toContain('something')
  })

  test('handles missing pre-authorized_code for pre-auth grant_type', () => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(`Missing required 'pre-authorized_code' for grant type '${preAuthorizedCodeGrantIdentifier}'`)
  })

  test('handles missing code for authorization_code grant_type', () => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(`Missing required 'code' for grant type '${authorizationCodeGrantIdentifier}'`)
  })

  test('handles invalid DPoP header value', () => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'something',
        },
        request: {
          headers: new Headers({
            DPoP: ['ey.ey.S', 'ey.ey.S'] as unknown as string,
          }),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(`Request contains a 'DPoP' header, but the value is not a valid DPoP jwt`)
  })

  test('handles pre authorized code grant', () => {
    expect(
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'pre-auth',
          tx_code: 'tx-code-value',
        },
        request: {
          headers: new Headers({}),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toEqual({
      accessTokenRequest: {
        grant_type: preAuthorizedCodeGrantIdentifier,
        'pre-authorized_code': 'pre-auth',
        tx_code: 'tx-code-value',
      },
      grant: {
        grantType: preAuthorizedCodeGrantIdentifier,
        preAuthorizedCode: 'pre-auth',
        txCode: 'tx-code-value',
      },
      dpopJwt: undefined,
      pkceCodeVerifier: undefined,
    })
  })

  test('handles authorized code grant', () => {
    expect(
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'auth-code',
          code_verifier: 'hello',
        },
        request: {
          headers: new Headers({
            DPoP: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.dpop',
            'OAuth-Client-Attestation':
              'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation',
            'OAuth-Client-Attestation-PoP':
              'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation-pop',
          }),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toEqual({
      accessTokenRequest: {
        grant_type: authorizationCodeGrantIdentifier,
        code: 'auth-code',
        code_verifier: 'hello',
      },
      grant: {
        grantType: authorizationCodeGrantIdentifier,
        code: 'auth-code',
      },
      clientAttestation: {
        clientAttestationJwt:
          'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation',
        clientAttestationPopJwt:
          'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation-pop',
      },
      dpop: {
        jwt: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.dpop',
      },
      pkceCodeVerifier: 'hello',
    })
  })

  test('handles refresh token grant', () => {
    expect(
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'mamma-mia',
        },
        request: {
          headers: new Headers({}),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toEqual({
      accessTokenRequest: {
        grant_type: refreshTokenGrantIdentifier,
        refresh_token: 'mamma-mia',
      },
      grant: {
        grantType: refreshTokenGrantIdentifier,
        refreshToken: 'mamma-mia',
      },
      dpopJwt: undefined,
      pkceCodeVerifier: undefined,
    })
  })

  test('handles client credentials grant', () => {
    const dpopJwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.dpop'

    expect(
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: clientCredentialsGrantIdentifier,
          scope: 'read write',
          resource: 'https://api.example.com',
        },
        request: {
          headers: new Headers({ DPoP: dpopJwt }),
          method: 'POST',
          url: 'https://request.com/token',
        },
        authorizationServerMetadata: {
          ...baseAuthorizationServerMetadata,
          grant_types_supported: [clientCredentialsGrantIdentifier],
        },
      })
    ).toEqual({
      accessTokenRequest: {
        grant_type: clientCredentialsGrantIdentifier,
        scope: 'read write',
        resource: 'https://api.example.com',
      },
      grant: {
        grantType: clientCredentialsGrantIdentifier,
      },
      dpop: { jwt: dpopJwt },
      pkceCodeVerifier: undefined,
    })
  })

  test('rejects client credentials grant not in grant_types_supported', () => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: clientCredentialsGrantIdentifier,
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
        authorizationServerMetadata: {
          ...baseAuthorizationServerMetadata,
          grant_types_supported: [authorizationCodeGrantIdentifier],
        },
      })
    ).toThrow(
      new Oauth2ServerErrorResponseError({
        error: 'unsupported_grant_type',
        error_description: `The grant type is not supported by the authorization server. Supported grant types are: ${authorizationCodeGrantIdentifier}`,
      })
    )
  })

  test('handles invalid dpop jwt', () =>
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'auth-code',
          code_verifier: 'hello',
        },
        request: {
          headers: new Headers({
            DPoP: 'random',
            'OAuth-Client-Attestation':
              'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation',
            'OAuth-Client-Attestation-PoP':
              'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation-pop',
          }),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(
      new Oauth2ServerErrorResponseError({
        error: 'invalid_dpop_proof',
        error_description: `Request contains a 'DPoP' header, but the value is not a valid DPoP jwt`,
      })
    ))

  test('handles invalid client attestation jwt', () =>
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'auth-code',
          code_verifier: 'hello',
        },
        request: {
          headers: new Headers({
            'OAuth-Client-Attestation': 'something',
            'OAuth-Client-Attestation-PoP':
              'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.client-attestation-pop',
          }),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(
      new Oauth2ServerErrorResponseError({
        error: 'invalid_client',
        error_description:
          'Request contains client attestation header, but the values are not valid client attestation and client attestation PoP header.',
      })
    ))

  test('rejects grant type not in grant_types_supported', () => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'pre-auth',
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
        authorizationServerMetadata: {
          ...baseAuthorizationServerMetadata,
          grant_types_supported: [authorizationCodeGrantIdentifier],
        },
      })
    ).toThrow('The grant type is not supported by the authorization server')
  })

  test('accepts grant type when in grant_types_supported', () => {
    const result = parseAccessTokenRequest({
      accessTokenRequest: {
        grant_type: preAuthorizedCodeGrantIdentifier,
        'pre-authorized_code': 'pre-auth',
      },
      request: {
        headers: new Headers(),
        method: 'POST',
        url: 'https://request.com/token',
      },
      authorizationServerMetadata: {
        ...baseAuthorizationServerMetadata,
        grant_types_supported: [preAuthorizedCodeGrantIdentifier, authorizationCodeGrantIdentifier],
      },
    })

    expect(result.grant.grantType).toBe(preAuthorizedCodeGrantIdentifier)
  })

  test('uses RFC 8414 default grant_types_supported when not specified in metadata', () => {
    // authorization_code should be accepted (in default)
    const result = parseAccessTokenRequest({
      accessTokenRequest: {
        grant_type: authorizationCodeGrantIdentifier,
        code: 'auth-code',
      },
      request: {
        headers: new Headers(),
        method: 'POST',
        url: 'https://request.com/token',
      },
      authorizationServerMetadata: baseAuthorizationServerMetadata,
    })

    expect(result.grant.grantType).toBe(authorizationCodeGrantIdentifier)

    // pre-authorized_code should be rejected (not in default)
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'pre-auth',
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
        authorizationServerMetadata: baseAuthorizationServerMetadata,
      })
    ).toThrow('The grant type is not supported by the authorization server')
  })

  test('does not validate grant_types_supported when authorizationServerMetadata is not provided', () => {
    const result = parseAccessTokenRequest({
      accessTokenRequest: {
        grant_type: preAuthorizedCodeGrantIdentifier,
        'pre-authorized_code': 'pre-auth',
      },
      request: {
        headers: new Headers(),
        method: 'POST',
        url: 'https://request.com/token',
      },
    })

    expect(result.grant.grantType).toBe(preAuthorizedCodeGrantIdentifier)
  })

  // RFC 9396 Section 6: a form-encoded token request carries authorization_details as a JSON string
  test('parses JSON-encoded authorization_details', () => {
    const authorizationDetails = [{ type: 'openid_credential', locations: ['https://issuer.example.com'] }]
    const result = parseAccessTokenRequest({
      accessTokenRequest: {
        grant_type: preAuthorizedCodeGrantIdentifier,
        'pre-authorized_code': 'pre-auth',
        authorization_details: JSON.stringify(authorizationDetails),
      },
      request: {
        headers: new Headers(),
        method: 'POST',
        url: 'https://request.com/token',
      },
    })

    expect(result.accessTokenRequest.authorization_details).toEqual(authorizationDetails)
  })

  test.each([
    ['invalid JSON', '['],
    ['a JSON object', '{"type":"openid_credential"}'],
    ['a detail without a type', [{}]],
    ['non-array locations', [{ type: 'openid_credential', locations: 'https://issuer.example.com' }]],
    ['locations with a non-string member', [{ type: 'openid_credential', locations: [1] }]],
  ])('rejects authorization_details with %s', (_description, authorizationDetails) => {
    expect(() =>
      parseAccessTokenRequest({
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'pre-auth',
          authorization_details: authorizationDetails,
        },
        request: {
          headers: new Headers(),
          method: 'POST',
          url: 'https://request.com/token',
        },
      })
    ).toThrow(Oauth2ServerErrorResponseError)
  })
})

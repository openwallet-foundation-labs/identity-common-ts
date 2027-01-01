import { calculateJwkThumbprint, type Jwk } from '@owf/jose'
import * as jose from 'jose'
import { describe, expect, test } from 'vitest'
import {
  verifyAuthorizationCodeAccessTokenRequest,
  verifyClientCredentialsAccessTokenRequest,
  verifyPreAuthorizedCodeAccessTokenRequest,
  verifyRefreshTokenAccessTokenRequest,
} from '../../access-token/verify-access-token-request'
import { createClientAttestationJwt } from '../../client-attestation/client-attestation'
import { createClientAttestationPopJwt } from '../../client-attestation/client-attestation-pop'
import { SupportedClientAuthenticationMethod } from '../../client-authentication'
import { Oauth2ErrorCodes } from '../../common/z-oauth2-error'
import { createDpopJwt } from '../../dpop/dpop'
import type { AuthorizationServerMetadata } from '../../metadata/authorization-server/z-authorization-server-metadata'
import { PkceCodeChallengeMethod } from '../../pkce'
import type { VerifyRequestClientAuthentication } from '../../verify-client-authentication'
import {
  authorizationCodeGrantIdentifier,
  preAuthorizedCodeGrantIdentifier,
  refreshTokenGrantIdentifier,
} from '../../z-grant-type'
import { callbacks, getSignJwsCallback, testAttester } from '../util.mjs'

const request = {
  headers: new Headers(),
  method: 'POST',
  url: 'https://request.com/token',
} as const

const authorizationServerMetadata = {
  issuer: 'https://server.com',
  token_endpoint: 'https://server.com/token',
} satisfies AuthorizationServerMetadata

describe('Verify Pre Authorized Code Access Token Request', () => {
  test('handles pre authorized code not matching', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello',
        request,
      })
    ).rejects.toThrow(`Invalid 'pre-authorized_code' provided`)
  })

  test('handles tx code not expected but provided', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
          tx_code: 'not-expected',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
          txCode: 'not-expected',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
      })
    ).rejects.toThrow(`Request contains 'tx_code' that was not expected`)
  })

  test('handles tx code not provided but expected', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        expectedTxCode: 'expected',
        request,
      })
    ).rejects.toThrow(`Missing required 'tx_code' in request`)
  })

  test('handles tx code provided and expected but not matching', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
          tx_code: 'provided-tx-code',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
          txCode: 'provided-tx-code',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        expectedTxCode: 'expected',
        request,
      })
    ).rejects.toThrow(`Invalid 'tx_code' provided`)
  })

  test('handles pre authorized code expired', async () => {
    const now = new Date()
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        preAuthorizedCodeExpiresAt: new Date(now.getTime() - 100),
        now,
      })
    ).rejects.toThrow(`Expired 'pre-authorized_code' provided`)
  })

  test('handles code_verifier expected but not provided', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        pkce: {
          codeChallenge: 'someting',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toThrow(`Missing required 'code_verifier' in access token request`)
  })

  test('handles code_verifier expected but not provided', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        pkce: {
          codeChallenge: 'someting',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toThrow(`Missing required 'code_verifier' in access token request`)
  })

  test('returns invalid_grant when code_verifier provided but no code_challenge bound to the grant', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
          code_verifier: 'something',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: `Unexpected 'code_verifier' in access token request, no code challenge is bound to the grant`,
      },
    })
  })

  test('handles code_verifier not matching with code_challenge', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        pkce: {
          codeVerifier: 'something',
          codeChallenge: 'something-else',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: 'The code_verifier does not match the code_challenge.',
      },
    })
  })

  test('handles dpop expected but not provided', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        dpop: {
          required: true,
        },
      })
    ).rejects.toThrow('Missing required DPoP proof')
  })

  test('handles dpop provided but not valid', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request: {
          ...request,
          headers: new Headers({
            DPoP: 'ey',
          }),
        },
        dpop: {
          required: true,
          jwt: 'ey',
        },
      })
    ).rejects.toThrow('Unable to parse the JWS, a compact JWS must consist of exactly three parts')
  })

  test('handles client attestation provided but not valid', async () => {
    await expect(
      verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'hello2',
        },
        grant: {
          grantType: preAuthorizedCodeGrantIdentifier,
          preAuthorizedCode: 'hello2',
        },
        callbacks,
        expectedPreAuthorizedCode: 'hello2',
        request,
        clientAuthentication: {
          method: SupportedClientAuthenticationMethod.ClientAttestationJwt,
          allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
          clientAttestationJwt: 'something',
          clientAttestationPopJwt: 'something-else',
        },
      })
    ).rejects.toThrow(
      'Error verifying client attestation. Unable to parse the JWS, a compact JWS must consist of exactly three parts'
    )
  })

  test('handles valid pre-authorized code access token request', async () => {
    const dpopPrivateJwk = {
      kty: 'EC',
      d: 'UxBOEoXuH9qlZ0Bo2E1sCuZDkAzVl99eenarvWMrgH0',
      crv: 'P-256',
      x: 'BvowcNvKitnPOIU7EQSP6mvHG46mqJp1iVEeaHRkzMQ',
      y: 'h2kx9opNMxfK1_mcx2t5SIPf-kg4oNXS77tBxDvy1TM',
    }
    const { d, ...dpopPublicJwk } = dpopPrivateJwk

    const dpopJwt = await createDpopJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopPrivateJwk]),
      },
      request,
      signer: {
        method: 'jwk',
        publicJwk: dpopPublicJwk,
        alg: 'ES256',
      },
    })
    const now = new Date()

    const { dpop } = await verifyPreAuthorizedCodeAccessTokenRequest({
      authorizationServerMetadata,
      accessTokenRequest: {
        grant_type: preAuthorizedCodeGrantIdentifier,
        code: 'hello2',
        code_verifier: 'something',
        tx_code: 'some-tx-code',
      },
      grant: {
        grantType: preAuthorizedCodeGrantIdentifier,
        preAuthorizedCode: 'hello2',
        txCode: 'some-tx-code',
      },
      callbacks,
      expectedPreAuthorizedCode: 'hello2',
      expectedTxCode: 'some-tx-code',
      // 1 minute
      preAuthorizedCodeExpiresAt: new Date(now.getTime() + 60000),
      now,
      request: {
        ...request,
        headers: new Headers({
          DPoP: dpopJwt,
        }),
      },
      dpop: {
        required: true,
        jwt: dpopJwt,
        allowedSigningAlgs: ['ES256'],
      },
      pkce: {
        codeChallenge: 'something',
        codeVerifier: 'something',
        codeChallengeMethod: PkceCodeChallengeMethod.Plain,
      },
    })

    expect(dpop).toEqual({
      jwk: dpopPublicJwk,
      jwkThumbprint: 'VyMJnrA8aEQPnpDn0kCkNIkjfQgt94xDbK0N1O9Os_4',
    })
  })
})

describe('Verify Authorization Code Access Token Request', () => {
  test('handles authorization code not matching', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello',
        request,
      })
    ).rejects.toThrow(`Invalid 'code' provided`)
  })

  // RFC 6749 §4.1.3: the redirect_uri must be identical to the one of the authorization request
  test('verifies the redirect_uri against the one of the authorization request', async () => {
    const verify = (redirectUri?: string) =>
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: { grant_type: authorizationCodeGrantIdentifier, code: 'hello', redirect_uri: redirectUri },
        grant: { grantType: authorizationCodeGrantIdentifier, code: 'hello' },
        callbacks,
        expectedCode: 'hello',
        expectedRedirectUri: 'https://wallet.example/cb',
        request,
      })

    await expect(verify('https://attacker.example/cb')).rejects.toMatchObject({
      errorResponse: { error: Oauth2ErrorCodes.InvalidGrant },
      message: expect.stringContaining(`Invalid 'redirect_uri' provided`),
    })
    await expect(verify('https://wallet.example/cb/')).rejects.toThrow(`Invalid 'redirect_uri' provided`)
    await expect(verify()).rejects.toThrow(`Missing required 'redirect_uri' in access token request`)
    await expect(verify('https://wallet.example/cb')).resolves.toBeDefined()
  })

  test('handles authorization code expired', async () => {
    const now = new Date()
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
        codeExpiresAt: new Date(now.getTime() - 100),
        now,
      })
    ).rejects.toThrow(`Expired 'code' provided`)
  })

  test('handles code_verifier expected but not provided', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
        pkce: {
          codeChallenge: 'someting',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toThrow(`Missing required 'code_verifier' in access token request`)
  })

  test('returns invalid_grant when code_verifier expected but not provided', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
        pkce: {
          codeChallenge: 'someting',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: `Missing required 'code_verifier' in access token request`,
      },
    })
  })

  test('returns invalid_grant when code_verifier provided but no code_challenge bound to the grant', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
          code_verifier: 'something',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: `Unexpected 'code_verifier' in access token request, no code challenge is bound to the grant`,
      },
    })
  })

  test('handles code_verifier not matching with code_challenge', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
        pkce: {
          codeVerifier: 'something',
          codeChallenge: 'something-else',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: 'The code_verifier does not match the code_challenge.',
      },
    })
  })

  test('handles dpop expected but not provided', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request,
        dpop: {
          required: true,
        },
      })
    ).rejects.toThrow('Missing required DPoP proof')
  })

  test('handles dpop provided but not valid', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request: {
          ...request,
          headers: new Headers({
            DPoP: 'ey',
          }),
        },
        dpop: {
          required: true,
          jwt: 'ey',
        },
      })
    ).rejects.toThrow('Unable to parse the JWS, a compact JWS must consist of exactly three parts')
  })

  test('handles client attestation provided but not valid', async () => {
    await expect(
      verifyAuthorizationCodeAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        grant: {
          grantType: authorizationCodeGrantIdentifier,
          code: 'hello2',
        },
        callbacks,
        expectedCode: 'hello2',
        request: {
          ...request,
          headers: new Headers({
            DPoP: 'ey',
          }),
        },

        clientAuthentication: {
          method: SupportedClientAuthenticationMethod.ClientAttestationJwt,
          allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
          clientAttestationJwt: 'something',
          clientAttestationPopJwt: 'something-else',
        },
      })
    ).rejects.toThrow(
      'Error verifying client attestation. Unable to parse the JWS, a compact JWS must consist of exactly three parts'
    )
  })

  test('handles valid authorization code request', async () => {
    const dpopPrivateJwk = {
      kty: 'EC',
      d: 'UxBOEoXuH9qlZ0Bo2E1sCuZDkAzVl99eenarvWMrgH0',
      crv: 'P-256',
      x: 'BvowcNvKitnPOIU7EQSP6mvHG46mqJp1iVEeaHRkzMQ',
      y: 'h2kx9opNMxfK1_mcx2t5SIPf-kg4oNXS77tBxDvy1TM',
    }
    const { d, ...dpopPublicJwk } = dpopPrivateJwk

    const dpopJwt = await createDpopJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopPrivateJwk]),
      },
      request,
      signer: {
        method: 'jwk',
        publicJwk: dpopPublicJwk,
        alg: 'ES256',
      },
    })

    const now = new Date()

    const { dpop } = await verifyAuthorizationCodeAccessTokenRequest({
      authorizationServerMetadata,
      accessTokenRequest: {
        grant_type: authorizationCodeGrantIdentifier,
        code: 'hello2',
        code_verifier: 'something',
      },
      grant: {
        grantType: authorizationCodeGrantIdentifier,
        code: 'hello2',
      },
      callbacks,
      expectedCode: 'hello2',
      request: {
        ...request,
        headers: new Headers({
          DPoP: dpopJwt,
        }),
      },
      // 1 minute
      codeExpiresAt: new Date(now.getTime() + 60000),
      now,
      dpop: {
        required: true,
        jwt: dpopJwt,
        allowedSigningAlgs: ['ES256'],
      },
      pkce: {
        codeChallenge: 'something',
        codeVerifier: 'something',
        codeChallengeMethod: PkceCodeChallengeMethod.Plain,
      },
    })

    expect(dpop).toEqual({ jwk: dpopPublicJwk, jwkThumbprint: 'VyMJnrA8aEQPnpDn0kCkNIkjfQgt94xDbK0N1O9Os_4' })
  })
})

describe('Verify Refresh Token Access Token Request', () => {
  test('handles refresh token not matching', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello',
        request,
      })
    ).rejects.toThrow(`Invalid 'refresh_token' provided`)
  })

  test('handles refresh token expired', async () => {
    const now = new Date()
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request,
        refreshTokenExpiresAt: new Date(now.getTime() - 100),
        now,
      })
    ).rejects.toThrow(`Expired 'refresh_token' provided`)
  })

  test('handles code_verifier expected but not provided', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request,
        pkce: {
          codeChallenge: 'something',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toThrow(`Missing required 'code_verifier' in access token request`)
  })

  test('returns invalid_grant when code_verifier provided but no code_challenge bound to the grant', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
          code_verifier: 'something',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request,
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: `Unexpected 'code_verifier' in access token request, no code challenge is bound to the grant`,
      },
    })
  })

  test('handles code_verifier not matching with code_challenge', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request,
        pkce: {
          codeVerifier: 'something',
          codeChallenge: 'something-else',
          codeChallengeMethod: PkceCodeChallengeMethod.Plain,
        },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: 'The code_verifier does not match the code_challenge.',
      },
    })
  })

  test('handles dpop expected but not provided', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request,
        dpop: {
          required: true,
        },
      })
    ).rejects.toThrow('Missing required DPoP proof')
  })

  test('handles dpop provided but not valid', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request: {
          ...request,
          headers: new Headers({
            DPoP: 'ey',
          }),
        },
        dpop: {
          required: true,
          jwt: 'ey',
        },
      })
    ).rejects.toThrow('Unable to parse the JWS, a compact JWS must consist of exactly three parts')
  })

  test('handles client attestation provided but not valid', async () => {
    await expect(
      verifyRefreshTokenAccessTokenRequest({
        authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: refreshTokenGrantIdentifier,
          refresh_token: 'hello2',
        },
        grant: {
          grantType: refreshTokenGrantIdentifier,
          refreshToken: 'hello2',
        },
        callbacks,
        expectedRefreshToken: 'hello2',
        request: {
          ...request,
          headers: new Headers({
            DPoP: 'ey',
          }),
        },

        clientAuthentication: {
          method: SupportedClientAuthenticationMethod.ClientAttestationJwt,
          allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
          clientAttestationJwt: 'something',
          clientAttestationPopJwt: 'something-else',
        },
      })
    ).rejects.toThrow(
      'Error verifying client attestation. Unable to parse the JWS, a compact JWS must consist of exactly three parts'
    )
  })

  test('handles valid authorization code request', async () => {
    const dpopPrivateJwk = {
      kty: 'EC',
      d: 'UxBOEoXuH9qlZ0Bo2E1sCuZDkAzVl99eenarvWMrgH0',
      crv: 'P-256',
      x: 'BvowcNvKitnPOIU7EQSP6mvHG46mqJp1iVEeaHRkzMQ',
      y: 'h2kx9opNMxfK1_mcx2t5SIPf-kg4oNXS77tBxDvy1TM',
    }
    const { d, ...dpopPublicJwk } = dpopPrivateJwk

    const dpopJwt = await createDpopJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopPrivateJwk]),
      },
      request,
      signer: {
        method: 'jwk',
        publicJwk: dpopPublicJwk,
        alg: 'ES256',
      },
    })

    const now = new Date()

    const { dpop } = await verifyRefreshTokenAccessTokenRequest({
      authorizationServerMetadata,
      accessTokenRequest: {
        grant_type: refreshTokenGrantIdentifier,
        code: 'hello2',
        code_verifier: 'something',
      },
      grant: {
        grantType: refreshTokenGrantIdentifier,
        refreshToken: 'hello2',
      },
      callbacks,
      expectedRefreshToken: 'hello2',
      request: {
        ...request,
        headers: new Headers({
          DPoP: dpopJwt,
        }),
      },
      // 1 minute
      refreshTokenExpiresAt: new Date(now.getTime() + 60000),
      now,
      dpop: {
        required: true,
        jwt: dpopJwt,
        allowedSigningAlgs: ['ES256'],
      },
      pkce: {
        codeChallenge: 'something',
        codeVerifier: 'something',
        codeChallengeMethod: PkceCodeChallengeMethod.Plain,
      },
    })

    expect(dpop).toEqual({ jwk: dpopPublicJwk, jwkThumbprint: 'VyMJnrA8aEQPnpDn0kCkNIkjfQgt94xDbK0N1O9Os_4' })
  })
})

describe('Verify Client Credentials Access Token Request', () => {
  test('verifies the DPoP proof', async () => {
    const dpopPrivateJwk = {
      kty: 'EC',
      d: 'UxBOEoXuH9qlZ0Bo2E1sCuZDkAzVl99eenarvWMrgH0',
      crv: 'P-256',
      x: 'BvowcNvKitnPOIU7EQSP6mvHG46mqJp1iVEeaHRkzMQ',
      y: 'h2kx9opNMxfK1_mcx2t5SIPf-kg4oNXS77tBxDvy1TM',
    }
    const { d, ...dpopPublicJwk } = dpopPrivateJwk

    const dpopJwt = await createDpopJwt({
      callbacks: { ...callbacks, signJws: getSignJwsCallback([dpopPrivateJwk]) },
      request,
      signer: { method: 'jwk', publicJwk: dpopPublicJwk, alg: 'ES256' },
    })

    const { dpop } = await verifyClientCredentialsAccessTokenRequest({
      authorizationServerMetadata,
      callbacks,
      request: { ...request, headers: new Headers({ DPoP: dpopJwt }) },
      dpop: { required: true, jwt: dpopJwt, allowedSigningAlgs: ['ES256'] },
    })

    expect(dpop).toEqual({ jwk: dpopPublicJwk, jwkThumbprint: 'VyMJnrA8aEQPnpDn0kCkNIkjfQgt94xDbK0N1O9Os_4' })
  })

  test('requires a client attestation when it is required', async () => {
    await expect(
      verifyClientCredentialsAccessTokenRequest({
        authorizationServerMetadata,
        callbacks,
        request,
        clientAuthentication: {
          method: 'anonymous',
          allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
        },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidClient,
        error_description: expect.stringContaining('missing or not supported'),
      },
    })
  })
})

describe('Verify client instance key of Access Token Request', () => {
  async function generateEs256Key() {
    const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
    return {
      privateJwk: (await jose.exportJWK(privateKey)) as Jwk,
      publicJwk: (await jose.exportJWK(publicKey)) as Jwk,
    }
  }

  // A new client attestation (for example after the previous one expired) with a PoP signed by the instance key
  async function createClientAttestation(instance: Awaited<ReturnType<typeof generateEs256Key>>) {
    const signJws = getSignJwsCallback([instance.privateJwk])
    const clientAttestationJwt = await createClientAttestationJwt({
      callbacks: { signJws },
      clientId: 'wallet',
      confirmation: { jwk: instance.publicJwk },
      expiresAt: new Date(Date.now() + 3600 * 1000),
      signer: testAttester.signer,
    })
    const clientAttestationPopJwt = await createClientAttestationPopJwt({
      callbacks: { signJws, generateRandom: callbacks.generateRandom },
      authorizationServer: authorizationServerMetadata.issuer,
      clientAttestation: clientAttestationJwt,
    })
    return {
      method: SupportedClientAuthenticationMethod.ClientAttestationJwt as const,
      allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
      clientAttestationJwt,
      clientAttestationPopJwt,
    }
  }

  const refreshTokenRequest = (clientAuthentication: VerifyRequestClientAuthentication) =>
    verifyRefreshTokenAccessTokenRequest({
      authorizationServerMetadata,
      accessTokenRequest: { grant_type: refreshTokenGrantIdentifier, refresh_token: 'hello' },
      grant: { grantType: refreshTokenGrantIdentifier, refreshToken: 'hello' },
      callbacks,
      expectedRefreshToken: 'hello',
      request,
      clientAuthentication,
    })

  test('returns the thumbprint of the client instance key, and accepts a new client attestation for it', async () => {
    const instance = await generateEs256Key()

    const first = await refreshTokenRequest(await createClientAttestation(instance))
    const confirmationJwkThumbprint = first.clientAuthentication?.clientAttestation?.confirmationJwkThumbprint
    expect(confirmationJwkThumbprint).toEqual(
      await calculateJwkThumbprint({
        hashAlgorithm: 'sha-256',
        hashCallback: callbacks.hash,
        jwk: instance.publicJwk,
      })
    )

    const second = await refreshTokenRequest({
      ...(await createClientAttestation(instance)),
      expectedConfirmationJwkThumbprint: confirmationJwkThumbprint,
    })
    expect(second.clientAuthentication?.clientAttestation?.confirmationJwkThumbprint).toEqual(confirmationJwkThumbprint)
  })

  test('rejects a client attestation for another client instance key', async () => {
    const first = await refreshTokenRequest(await createClientAttestation(await generateEs256Key()))

    await expect(
      refreshTokenRequest({
        ...(await createClientAttestation(await generateEs256Key())),
        expectedConfirmationJwkThumbprint: first.clientAuthentication?.clientAttestation?.confirmationJwkThumbprint,
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: Oauth2ErrorCodes.InvalidClient,
        error_description: expect.stringContaining(
          'does not match the expected jwk thumbprint. Use the same client instance key for all requests.'
        ),
      },
    })
  })

  test('requires a client attestation when a client instance key is expected', async () => {
    await expect(
      refreshTokenRequest({
        method: 'anonymous',
        allowedMethods: ['anonymous'],
        expectedConfirmationJwkThumbprint: 'thumbprint',
      })
    ).rejects.toThrow('Missing required client attestation in request')
  })
})

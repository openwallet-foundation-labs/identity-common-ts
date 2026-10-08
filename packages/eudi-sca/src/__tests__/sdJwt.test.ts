import { ES256 } from '@owf/crypto'
import { decodeJwt, type Jwk, type JwsSigner, type SignJwsCallback, type VerifyJwsCallback, verifyJwt } from '@owf/jose'
import { KbJwt, SdJwtError } from '@sd-jwt/core'
import { expect, suite, test, vi } from 'vitest'
import { AuthenticationMethodsReferences } from '../responseClaims'
import { createKbJwt } from '../sdJwt'

suite('createKbJwt', () => {
  const mockHasher = vi.fn().mockResolvedValue(new Uint8Array([4, 5, 6]))
  const mockGetRandomValues = vi.fn().mockReturnValue(new Uint8Array([1, 2, 3]))
  const mockSignJws = vi.fn().mockResolvedValue({ signature: 'mockedSignature', signerJwk: { kty: 'EC' } })

  const baseOptions = {
    responseMode: 'direct_post',
    displayLocale: 'en-US',
    amr: [AuthenticationMethodsReferences.Pin, AuthenticationMethodsReferences.BiometricsStrong],
    transactionData: 'testTransactionData',
    transactionDataHashingAlgorithm: 'SHA-256',
    metadataIntegrity: 'metadataIntegrityValue',
    requestIntegrity: 'requestIntegrityValue',
    walletInsanceVersion: '1.0.0',
  }

  const mockCtx = {
    hasher: mockHasher,
    getRandomValues: mockGetRandomValues,
    signJws: mockSignJws,
    signer: { method: 'custom', alg: 'ES256' } as const,
  }

  test('creates KB-JWT with combined claims', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
        name: 'John Doe',
      },
    })

    const signSpy = vi.spyOn(kbJwt, 'sign')
    signSpy.mockResolvedValue('mockedJwt')

    const options = {
      ...baseOptions,
      kbJwt: kbJwt,
    }

    await createKbJwt(options, mockCtx)

    expect(signSpy).toHaveBeenCalledWith({ signJws: mockSignJws, signer: mockCtx.signer })
    expect(kbJwt.payload).toEqual({
      iat: expect.any(Number),
      aud: 'test-audience',
      nonce: 'test-nonce',
      sd_hash: 'test-sd-hash',
      jti: 'AQID',
      response_mode: 'direct_post',
      display_locale: 'en-US',
      amr: [AuthenticationMethodsReferences.Pin, AuthenticationMethodsReferences.BiometricsStrong],
      transaction_data_hash: 'BAUG',
      transaction_data_hash_alg: 'SHA-256',
      metadata_integrity: 'metadataIntegrityValue',
      request_integrity: 'requestIntegrityValue',
      walletInstanceVersion: '1.0.0',
      sub: 'user123',
      name: 'John Doe',
    })

    signSpy.mockRestore()
  })

  test('rejects a KB-JWT without a payload when it is signed, as its required claims are missing', async () => {
    const kbJwt = new KbJwt({ header: { typ: 'kb+jwt' } })

    const error = await createKbJwt({ ...baseOptions, kbJwt }, mockCtx).catch((error) => error)
    expect(error.issues.map((issue: { path: string[] }) => issue.path.join('.')).sort()).toEqual([
      'kbJwt.aud',
      'kbJwt.iat',
      'kbJwt.nonce',
      'kbJwt.sd_hash',
    ])
  })

  test('returns an unsigned KB-JWT without a payload with the response claims', async () => {
    const kbJwt = new KbJwt({ header: { typ: 'kb+jwt' } })

    const result = await createKbJwt(
      { ...baseOptions, kbJwt },
      { hasher: mockHasher, getRandomValues: mockGetRandomValues }
    )

    expect((result as KbJwt).payload).toMatchObject({ jti: 'AQID', transaction_data_hash: 'BAUG' })
  })

  test('throws error when duplicate claims exist', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        jti: 'duplicateJti',
      },
    })

    const options = {
      ...baseOptions,
      kbJwt: kbJwt,
    }

    await expect(createKbJwt(options, mockCtx)).rejects.toThrow(
      'Duplicate claims found in both responseClaims and in the payload of the kbJwt: [jti]'
    )
  })

  test('returns unsigned KB-JWT when no signer is provided', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
        name: 'John Doe',
      },
    })

    const options = {
      ...baseOptions,
      kbJwt: kbJwt,
    }

    const ctxWithoutSigner = {
      hasher: mockHasher,
      getRandomValues: mockGetRandomValues,
    }

    const result = await createKbJwt(options, ctxWithoutSigner)

    expect(result).toBeInstanceOf(KbJwt)
    expect((result as KbJwt).payload).toEqual({
      iat: expect.any(Number),
      aud: 'test-audience',
      nonce: 'test-nonce',
      sd_hash: 'test-sd-hash',
      jti: 'AQID',
      response_mode: 'direct_post',
      display_locale: 'en-US',
      amr: [AuthenticationMethodsReferences.Pin, AuthenticationMethodsReferences.BiometricsStrong],
      transaction_data_hash: 'BAUG',
      transaction_data_hash_alg: 'SHA-256',
      metadata_integrity: 'metadataIntegrityValue',
      request_integrity: 'requestIntegrityValue',
      walletInstanceVersion: '1.0.0',
      sub: 'user123',
      name: 'John Doe',
    })
  })

  test('handles different authentication methods', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
      },
    })

    const optionsWithDifferentAmr = {
      ...baseOptions,
      amr: [AuthenticationMethodsReferences.HardwareSecuredKey, AuthenticationMethodsReferences.SoftwareSecuredKey],
      kbJwt: kbJwt,
    }

    await createKbJwt(optionsWithDifferentAmr, mockCtx)

    expect(kbJwt.payload).toEqual(
      expect.objectContaining({
        amr: [AuthenticationMethodsReferences.HardwareSecuredKey, AuthenticationMethodsReferences.SoftwareSecuredKey],
      })
    )
  })

  test('handles different response modes', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
      },
    })

    const optionsWithDifferentMode = {
      ...baseOptions,
      responseMode: 'query',
      kbJwt: kbJwt,
    }

    await createKbJwt(optionsWithDifferentMode, mockCtx)

    expect(kbJwt.payload).toEqual(
      expect.objectContaining({
        response_mode: 'query',
      })
    )
  })

  test('handles different locales', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
      },
    })

    const optionsWithDifferentLocale = {
      ...baseOptions,
      displayLocale: 'fr-FR',
      kbJwt: kbJwt,
    }

    await createKbJwt(optionsWithDifferentLocale, mockCtx)

    expect(kbJwt.payload).toEqual(
      expect.objectContaining({
        display_locale: 'fr-FR',
      })
    )
  })

  test('handles different hashing algorithms', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: 'kb+jwt',
        alg: 'ES256',
      },
      payload: {
        iat: Math.floor(Date.now() / 1000),
        aud: 'test-audience',
        nonce: 'test-nonce',
        sd_hash: 'test-sd-hash',
        sub: 'user123',
      },
    })

    const optionsWithDifferentAlgorithm = {
      ...baseOptions,
      transactionDataHashingAlgorithm: 'SHA-512',
      kbJwt: kbJwt,
    }

    await createKbJwt(optionsWithDifferentAlgorithm, mockCtx)

    expect(kbJwt.payload).toEqual(
      expect.objectContaining({
        transaction_data_hash_alg: 'SHA-512',
      })
    )
    expect(mockHasher).toHaveBeenCalledWith('testTransactionData', 'SHA-512')
  })
})

suite('createKbJwt signing', async () => {
  const { privateKey, publicKey } = await ES256.generateKeyPair()
  const holderJwk = publicKey as Jwk
  const sign = await ES256.getSigner(privateKey)
  const verify = await ES256.getVerifier(publicKey)

  const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({
    signature: await sign(signingInput),
    signerJwk: holderJwk,
  })
  const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
    (await verify(signingInput, signature)) ? { verified: true, signerJwk: holderJwk } : { verified: false }

  const signer: JwsSigner = { method: 'jwk', alg: 'ES256', publicJwk: holderJwk }

  const kbJwtPayload = { iat: 1_777_636_800, aud: 'https://verifier.example', nonce: 'nonce-1', sd_hash: 'sd-hash-1' }

  const options = (payload: typeof kbJwtPayload) => ({
    responseMode: 'direct_post',
    displayLocale: 'en-US',
    amr: [AuthenticationMethodsReferences.Pin, AuthenticationMethodsReferences.BiometricsStrong],
    transactionData: 'testTransactionData',
    transactionDataHashingAlgorithm: 'SHA-256',
    metadataIntegrity: 'metadataIntegrityValue',
    requestIntegrity: 'requestIntegrityValue',
    walletInsanceVersion: '1.0.0',
    kbJwt: new KbJwt({ header: { typ: 'kb+jwt' }, payload }),
  })

  const ctx = (signJwsCallback: SignJwsCallback = signJws) => ({
    hasher: async () => new Uint8Array([4, 5, 6]),
    getRandomValues: () => new Uint8Array([1, 2, 3]),
    signJws: signJwsCallback,
    signer,
  })

  test('returns a compact key binding JWT that verifies with the key of the signer', async () => {
    const kbJwt = await createKbJwt(options(kbJwtPayload), ctx())

    const verified = await verifyJwt({ jwt: kbJwt as string, verifyJwsCallback: verifyJws, signer })

    expect(verified.signer.publicJwk).toEqual(holderJwk)
  })

  test('signs the claims of the key binding JWT together with the response claims', async () => {
    const kbJwt = await createKbJwt(options(kbJwtPayload), ctx())

    expect(decodeJwt({ jwt: kbJwt as string }).payload).toEqual({
      ...kbJwtPayload,
      jti: 'AQID',
      response_mode: 'direct_post',
      display_locale: 'en-US',
      amr: ['pin', 'bio_strong'],
      transaction_data_hash: 'BAUG',
      transaction_data_hash_alg: 'SHA-256',
      metadata_integrity: 'metadataIntegrityValue',
      request_integrity: 'requestIntegrityValue',
      walletInstanceVersion: '1.0.0',
    })
  })

  test('signs with typ kb+jwt and the alg of the signer', async () => {
    const kbJwt = await createKbJwt(options(kbJwtPayload), ctx())

    expect(decodeJwt({ jwt: kbJwt as string }).header).toEqual({ typ: 'kb+jwt', alg: 'ES256' })
  })

  test('gives the signJws callback the signer it was given', async () => {
    const signers: JwsSigner[] = []

    await createKbJwt(
      options(kbJwtPayload),
      ctx((callbackSigner, context) => {
        signers.push(callbackSigner)
        return signJws(callbackSigner, context)
      })
    )

    expect(signers).toEqual([signer])
  })

  test('rejects signing a key binding JWT without sd_hash', async () => {
    const { sd_hash: _, ...withoutSdHash } = kbJwtPayload

    // The type requires sd_hash, which a caller that is not type checked can still leave out
    const signing = createKbJwt(options(withoutSdHash as typeof kbJwtPayload), ctx())

    await expect(signing).rejects.toBeInstanceOf(SdJwtError)
    await expect(signing).rejects.toMatchObject({ issues: [{ code: 'missing_value', path: ['kbJwt', 'sd_hash'] }] })
  })
})

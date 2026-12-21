import Crypto from 'node:crypto'
import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import { JoseError } from '@owf/jose'
import { decodeStatusListJwt, StatusList, StatusListError, signStatusListJwt } from '@owf/token-status-list'
import { type DisclosureFrame, SdJwtError, SdJwtInstance } from '@sd-jwt/core'
import { SignJWT } from 'jose'
import { describe, expect, test, vi } from 'vitest'
import z from 'zod'
import { SdJwtVcInstance } from '..'
import type { SdJwtVcPayload } from '../sd-jwt-vc-payload'
import { createTestKey } from './helpers/keys'

const iss = 'ExampleIssuer'
const vct = 'ExampleCredentialType'
const iat = Math.floor(Date.now() / 1000)

const issuerKeyPair = Crypto.generateKeyPairSync('ed25519')
const { privateKey } = issuerKeyPair

//create a separate keypair for the status list
const statusListKeyPair = Crypto.generateKeyPairSync('ed25519')
const statusListPrivateKey = statusListKeyPair.privateKey

//TODO: to simulate a hosted status list, use the same approach as in vct.test.ts

const createSignerVerifier = () => {
  const { signJws, verifyJws } = createTestKey(issuerKeyPair)
  return { signJws, verifyJws }
}

const signStatusList = (
  key: Crypto.KeyObject,
  statusList: StatusList,
  claims: Record<string, unknown>,
  typ = 'statuslist+jwt'
) =>
  new SignJWT({
    ...claims,
    status_list: { bits: statusList.getBitsPerStatus(), lst: base64url.encode(statusList.compressStatusListToBytes()) },
  })
    .setProtectedHeader({ alg: 'EdDSA', typ })
    .sign(key)

const statusListJwt = await signStatusList(statusListPrivateKey, new StatusList([0, 1, 0, 0, 0, 0, 1, 1], 1), {
  iss: 'https://example.com',
  sub: 'https://example.com/status-list',
  iat,
})

/** A plain SD-JWT issuer with the `typ` of an SD-JWT VC: it does not apply the SD-JWT VC rules on what may be disclosed. */
class SdJwtVcIssuer extends SdJwtInstance {
  protected type = 'dc+sd-jwt'
}

describe('App', () => {
  test('Example', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwt = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
    })

    const claims = {
      firstname: 'John',
    }
    const disclosureFrame = {
      _sd: ['firstname', 'iss'],
    }

    const expectedPayload: SdJwtVcPayload = { iat, iss, vct, ...claims }
    const encodedSdjwt = sdjwt.issue(expectedPayload, disclosureFrame as unknown as DisclosureFrame<SdJwtVcPayload>)
    await expect(encodedSdjwt).rejects.toThrowError()
  })

  test('rejects a disclosure frame that makes vct#integrity selectively disclosable', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwt = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
    })

    const payload: SdJwtVcPayload = { iat, iss, vct, 'vct#integrity': 'sha256-example' }
    const disclosureFrame = { _sd: ['vct#integrity'] } as unknown as DisclosureFrame<SdJwtVcPayload>
    await expect(sdjwt.issue(payload, disclosureFrame)).rejects.toThrowError('Cannot disclose protected field')
  })

  test.each([
    ['iss', iss],
    ['nbf', iat],
    ['exp', iat + 3600],
    ['cnf', { jwk: { kty: 'OKP', crv: 'Ed25519', x: 'x' } }],
    ['vct#integrity', 'sha256-example'],
    ['aka_vcts', ['urn:example:other-type']],
  ])('rejects a credential in which %s was selectively disclosed', async (claim, value) => {
    const { signJws, verifyJws } = createSignerVerifier()
    const config = {
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256' as const,
      saltGenerator: generateSalt,
    }
    // A plain SD-JWT issuer does not apply the SD-JWT VC rule, so it can make a protected claim disclosable
    const issuer = new SdJwtVcIssuer(config)
    const sdjwt = new SdJwtVcInstance(config)
    const payload: SdJwtVcPayload = { iat, iss, vct, [claim]: value, nested: { [claim]: value } }

    // The same claim inside a disclosable object is not protected
    const control = await issuer.issue(payload, {
      nested: { _sd: [claim] },
    } as unknown as DisclosureFrame<SdJwtVcPayload>)
    await expect(sdjwt.verify(control)).resolves.toHaveProperty('payload')
    await expect(sdjwt.safeVerify(control)).resolves.toMatchObject({ success: true })

    const credential = await issuer.issue(payload, { _sd: [claim] } as unknown as DisclosureFrame<SdJwtVcPayload>)
    await expect(sdjwt.verify(credential)).rejects.toMatchObject({
      code: 'INVALID_SD_JWT',
      issues: [expect.objectContaining({ code: 'not_allowed', path: [claim] })],
    })
    const result = await sdjwt.safeVerify(credential)
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_SD_JWT'])
  })

  test('rejects a credential in which vct was selectively disclosed, as its issuer-signed payload has no vct', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const config = { signJws, signAlg: 'EdDSA', verifyJws, hasher: digest, saltGenerator: generateSalt }
    const issuer = new SdJwtVcIssuer(config)
    const sdjwt = new SdJwtVcInstance(config)
    const credential = await issuer.issue({ iat, iss, vct }, { _sd: ['vct'] })

    await expect(sdjwt.verify(credential)).rejects.toMatchObject({
      code: 'INVALID_JWT_FORMAT',
      cause: expect.any(JoseError),
      issues: [expect.objectContaining({ code: 'missing_value', path: ['vct'] })],
    })
    const result = await sdjwt.safeVerify(credential)
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_FORMAT'])
  })

  test('rejects an empty vct', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const config = { signJws, signAlg: 'EdDSA', verifyJws, hasher: digest, saltGenerator: generateSalt }

    await expect(new SdJwtVcInstance(config).issue({ iat, iss, vct: '' })).rejects.toMatchObject({
      issues: [expect.objectContaining({ code: 'too_small', path: ['vct'] })],
    })
  })

  test('accepts a status of another mechanism than a status list, and validates a status_list (SD-JWT VC draft 28 Section 2.2.2.3)', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwt = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue({ iat, iss, vct, status: { other_mechanism: { id: 1 } } })
    await expect(sdjwt.verify(credential)).resolves.toMatchObject({
      payload: { status: { other_mechanism: { id: 1 } } },
    })
    await expect(
      sdjwt.issue({ iat, iss, vct, status: { status_list: { idx: -1, uri: 'https://example.com/status-list' } } })
    ).rejects.toMatchObject({ issues: [expect.objectContaining({ path: ['status', 'status_list', 'idx'] })] })
  })

  test('a narrower header schema does not accept a credential whose typ is not that of an SD-JWT VC', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const config = { signJws, signAlg: 'EdDSA', verifyJws, hasher: digest, saltGenerator: generateSalt }
    class JwtIssuer extends SdJwtInstance {
      protected type = 'JWT'
    }
    const credential = await new JwtIssuer(config).issue({ iat, iss, vct })
    const sdjwt = new SdJwtVcInstance({
      ...config,
      headerSchema: z.object({ alg: z.string(), typ: z.string() }).loose(),
    })

    await expect(sdjwt.verify(credential)).rejects.toEqual(
      expect.objectContaining({ issues: expect.arrayContaining([expect.objectContaining({ code: 'invalid_typ' })]) })
    )
    const result = await sdjwt.safeVerify(credential)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_FORMAT'])
  })

  test('rejects a credential in which status was selectively disclosed', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const config = {
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256' as const,
      saltGenerator: generateSalt,
      status: { fetchStatusList: statusListFetcher },
    }
    const issuer = new SdJwtVcIssuer(config)
    const sdjwt = new SdJwtVcInstance(config)
    const status = { status_list: { idx: 0, uri: 'https://example.com/status-list' } }
    const payload: SdJwtVcPayload = { iat, iss, vct, status }
    const credential = await issuer.issue(payload, { _sd: ['status'] } as unknown as DisclosureFrame<SdJwtVcPayload>)

    await expect(sdjwt.verify(credential)).rejects.toMatchObject({
      code: 'INVALID_SD_JWT',
      issues: [expect.objectContaining({ code: 'not_allowed', path: ['status'] })],
    })
    const result = await sdjwt.safeVerify(credential)
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_SD_JWT'])
    expect(statusListFetcher).not.toHaveBeenCalled()
  })

  test.each([
    ['status', { status: { _sd: ['status_list'] } }],
    ['cnf', { cnf: { _sd: ['jwk'] } }],
    ['cnf', { cnf: { keys: { _sd: [0] } } }],
    ['aka_vcts', { aka_vcts: { _sd: [0] } }],
  ])('rejects a credential in which a part of %s is selectively disclosable', async (claim, frame) => {
    const { signJws, verifyJws } = createSignerVerifier()
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const config = {
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256' as const,
      saltGenerator: generateSalt,
      status: { fetchStatusList: statusListFetcher },
    }
    const issuer = new SdJwtVcIssuer(config)
    const sdjwt = new SdJwtVcInstance(config)
    const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'x' }
    const payload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      status: { status_list: { idx: 0, uri: 'https://example.com/status-list' } },
      cnf: { jwk, keys: [jwk, jwk] },
      aka_vcts: ['urn:example:other-type'],
    }
    const disclosureFrame = frame as unknown as DisclosureFrame<SdJwtVcPayload>

    await expect(sdjwt.issue(payload, disclosureFrame)).rejects.toThrowError('Cannot disclose protected field')

    // Refused whether the holder reveals the part or withholds it
    const credential = await issuer.issue(payload, disclosureFrame)
    for (const presentation of [credential, await issuer.present(credential, {})]) {
      await expect(sdjwt.verify(presentation)).rejects.toMatchObject({
        code: 'INVALID_SD_JWT',
        issues: [expect.objectContaining({ code: 'not_allowed', path: [claim] })],
      })
      const result = await sdjwt.safeVerify(presentation)
      expect(result.success).toBe(false)
      expect(result.errors?.map((e) => e.code)).toContain('INVALID_SD_JWT')
    }

    // Also reported when the signature does not verify, from the issuer-signed claims alone
    const rejecting = new SdJwtVcInstance({ ...config, verifyJws: () => ({ verified: false as const }) })
    const failed = await rejecting.safeVerify(credential)
    expect(failed.errors).toContainEqual(
      expect.objectContaining({
        code: 'INVALID_SD_JWT',
        details: expect.objectContaining({ issues: [expect.objectContaining({ code: 'not_allowed', path: [claim] })] }),
      })
    )
    // The same claim without selectively disclosable parts is not reported
    const control = await rejecting.safeVerify(await issuer.issue(payload, {}))
    expect(control.success).toBe(false)
    expect(control.errors?.map((e) => e.code)).not.toContain('INVALID_SD_JWT')
  })

  // SD-JWT VC draft 23, Section 2.2.1: the typ of an SD-JWT VC MUST be dc+sd-jwt, which replaced vc+sd-jwt
  test.each([['statuslist+jwt'], ['vc+sd-jwt'], ['JWT'], [undefined]])(
    'rejects a JWT of the issuer with the typ %s, as it is no SD-JWT VC',
    async (typ) => {
      const { signJws, verifyJws } = createSignerVerifier()
      // An SD-JWT VC issuer refuses these headers, a plain SD-JWT issuer does not
      const issuer = new SdJwtVcIssuer({ signJws, signAlg: 'EdDSA', hasher: digest, saltGenerator: generateSalt })
      const statusListFetcher = vi.fn(async () => statusListJwt)
      const vctFetcher = vi.fn(async () => undefined)
      const sdjwt = new SdJwtVcInstance({
        verifyJws,
        hasher: digest,
        status: { fetchStatusList: statusListFetcher },
        loadTypeMetadataFormat: true,
        vctFetcher,
      })
      const credential = await issuer.issue(
        { iat, iss, vct, status: { status_list: { idx: 0, uri: 'https://example.com/status-list' } } },
        undefined,
        { header: { typ } }
      )

      const invalidTyp = { issues: [expect.objectContaining({ code: 'invalid_typ', path: ['typ'] })] }
      await expect(sdjwt.verify(credential)).rejects.toMatchObject(invalidTyp)
      const result = await sdjwt.safeVerify(credential)
      expect(result.success ? [] : result.errors.map((e) => e.code)).toEqual(['INVALID_JWT_FORMAT'])
      await expect(sdjwt.getVct(credential)).rejects.toMatchObject(invalidTyp)
      expect(statusListFetcher).not.toHaveBeenCalled()
      expect(vctFetcher).not.toHaveBeenCalled()
    }
  )

  // SD-JWT VC draft 23, Section 2.2.1: the issuer MUST include the typ header
  test('refuses to issue without the typ header', async () => {
    const { signJws } = createSignerVerifier()
    const issuer = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      hasher: digest,
      saltGenerator: generateSalt,
      omitTyp: true,
    })

    await expect(issuer.issue({ iat, iss, vct })).rejects.toThrowError(
      "An SD-JWT-VC must have the typ header 'dc+sd-jwt', so omitTyp is not allowed"
    )
  })

  // RFC 7515 Section 4.1.9: the typ may carry the application/ prefix, and media types are case-insensitive
  test.each([['application/dc+sd-jwt'], ['DC+SD-JWT']])('accepts the typ %s', async (typ) => {
    const { signJws, verifyJws } = createSignerVerifier()
    const issuer = new SdJwtVcInstance({ signJws, signAlg: 'EdDSA', hasher: digest, saltGenerator: generateSalt })
    const sdjwt = new SdJwtVcInstance({ verifyJws, hasher: digest })
    // The header is typed with the typ as the schema expects it, not in the other forms it accepts
    const credential = await issuer.issue({ iat, iss, vct }, undefined, { header: { typ: typ as 'dc+sd-jwt' } })

    await expect(sdjwt.verify(credential)).resolves.toMatchObject({ header: { typ } })
    await expect(sdjwt.safeVerify(credential)).resolves.toMatchObject({ success: true })
  })
})

describe('Revocation', () => {
  const { signJws, verifyJws } = createSignerVerifier()
  const sdjwt = new SdJwtVcInstance({
    signJws,
    signAlg: 'EdDSA',
    verifyJws,
    hasher: digest,
    hashAlg: 'sha-256',
    saltGenerator: generateSalt,
    status: {
      fetchStatusList(_uri: string) {
        // we emulate fetching the status list from the uri. Validation of the JWT is not done here in the test but should be done in the implementation.
        return Promise.resolve(statusListJwt)
      },
      // validate(status: number) {
      //   // we are only accepting status 0
      //   if (status === 0) return Promise.resolve();
      //   throw new Error('Status is not valid');
      // },
      // the status list is signed with its own key, so it is verified with that key
      verifyJws: createTestKey(statusListKeyPair).verifyJws,
    },
  })

  test('reports a status list that cannot be fetched as STATUS_LIST_FETCH_FAILED, with a fetch_failed issue', async () => {
    const uri = 'https://example.com/status-list'
    // How Node.js fetch fails when the host does not resolve
    const fetchError = Object.assign(new TypeError('fetch failed'), {
      cause: new Error('getaddrinfo ENOTFOUND example.com'),
    })
    const unavailable = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: async () => {
          throw fetchError
        },
      },
    })
    const encoded = await unavailable.issue({ iat, iss, vct, status: { status_list: { uri, idx: 0 } } })
    const message = 'The status list could not be fetched: fetch failed (getaddrinfo ENOTFOUND example.com)'

    const details = {
      uri,
      issues: [
        {
          code: 'fetch_failed',
          message: 'fetch failed (getaddrinfo ENOTFOUND example.com)',
          context: { type: 'statusList', url: uri, failure: 'request' },
        },
      ],
    }

    // The message lists the issues below its first line
    await expect(unavailable.verify(encoded)).rejects.toMatchObject({
      code: 'STATUS_LIST_FETCH_FAILED',
      message: expect.stringContaining(`${message}\n`),
      details,
      cause: fetchError,
    })
    await expect(unavailable.safeVerify(encoded)).resolves.toMatchObject({
      success: false,
      errors: [{ code: 'STATUS_LIST_FETCH_FAILED', message: expect.stringContaining(message) }],
    })
  })

  test('Test with a non revoked credential', async () => {
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/status-list',
          idx: 0,
        },
      },
    }
    const expectedPayload: SdJwtVcPayload = { iat, iss, vct, ...claims }
    const encodedSdjwt = await sdjwt.issue(expectedPayload)
    const result = await sdjwt.verify(encodedSdjwt)
    expect(result).toBeDefined()
  })

  test.each([
    ['issuer', { expectedIssuer: iss }],
    ['subject', { expectedSubject: 'alice' }],
    ['audience', { expectedAudience: 'credential-audience' }],
    ['VCT', { expectedVct: vct }],
    [
      'combined options',
      {
        expectedIssuer: iss,
        expectedSubject: 'alice',
        expectedAudience: 'credential-audience',
        expectedVct: vct,
      },
    ],
  ])('applies expected %s only to the credential, not the status list token', async (_name, expected) => {
    const encoded = await sdjwt.issue({
      iat,
      iss,
      sub: 'alice',
      aud: 'credential-audience',
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    })

    await expect(sdjwt.verify(encoded, expected)).resolves.toBeDefined()
  })

  test('Test with a revoked credential', async () => {
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/status-list',
          idx: 1,
        },
      },
    }
    const expectedPayload: SdJwtVcPayload = { iat, iss, vct, ...claims }
    const encodedSdjwt = await sdjwt.issue(expectedPayload)
    const result = sdjwt.verify(encodedSdjwt)
    // The status list check of `@owf/token-status-list`, whose error says the status list failed
    await expect(result).rejects.toBeInstanceOf(StatusListError)
    await expect(result).rejects.toMatchObject({
      issues: [expect.objectContaining({ code: 'status_not_valid', context: { idx: 1, status: 1 } })],
    })

    const safeResult = await sdjwt.safeVerify(encodedSdjwt)
    expect(safeResult.errors?.map((e) => e.code)).toEqual(['STATUS_INVALID'])
  })

  test('Test with a status list larger than status.maxDecompressedBytes', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    // 1024 statuses of 1 bit inflate to 128 bytes
    const largeStatusListJwt = await signStatusList(statusListPrivateKey, new StatusList(new Array(1024).fill(0), 1), {
      sub: 'https://example.com/status-list',
      iat,
    })
    const createInstance = (maxStatusListDecompressedBytes: number) =>
      new SdJwtVcInstance({
        signJws,
        signAlg: 'EdDSA',
        verifyJws,
        hasher: digest,
        hashAlg: 'sha-256',
        saltGenerator: generateSalt,
        status: {
          fetchStatusList: () => Promise.resolve(largeStatusListJwt),
          verifyJws: createTestKey(statusListKeyPair).verifyJws,
          maxDecompressedBytes: maxStatusListDecompressedBytes,
        },
      })
    const encodedSdjwt = await createInstance(127).issue({
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 6 } },
    })

    await expect(createInstance(127).verify(encodedSdjwt)).rejects.toThrow(
      'The status list is larger than the maximum of 127 bytes'
    )
    const safeResult = await createInstance(127).safeVerify(encodedSdjwt)
    expect(safeResult.errors?.map((e) => e.code)).toEqual(['STATUS_VERIFICATION_FAILED'])
    await expect(createInstance(128).verify(encodedSdjwt)).resolves.toBeDefined()
  })

  test('Test with a custom status value check', async () => {
    const checkStatusValue = vi.fn(async () => {})
    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwtWithStatusValueCheck = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: () => Promise.resolve(statusListJwt),
        verifyJws: createTestKey(statusListKeyPair).verifyJws,
        checkStatusValue,
      },
    })

    const expectedPayload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 6 } },
    }
    await sdjwtWithStatusValueCheck.verify(await sdjwtWithStatusValueCheck.issue(expectedPayload))
    expect(checkStatusValue).toHaveBeenCalledWith(1, {
      uri: 'https://example.com/status-list',
      idx: 6,
      statusListJwt: {
        compact: statusListJwt,
        header: decodeStatusListJwt(statusListJwt).header,
        payload: decodeStatusListJwt(statusListJwt).payload,
      },
    })
  })

  test('safeVerify reports a revoked credential as STATUS_INVALID', async () => {
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/status-list',
          idx: 1,
        },
      },
    }
    const encodedSdjwt = await sdjwt.issue({ iat, iss, vct, ...claims })
    const result = await sdjwt.safeVerify(encodedSdjwt)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual(['STATUS_INVALID'])
    }
  })

  test('safeVerify uses the error code from a custom status value check', async () => {
    const sdjwtWithStatusValueCheck = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: () => Promise.resolve(statusListJwt),
        verifyJws: createTestKey(statusListKeyPair).verifyJws,
        checkStatusValue: async (status: number) => {
          if (status !== 0)
            throw new SdJwtError('Credential has been revoked', {
              details: { status },
              code: 'invalid_value',
              path: ['status'],
              verificationErrorCode: 'STATUS_INVALID',
            })
        },
      },
    })
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/status-list',
          idx: 1,
        },
      },
    }
    const encodedSdjwt = await sdjwtWithStatusValueCheck.issue({ iat, iss, vct, ...claims })
    const result = await sdjwtWithStatusValueCheck.safeVerify(encodedSdjwt)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual(['STATUS_INVALID'])
    }
  })

  test.each([
    [new SdJwtError('Type metadata does not match', { verificationErrorCode: 'INVALID_VCT' }), 'INVALID_VCT'],
    [new SdJwtError('Type metadata could not be fetched', { code: 'unavailable' }), 'VCT_VERIFICATION_FAILED'],
    [new Error('Type metadata could not be fetched'), 'VCT_VERIFICATION_FAILED'],
  ])('safeVerify keeps the code of a failed type metadata check: %s', async (error, expectedCode) => {
    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwtWithVct = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      loadTypeMetadataFormat: true,
      vctFetcher: async () => {
        throw error
      },
    })
    const encodedSdjwt = await sdjwtWithVct.issue({ iat, iss, vct, firstname: 'John' })
    const result = await sdjwtWithVct.safeVerify(encodedSdjwt)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual([expectedCode])
    }
  })

  test('safeVerify fetches neither the status list nor the type metadata of a credential that failed verification', async () => {
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const vctFetcher = vi.fn(async () => ({ vct }))
    const sdjwtWithFetchers = new SdJwtVcInstance({
      verifyJws: createSignerVerifier().verifyJws,
      hasher: digest,
      status: { fetchStatusList: statusListFetcher },
      loadTypeMetadataFormat: true,
      vctFetcher,
    })
    // Signed with a key the verifier does not trust, so the URIs in it are chosen by whoever signed it
    const untrustedIssuer = new SdJwtVcInstance({
      signJws: createTestKey().signJws,
      signAlg: 'EdDSA',
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
    })
    const credential = await untrustedIssuer.issue({
      iat,
      iss,
      vct: 'http://169.254.169.254/latest/meta-data/',
      status: { status_list: { uri: 'http://10.0.0.1/admin', idx: 0 } },
    })

    const result = await sdjwtWithFetchers.safeVerify(credential)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
    }
    expect(statusListFetcher).not.toHaveBeenCalled()
    expect(vctFetcher).not.toHaveBeenCalled()
  })

  test('Test with a revoked credential but status verification disabled', async () => {
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/status-list',
          idx: 1,
        },
      },
    }
    const expectedPayload: SdJwtVcPayload = { iat, iss, vct, ...claims }
    const encodedSdjwt = await sdjwt.issue(expectedPayload)
    const result = await sdjwt.verify(encodedSdjwt, {
      status: { disableValidation: true },
    })
    expect(result).toBeDefined()
  })

  test('Test with a status list token whose subject does not match the referenced uri', async () => {
    const claims = {
      firstname: 'John',
      status: {
        status_list: {
          uri: 'https://example.com/other-status-list',
          idx: 0,
        },
      },
    }
    const expectedPayload: SdJwtVcPayload = { iat, iss, vct, ...claims }
    const encodedSdjwt = await sdjwt.issue(expectedPayload)
    const error = await sdjwt.verify(encodedSdjwt).catch((e: unknown) => e)
    // The error of the status list itself, which says the status list failed
    expect(error).toBeInstanceOf(StatusListError)
    expect(error).toBeInstanceOf(StatusListError)
    expect((error as StatusListError).findIssue('claim_value_mismatch')).toMatchObject({ path: ['sub'] })
  })

  test('Test with a status list token whose typ header is not statuslist+jwt', async () => {
    const wrongTypStatusListJwt = await signStatusList(
      statusListPrivateKey,
      new StatusList([0, 0], 1),
      { iss: 'https://example.com', sub: 'https://example.com/status-list', iat },
      'JWT'
    )

    const { signJws, verifyJws } = createSignerVerifier()
    const verifyStatusJws = vi.fn(createTestKey(statusListKeyPair).verifyJws)
    const sdjwtWithWrongTyp = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: { fetchStatusList: () => Promise.resolve(wrongTypStatusListJwt), verifyJws: verifyStatusJws },
    })

    const expectedPayload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    }
    const encodedSdjwt = await sdjwtWithWrongTyp.issue(expectedPayload)

    const error = await sdjwtWithWrongTyp.verify(encodedSdjwt).catch((e: unknown) => e)
    // The error of the status list itself, which says the status list failed
    expect(error).toBeInstanceOf(StatusListError)
    expect(error).toBeInstanceOf(StatusListError)
    expect((error as StatusListError).findIssue('invalid_typ')).toBeDefined()

    // The token is rejected for its typ before its signature is verified
    expect(verifyStatusJws).not.toHaveBeenCalled()
  })

  test('Test with the verifier used for the status list when no status verifier is provided', async () => {
    // the status list is signed with the same key as the credential
    const sameKeyStatusListJwt = await signStatusList(privateKey, new StatusList([0, 1], 1), {
      iss: 'https://example.com',
      sub: 'https://example.com/status-list',
      iat,
    })

    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwtWithoutStatusVerifier = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: { fetchStatusList: () => Promise.resolve(sameKeyStatusListJwt) },
    })

    const expectedPayload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    }
    const encodedSdjwt = await sdjwtWithoutStatusVerifier.issue(expectedPayload)
    const result = await sdjwtWithoutStatusVerifier.verify(encodedSdjwt)
    expect(result).toBeDefined()
  })

  test('verifies the status list token with the signer given in the status options of verify', async () => {
    const { signJws, verifyJws } = createSignerVerifier()
    // the key of the status list issuer is passed with the verification options, as the signer of the token
    const sdjwtWithKeyFromOptions = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: () => Promise.resolve(statusListJwt),
        verifyJws: (signer, { signingInputBytes, signature }) => {
          if (signer.method !== 'jwk') return { verified: false }
          const publicKey = Crypto.createPublicKey({
            key: signer.publicJwk as Crypto.webcrypto.JsonWebKey,
            format: 'jwk',
          })
          return Crypto.verify(null, signingInputBytes, publicKey, Buffer.from(signature, 'base64url'))
            ? { verified: true, signerJwk: signer.publicJwk }
            : { verified: false }
        },
      },
    })

    const expectedPayload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    }
    const encodedSdjwt = await sdjwtWithKeyFromOptions.issue(expectedPayload)
    await expect(
      sdjwtWithKeyFromOptions.verify(encodedSdjwt, {
        status: { signer: createTestKey(statusListKeyPair).signer },
      })
    ).resolves.toBeDefined()
  })

  test('test with an expired status list', async () => {
    const expiredStatusListJwt = await signStatusList(statusListPrivateKey, new StatusList([0, 0], 1), {
      iss: 'https://example.com',
      sub: 'https://example.com/status-list',
      iat: 1000,
      exp: 2000,
    })

    const { signJws, verifyJws } = createSignerVerifier()
    const sdjwtWithExpiredList = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: () => Promise.resolve(expiredStatusListJwt),
        verifyJws: createTestKey(statusListKeyPair).verifyJws,
      },
    })

    const expectedPayload: SdJwtVcPayload = {
      iat: 1000,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    }
    const encodedSdjwt = await sdjwtWithExpiredList.issue(expectedPayload)

    const error = await sdjwtWithExpiredList.verify(encodedSdjwt, { currentDate: 5000 }).catch((e: unknown) => e)
    // An expired status list, not an expired credential: its own error, with the expired claim as an issue
    expect(error).toBeInstanceOf(StatusListError)
    expect((error as StatusListError).findIssue('expired')).toMatchObject({
      path: ['exp'],
      context: { expiredAt: new Date(2000 * 1000), now: new Date(5000 * 1000), skewSeconds: 0 },
    })

    // safeVerify reports the status list token, not the credential, as what did not verify
    const result = await sdjwtWithExpiredList.safeVerify(encodedSdjwt, { currentDate: 5000 })
    expect(result.errors?.map((e) => e.code)).toEqual(['STATUS_VERIFICATION_FAILED'])
  })

  test('a status list that cannot be fetched fails with the uri of the status list', async () => {
    const fetchError = new Error('Error fetching status list: 404')
    const sdjwtWithFailingFetch = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: async () => {
          throw fetchError
        },
      },
    })
    const encodedSdjwt = await sdjwtWithFailingFetch.issue({
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    })

    const error = await sdjwtWithFailingFetch.verify(encodedSdjwt).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(SdJwtError)
    expect(error).toMatchObject({
      code: 'STATUS_LIST_FETCH_FAILED',
      details: { uri: 'https://example.com/status-list' },
      cause: fetchError,
    })
    expect((error as SdJwtError).findIssue('fetch_failed')).toMatchObject({
      message: fetchError.message,
      context: { type: 'statusList', url: 'https://example.com/status-list', failure: 'request' },
    })

    const result = await sdjwtWithFailingFetch.safeVerify(encodedSdjwt)
    expect(result.errors?.map((e) => e.code)).toEqual(['STATUS_LIST_FETCH_FAILED'])
  })

  test.each([
    ['an error response', new Response('gone', { status: 404 }), 'status'],
    [
      'a response that is not a Status List Token',
      new Response('{}', { headers: { 'content-type': 'application/json' } }),
      'content_type',
    ],
  ])('the default status list fetcher reports %s as fetch_failed', async (_, response, failure) => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => response)
    )
    try {
      const sdjwtWithDefaultFetcher = new SdJwtVcInstance({
        signJws,
        signAlg: 'EdDSA',
        verifyJws,
        hasher: digest,
        saltGenerator: generateSalt,
      })
      const uri = 'https://example.com/status-list'
      const encodedSdjwt = await sdjwtWithDefaultFetcher.issue({
        iat,
        iss,
        vct,
        status: { status_list: { uri, idx: 0 } },
      })

      const error = await sdjwtWithDefaultFetcher.verify(encodedSdjwt).catch((e: unknown) => e)
      expect(error).toBeInstanceOf(SdJwtError)
      expect(error).toMatchObject({
        verificationErrorCode: 'STATUS_LIST_FETCH_FAILED',
        details: { uri },
        issues: [
          expect.objectContaining({ code: 'fetch_failed', context: expect.objectContaining({ url: uri, failure }) }),
        ],
      })
    } finally {
      vi.unstubAllGlobals()
    }
  })

  test('the status options of the instance reject a status list token signed with the key in its jwk header', async () => {
    const statusListKey = createTestKey(statusListKeyPair)
    const { jwt: jwkHeaderStatusListJwt } = await signStatusListJwt({
      statusList: new StatusList([0, 0], 1),
      payload: { iss: 'https://example.com', sub: 'https://example.com/status-list', iat },
      signer: statusListKey.signer,
      signJwsCallback: statusListKey.signJws,
    })
    const sdjwtWithX5cOnly = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: async () => jwkHeaderStatusListJwt,
        verifyJws: statusListKey.verifyJws,
        allowedSignerMethods: ['x5c'],
      },
    })
    const encodedSdjwt = await sdjwtWithX5cOnly.issue({
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 0 } },
    })

    await expect(sdjwtWithX5cOnly.verify(encodedSdjwt)).rejects.toThrow(StatusListError)
    // An option the call leaves undefined keeps the one of the instance
    await expect(
      sdjwtWithX5cOnly.verify(encodedSdjwt, { status: { allowedSignerMethods: undefined } })
    ).rejects.toThrow(StatusListError)
    await expect(
      sdjwtWithX5cOnly.verify(encodedSdjwt, { status: { allowedSignerMethods: ['jwk'] } })
    ).resolves.toBeDefined()
  })

  test('a decoded payload schema that strips status does not skip the status check', async () => {
    const strictSdjwt = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      status: {
        fetchStatusList: () => Promise.resolve(statusListJwt),
        verifyJws: createTestKey(statusListKeyPair).verifyJws,
      },
      decodedPayloadSchema: z.object({ vct: z.string() }),
    })
    const revoked = await sdjwt.issue({
      iat,
      iss,
      vct,
      status: { status_list: { uri: 'https://example.com/status-list', idx: 1 } },
    })

    await expect(strictSdjwt.verify(revoked)).rejects.toEqual(
      expect.objectContaining({ issues: [expect.objectContaining({ code: 'status_not_valid' })] })
    )
    const result = await strictSdjwt.safeVerify(revoked)
    expect(result.errors?.map((e) => e.code)).toEqual(['STATUS_INVALID'])
  })
})

describe('Decode & Claims', () => {
  const { signJws, verifyJws } = createSignerVerifier()
  const sdjwt = new SdJwtVcInstance({
    signJws,
    signAlg: 'EdDSA',
    verifyJws,
    hasher: digest,
    hashAlg: 'sha-256',
    saltGenerator: generateSalt,
  })

  test('decode should return typed SdJwtVcPayload with jti and aud', async () => {
    const payload: SdJwtVcPayload = {
      iat,
      iss,
      vct,
      aud: 'https://verifier.example.com',
      jti: 'urn:uuid:12345-67890',
      customClaim: 'value',
    }

    const encoded = await sdjwt.issue(payload)
    const decoded = await sdjwt.decode(encoded)

    expect(decoded.jwt?.payload).toBeDefined()
    const decodedPayload: SdJwtVcPayload | undefined = decoded.jwt?.payload
    expect(decodedPayload?.iss).toBe(iss)
    expect(decodedPayload?.vct).toBe(vct)
    expect(decodedPayload?.aud).toBe('https://verifier.example.com')
    expect(decodedPayload?.jti).toBe('urn:uuid:12345-67890')

    const claims = await sdjwt.getClaims(encoded)
    expect(claims.vct).toBe(vct)
    expect(claims.aud).toBe('https://verifier.example.com')
    expect(claims.jti).toBe('urn:uuid:12345-67890')
  })

  test('verify should validate expectedIssuer, expectedAudience, and expectedVct', async () => {
    const payload: SdJwtVcPayload = {
      iat,
      iss: 'https://issuer.example.com',
      vct: 'https://credentials.example.com/identity_credential',
      aud: 'https://verifier.example.com',
    }

    const encoded = await sdjwt.issue(payload)

    // Valid verification
    await expect(
      sdjwt.verify(encoded, {
        expectedIssuer: 'https://issuer.example.com',
        expectedAudience: 'https://verifier.example.com',
        expectedVct: 'https://credentials.example.com/identity_credential',
      })
    ).resolves.toBeDefined()

    // Invalid issuer
    await expect(
      sdjwt.verify(encoded, {
        expectedIssuer: 'https://other-issuer.example.com',
      })
    ).rejects.toMatchObject({ issues: [expect.objectContaining({ code: 'claim_value_mismatch', path: ['iss'] })] })

    // Invalid audience
    await expect(
      sdjwt.verify(encoded, {
        expectedAudience: 'https://other-verifier.example.com',
      })
    ).rejects.toMatchObject({ issues: [expect.objectContaining({ code: 'claim_value_mismatch', path: ['aud'] })] })

    // Invalid vct
    await expect(
      sdjwt.verify(encoded, {
        expectedVct: 'https://other-vct.example.com',
      })
    ).rejects.toMatchObject({ issues: [expect.objectContaining({ code: 'claim_value_mismatch', path: ['vct'] })] })
  })
})

import { hasher as digest, generateSalt, integrity } from '@owf/crypto'
import { SdJwtInstance } from '@sd-jwt/core'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest'
import { type SdJwtVcConfig, SdJwtVcInstance, type TypeMetadataFormat } from '..'
import { sdJwtIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const vct = 'https://credentials.example.com/identity_credential'
const baseVct = 'https://credentials.example.com/base_credential'
const issuer = createTestKey()

const typeMetadata: TypeMetadataFormat = { vct, name: 'Identity Credential' }
const baseTypeMetadata: TypeMetadataFormat = { vct: baseVct, name: 'Base Credential' }

/** The body the server serves for `typeMetadata`, which is what its integrity is computed over. */
const typeMetadataBody = JSON.stringify(typeMetadata)

const server = setupServer(
  http.get(vct, () => HttpResponse.json(typeMetadata)),
  http.get(baseVct, () => HttpResponse.json(baseTypeMetadata))
)
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

const createInstance = (config: Partial<SdJwtVcConfig> = {}) =>
  new SdJwtVcInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    loadTypeMetadataFormat: true,
    ...config,
  })

const instance = createInstance()

const verifyWithIntegrity = async (vctIntegrity: string) =>
  instance.verify(await instance.issue({ vct, 'vct#integrity': vctIntegrity }))

describe('vct#integrity, as W3C Subresource Integrity metadata', () => {
  test.each(['sha256', 'sha384', 'sha512'] as const)(
    'accepts type metadata that matches its %s digest',
    async (alg) => {
      const { typeMetadata: resolved } = await verifyWithIntegrity(integrity(typeMetadataBody, alg))

      expect(resolved?.mergedTypeMetadata).toEqual(typeMetadata)
    }
  )

  // Both digests use the same algorithm: W3C SRI only compares the digests of the strongest algorithm
  // listed, so a sha256 match next to a sha384 digest is not a match there
  test('accepts type metadata that matches one of several digests', async () => {
    const otherDigest = integrity('another document')

    const { typeMetadata: resolved } = await verifyWithIntegrity(`${otherDigest} ${integrity(typeMetadataBody)}`)

    expect(resolved?.mergedTypeMetadata).toEqual(typeMetadata)
  })

  test('ignores a digest with an algorithm it does not support next to one it does', async () => {
    const { typeMetadata: resolved } = await verifyWithIntegrity(`md5-AAAA ${integrity(typeMetadataBody)}`)

    expect(resolved?.mergedTypeMetadata).toEqual(typeMetadata)
  })
})

describe('extends#integrity', () => {
  test('rejects extended type metadata that does not match it', async () => {
    const extendingTypeMetadata: TypeMetadataFormat = {
      vct,
      extends: baseVct,
      'extends#integrity': integrity('another document'),
    }
    server.use(http.get(vct, () => HttpResponse.json(extendingTypeMetadata)))

    await expect(instance.verify(await instance.issue({ vct }))).rejects.toEqual(
      sdJwtIssue(['typeMetadata'], 'integrity_mismatch', { uri: baseVct })
    )
  })

  test('accepts extended type metadata that matches it', async () => {
    const extendingTypeMetadata: TypeMetadataFormat = {
      vct,
      extends: baseVct,
      'extends#integrity': integrity(JSON.stringify(baseTypeMetadata)),
    }
    server.use(http.get(vct, () => HttpResponse.json(extendingTypeMetadata)))

    const { typeMetadata: resolved } = await instance.verify(await instance.issue({ vct }))

    expect(resolved?.vctValues).toEqual([vct, baseVct])
  })
})

describe('merging extended type metadata', () => {
  test('keeps the claim metadata of a claim and of a claim nested in it apart', async () => {
    const verifier = createInstance({
      vctFetcher: async (uri) =>
        uri === vct
          ? { vct, extends: baseVct, claims: [{ path: ['address', 'street_address'], sd: 'always' as const }] }
          : { vct: baseVct, claims: [{ path: ['address'], sd: 'never' as const }] },
    })

    const { typeMetadata: resolved } = await verifier.verify(await instance.issue({ vct }))

    expect(resolved?.mergedTypeMetadata.claims).toEqual([
      { path: ['address'], sd: 'never' },
      { path: ['address', 'street_address'], sd: 'always' },
    ])
  })
})

describe('fetching type metadata', () => {
  test('rejects type metadata the server responds to with an error status', async () => {
    server.use(http.get(vct, () => new HttpResponse('Unknown type', { status: 404, statusText: 'Not Found' })))

    await expect(instance.verify(await instance.issue({ vct }))).rejects.toEqual(
      sdJwtIssue(['typeMetadata'], 'fetch_failed', { url: vct, failure: 'status', status: 404 })
    )
  })

  test('safeVerify reports type metadata that cannot be fetched as VCT_VERIFICATION_FAILED', async () => {
    server.use(http.get(vct, () => new HttpResponse('Unknown type', { status: 404, statusText: 'Not Found' })))

    const result = await instance.safeVerify(await instance.issue({ vct }))

    expect(result.errors).toEqual([
      expect.objectContaining({
        code: 'VCT_VERIFICATION_FAILED',
        details: sdJwtIssue(['typeMetadata'], 'fetch_failed', { url: vct, failure: 'status', status: 404 }),
      }),
    ])
  })

  test('returns no type metadata when the vctFetcher finds none', async () => {
    const verifier = createInstance({ vctFetcher: async () => undefined })

    const result = await verifier.verify(await instance.issue({ vct }))

    expect(result.typeMetadata).toBeUndefined()
    expect(result.payload.vct).toBe(vct)
  })

  test('rejects type metadata whose extends the vctFetcher finds nothing for', async () => {
    const verifier = createInstance({
      vctFetcher: async (uri) => (uri === vct ? { vct, extends: baseVct } : undefined),
    })

    await expect(verifier.verify(await instance.issue({ vct }))).rejects.toEqual(
      sdJwtIssue(['typeMetadata'], 'unavailable', { uri: baseVct })
    )
  })

  test('does not fetch type metadata when loadTypeMetadataFormat is not set', async () => {
    const vctFetcher = vi.fn(async () => typeMetadata)
    const verifier = createInstance({ loadTypeMetadataFormat: false, vctFetcher })

    const result = await verifier.verify(await instance.issue({ vct }))

    expect(result.typeMetadata).toBeUndefined()
    expect(vctFetcher).not.toHaveBeenCalled()
  })
})

describe('getVct', () => {
  const nonConformingIssuer = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
  })

  test('resolves the type metadata of the vct of a credential', async () => {
    const resolved = await instance.getVct(await instance.issue({ vct }))

    expect(resolved).toEqual({ mergedTypeMetadata: typeMetadata, typeMetadataChain: [typeMetadata], vctValues: [vct] })
  })

  test('rejects type metadata that does not match the vct#integrity of the credential', async () => {
    const credential = await instance.issue({ vct, 'vct#integrity': integrity('another document') })

    await expect(instance.getVct(credential)).rejects.toEqual(
      sdJwtIssue(['typeMetadata'], 'integrity_mismatch', { uri: vct })
    )
  })

  test('rejects an SD-JWT without the typ of an SD-JWT VC', async () => {
    await expect(instance.getVct(await nonConformingIssuer.issue({ vct }))).rejects.toEqual(
      sdJwtIssue(['typ'], 'invalid_typ')
    )
  })

  test('rejects an SD-JWT VC whose vct is selectively disclosable', async () => {
    const credential = await nonConformingIssuer.issue({ vct }, { _sd: ['vct'] }, { header: { typ: 'dc+sd-jwt' } })

    await expect(instance.getVct(credential)).rejects.toEqual(sdJwtIssue(['vct'], 'missing_value'))
  })
})

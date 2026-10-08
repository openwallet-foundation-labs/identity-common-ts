import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64urlDecodeJson, base64urlEncode, nowInSeconds } from '@owf/identity-common'
import type { JwsSigner, SignJwsCallback } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { FlattenJson, GeneralJson, SdJwtGeneralJsonInstance, SdJwtInstance, type SdJwtPayload } from '../index'
import { certificateChain } from './helpers/certificates'
import { validationIssue } from './helpers/issues'
import { createKeyResolvingVerifyJws, createTestKey } from './helpers/keys'

const decodeProtectedHeader = (generalJson: GeneralJson, index: number) =>
  base64urlDecodeJson(generalJson.signatures[index].protected)

/** A General JSON SD-JWT without signatures yet, over a payload that encodes to canonical base64url. */
const createUnsignedGeneralJSON = (payload = base64urlEncode(JSON.stringify({ iss: 'https://issuer.example' }))) =>
  new GeneralJson({ payload, disclosures: [], signatures: [] })

/** Two issuer keys, and a sign callback that signs with the key of the jwk signer it is given. */
const createIssuerKeys = () => {
  const keys = [createTestKey(), createTestKey()]
  const signJws: SignJwsCallback = (signer, context) => {
    const key = keys.find((candidate) => signer.method === 'jwk' && candidate.publicJwk.x === signer.publicJwk.x)
    if (!key) throw new Error('Unknown signer')
    return key.signJws(signer, context)
  }
  return { keys, signJws }
}

describe('GeneralJson.addSignature', () => {
  test('adds the jwk of a jwk signer to the protected header', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    await generalJson.addSignature({ protectedHeader: {}, signJws: key.signJws, signer: key.signer })
    expect(decodeProtectedHeader(generalJson, 0)).toEqual({ alg: 'EdDSA', jwk: key.publicJwk })
  })

  test('adds the DID URL of a did signer to the protected header as kid', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    await generalJson.addSignature({
      protectedHeader: {},
      signJws: key.signJws,
      signer: { method: 'did', alg: 'EdDSA', didUrl: 'did:example:a#key-1' },
    })
    expect(decodeProtectedHeader(generalJson, 0)).toEqual({ alg: 'EdDSA', kid: 'did:example:a#key-1' })
  })

  test('adds the certificate chain of an x5c signer to the protected header', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    await generalJson.addSignature({
      protectedHeader: {},
      signJws: key.signJws,
      signer: { method: 'x5c', alg: 'EdDSA', x5c: certificateChain },
    })
    expect(decodeProtectedHeader(generalJson, 0)).toEqual({ alg: 'EdDSA', x5c: certificateChain })
  })

  test('adds the kid of a custom signer to the protected header', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    await generalJson.addSignature({
      protectedHeader: { typ: 'sd+jwt' },
      signJws: key.signJws,
      signer: { method: 'custom', alg: 'EdDSA', kid: 'key-1' },
    })
    expect(decodeProtectedHeader(generalJson, 0)).toEqual({ alg: 'EdDSA', kid: 'key-1', typ: 'sd+jwt' })
  })

  test('rejects a protected header that identifies another signer, and adds no signature', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    const signing = generalJson.addSignature({
      protectedHeader: { kid: 'did:example:a#key-2' },
      signJws: key.signJws,
      signer: { method: 'did', alg: 'EdDSA', didUrl: 'did:example:a#key-1' },
    })
    await expect(signing).rejects.toEqual(validationIssue(['kid'], 'invalid_argument', { argument: 'signer' }))
    expect(generalJson.signatures).toEqual([])
  })

  test('rejects a protected header with the typ of a key binding JWT, and adds no signature', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()

    const signing = generalJson.addSignature({
      protectedHeader: { typ: 'kb+jwt' },
      signJws: key.signJws,
      signer: key.signer,
    })
    await expect(signing).rejects.toEqual(validationIssue(['typ'], 'invalid_value'))
    expect(generalJson.signatures).toEqual([])
  })

  test('rejects a payload that is not base64url, and adds no signature', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON('not.base64url')

    const signing = generalJson.addSignature({ protectedHeader: {}, signJws: key.signJws, signer: key.signer })
    await expect(signing).rejects.toEqual(validationIssue(['payload'], 'invalid_argument', { argument: 'payload' }))
    expect(generalJson.signatures).toEqual([])
  })

  test('adds a signature that verifies with the signer its protected header identifies', async () => {
    const { keys, signJws } = createIssuerKeys()
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws,
      verifyJws: createKeyResolvingVerifyJws(),
    })
    const credential = await instance.issue(
      { name: 'Ada' },
      { _sd: ['name'] },
      { signatures: [{ signer: keys[0].signer }] }
    )

    await credential.addSignature({ protectedHeader: {}, signJws, signer: keys[1].signer })

    const { payload, signers } = await instance.verify(credential)
    expect(payload).toEqual({ name: 'Ada' })
    expect(signers).toEqual([
      { method: 'jwk', alg: 'EdDSA', publicJwk: keys[0].publicJwk },
      { method: 'jwk', alg: 'EdDSA', publicJwk: keys[1].publicJwk },
    ])
  })
})

describe('General JSON SD-JWT with several signatures', () => {
  const createInstance = () => {
    const { keys, signJws } = createIssuerKeys()
    const holder = createTestKey()
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws,
      verifyJws: createKeyResolvingVerifyJws(),
      keyBinding: { signJws: holder.signJws, signAlg: 'EdDSA', verifyJws: holder.verifyJws },
    })
    const issue = () =>
      instance.issue(
        { cnf: { jwk: holder.publicJwk }, given_name: 'Ada', family_name: 'Lovelace' },
        { _sd: ['given_name', 'family_name'] },
        { signatures: [{ signer: keys[0].signer }, { signer: keys[1].signer, header: { kid: 'second' } }] }
      )
    return { keys, holder, instance, issue }
  }

  test('signs the same payload once for every signer, with the header parameters of each', async () => {
    const { keys, issue } = createInstance()
    const credential = await issue()

    expect(credential.signatures).toHaveLength(2)
    expect(decodeProtectedHeader(credential, 0)).toEqual({ alg: 'EdDSA', jwk: keys[0].publicJwk })
    expect(decodeProtectedHeader(credential, 1)).toEqual({ alg: 'EdDSA', jwk: keys[1].publicJwk, kid: 'second' })
  })

  test('verifies the signatures of a General JSON SD-JWT that went through its serialized form', async () => {
    const { keys, instance, issue } = createInstance()
    const credential = GeneralJson.fromSerialized((await issue()).toJson())

    const { payload, signers } = await instance.verify(credential)
    expect(payload.given_name).toBe('Ada')
    expect(signers.map((signer) => signer.publicJwk)).toEqual([keys[0].publicJwk, keys[1].publicJwk])
  })

  test('rejects a General JSON SD-JWT when one of its signatures does not verify', async () => {
    const { instance, issue } = createInstance()
    const credential = await issue()
    const other = await issue()
    // The second signature is a valid signature, but over the payload of another credential
    credential.signatures[1] = other.signatures[1]

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue([], 'invalid_signature'))
  })

  test('verifies a presentation with a key binding JWT', async () => {
    const { holder, instance, issue } = createInstance()
    const presentation = await instance.present(
      await issue(),
      { given_name: true },
      { kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } } }
    )

    const { payload, kb } = await instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(payload).toEqual({ cnf: { jwk: holder.publicJwk }, given_name: 'Ada' })
    expect(kb?.signer).toEqual({ method: 'jwk', alg: 'EdDSA', publicJwk: holder.publicJwk })
  })

  test('carries the disclosures and the key binding JWT in the first unprotected header only', async () => {
    const { instance, issue } = createInstance()
    const presentation = await instance.present(
      await issue(),
      { given_name: true },
      { kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } } }
    )

    const [first, second] = presentation.toJson().signatures
    expect(Object.keys(first.header).sort()).toEqual(['disclosures', 'kb_jwt', 'kid'])
    expect(first.header.kb_jwt?.split('.')).toHaveLength(3)
    expect(second.header).toEqual({ kid: undefined })
  })

  test('presents only the disclosures the frame selects, and no key binding JWT unless asked', async () => {
    const { instance, issue } = createInstance()

    const presentation = await instance.present(await issue(), { given_name: true })
    expect(presentation.disclosures.map((disclosure) => base64urlDecodeJson<unknown[]>(disclosure)[1])).toEqual([
      'given_name',
    ])
    expect(presentation.kb_jwt).toBeUndefined()
  })

  test('rejects presenting a General JSON SD-JWT that already has a key binding JWT', async () => {
    const { instance, issue } = createInstance()
    const presentation = await instance.present(await issue(), undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
    })

    await expect(instance.present(presentation, undefined)).rejects.toEqual(validationIssue(['kbJwt'], 'not_allowed'))
  })

  test('rejects a presentation that does not disclose a required claim key', async () => {
    const { instance, issue } = createInstance()
    const presentation = await instance.present(await issue(), { given_name: true })

    const verification = instance.verify(presentation, { requiredClaimKeys: ['family_name'] })
    await expect(verification).rejects.toEqual(validationIssue(['family_name'], 'claim_missing'))
    await expect(verification).rejects.toMatchObject({ code: 'MISSING_REQUIRED_CLAIMS' })
  })
})

describe('SdJwtGeneralJsonInstance helpers', () => {
  const createInstance = () => {
    const key = createTestKey()
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      verifyJws: key.verifyJws,
    })
    const issue = () =>
      instance.issue(
        { given_name: 'Ada', address: { street: 'Main St', country: 'NL' } },
        { _sd: ['given_name'], address: { _sd: ['street'] } },
        {
          signatures: [
            { signer: { method: 'custom', alg: 'EdDSA', kid: 'key-1' } },
            { signer: { method: 'custom', alg: 'EdDSA', kid: 'key-2' } },
          ],
        }
      )
    return { instance, issue }
  }

  test('lists the claim keys', async () => {
    const { instance, issue } = createInstance()
    expect(await instance.keys(await issue())).toEqual(['address', 'address.country', 'address.street', 'given_name'])
  })

  test('lists the keys of the claims that can be disclosed', async () => {
    const { instance, issue } = createInstance()
    expect(await instance.presentableKeys(await issue())).toEqual(['address.street', 'given_name'])
  })

  test('returns the claims once the disclosures are processed', async () => {
    const { instance, issue } = createInstance()
    expect(await instance.getClaims(await issue())).toEqual({
      given_name: 'Ada',
      address: { street: 'Main St', country: 'NL' },
    })
  })

  test('encodes the compact SD-JWT of the signature asked for, which decodes to that signature', async () => {
    const { instance, issue } = createInstance()
    const credential = await issue()

    const compact = instance.encode(credential, 1)
    expect(compact.split('.')[0]).toBe(credential.signatures[1].protected)
    expect(instance.decode(compact).signatures).toEqual([credential.signatures[1]])
  })

  test('rejects issuing without a signature', async () => {
    const { instance } = createInstance()
    await expect(instance.issue({ given_name: 'Ada' }, undefined, { signatures: [] })).rejects.toEqual(
      validationIssue([], 'invalid_argument', { argument: 'signatures' })
    )
  })

  test('rejects verifying a General JSON SD-JWT without signatures', async () => {
    const { instance, issue } = createInstance()
    const credential = await issue()
    credential.signatures = []

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue(['signatures'], 'too_small'))
  })

  test('rejects verifying without a verifyJws callback', async () => {
    const { issue } = createInstance()
    const credential = await issue()
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({ hasher: digest })

    const verification = instance.verify(credential)
    await expect(verification).rejects.toEqual(validationIssue([], 'invalid_argument', { argument: 'verifyJws' }))
    await expect(verification).rejects.toMatchObject({ code: 'VERIFIER_NOT_FOUND' })
  })
})

describe('Flattened JSON SD-JWT', () => {
  test('verifies a presentation with a key binding JWT that went through its serialized form', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      keyBinding: { signJws: holder.signJws, signAlg: 'EdDSA', verifyJws: holder.verifyJws },
    })
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' }, { _sd: ['name'] })
    const presentation = await instance.present(
      credential,
      { name: true },
      { kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } } }
    )

    const roundTripped = FlattenJson.fromSerialized(FlattenJson.fromEncode(presentation).toJson()).toEncoded()
    expect(roundTripped).toBe(presentation)
    const { kb } = await instance.verify(roundTripped, { keyBinding: { nonce: 'nonce' } })
    expect(kb?.payload.nonce).toBe('nonce')
  })

  test('is what toFlattenJson returns for a compact SD-JWT', async () => {
    const issuer = createTestKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
    })
    const credential = await instance.issue({ name: 'Ada' }, { _sd: ['name'] })
    const [jwt, disclosure] = credential.split('~')
    const [protectedHeader, payload, signature] = jwt.split('.')

    expect(instance.toFlattenJson(credential).toJson()).toEqual({
      payload,
      signature,
      protected: protectedHeader,
      header: { disclosures: [disclosure], kb_jwt: undefined },
    })
  })
})

describe('signer of a General JSON signature', () => {
  test('is the custom signer of a signature whose protected header names only a kid', async () => {
    const key = createTestKey()
    const generalJson = createUnsignedGeneralJSON()
    const signer: JwsSigner = { method: 'custom', alg: 'EdDSA', kid: 'issuer-key' }
    await generalJson.addSignature({ protectedHeader: {}, signJws: key.signJws, signer })
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      verifyJws: createKeyResolvingVerifyJws((candidate) =>
        candidate.method === 'custom' && candidate.kid === 'issuer-key' ? key.publicJwk : undefined
      ),
    })

    const { signers } = await instance.verify(generalJson)
    expect(signers).toEqual([{ ...signer, publicJwk: key.publicJwk }])
  })
})

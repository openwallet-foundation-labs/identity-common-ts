import Crypto from 'node:crypto'
import { hasher as digest, generateSalt } from '@owf/crypto'
import { nowInSeconds } from '@owf/identity-common'
import type { Jwk, VerifyJwsCallback } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { KB_JWT_TYP, KbJwt, SdJwtInstance } from '../index'
import { validationIssue } from './helpers/issues'
import { createKeyResolvingVerifyJws, createTestKey } from './helpers/keys'

/** The RFC 7638 SHA-256 thumbprint of an Ed25519 key, computed independently of the library. */
const thumbprintOf = (jwk: Jwk) =>
  Crypto.createHash('sha256')
    .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))
    .digest('base64url')

/**
 * Issues a credential with the `cnf` claim given, and presents it with a key binding JWT signed by
 * `signingKey`. The key binding JWT is verified with `verifyKbJws`.
 */
const presentWithKeyBinding = async ({
  cnf,
  signingKey,
  verifyKbJws,
}: {
  cnf: Record<string, unknown>
  signingKey: ReturnType<typeof createTestKey>
  verifyKbJws: VerifyJwsCallback
}) => {
  const issuerKey = createTestKey()
  const instance = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuerKey.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuerKey.verifyJws,
    keyBinding: { signJws: signingKey.signJws, signAlg: 'EdDSA', verifyJws: verifyKbJws },
  })
  const credential = await instance.issue({ cnf, name: 'Ada' })
  const presentation = await instance.present(credential, undefined, {
    kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
  })
  return { instance, presentation }
}

describe('key binding to a cnf with a jwk', () => {
  test('verifies a key binding JWT signed with the cnf key, and gives the callback a jwk signer', async () => {
    const holder = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { jwk: holder.publicJwk },
      signingKey: holder,
      verifyKbJws: createKeyResolvingVerifyJws(),
    })

    const { kb } = await instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(kb?.signer).toEqual({ method: 'jwk', alg: 'EdDSA', publicJwk: holder.publicJwk })
  })

  test('verifies against a cnf jwk that carries members the thumbprint is not computed over', async () => {
    const holder = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { jwk: { ...holder.publicJwk, kid: 'holder-key', use: 'sig' } },
      signingKey: holder,
      // Reports the key without the kid and use members
      verifyKbJws: holder.verifyJws,
    })

    const { kb } = await instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(kb?.payload.nonce).toBe('nonce')
  })

  test('rejects a key binding JWT that the callback verified with another key than the cnf key', async () => {
    const holder = createTestKey()
    const attacker = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { jwk: holder.publicJwk },
      signingKey: attacker,
      verifyKbJws: attacker.verifyJws,
    })

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_signature')
    )
  })
})

describe('key binding to a cnf with a jkt', () => {
  test('verifies a key binding JWT verified with the key whose thumbprint is the jkt', async () => {
    const holder = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { jkt: thumbprintOf(holder.publicJwk) },
      signingKey: holder,
      verifyKbJws: holder.verifyJws,
    })

    const { kb } = await instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })
    // The key is not in the cnf claim, so the callback resolves it
    expect(kb?.signer).toEqual({ method: 'custom', alg: 'EdDSA', publicJwk: holder.publicJwk })
  })

  test('rejects a key binding JWT verified with a key whose thumbprint is not the jkt', async () => {
    const holder = createTestKey()
    const attacker = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { jkt: thumbprintOf(holder.publicJwk) },
      signingKey: attacker,
      verifyKbJws: attacker.verifyJws,
    })

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_signature')
    )
  })

  test('KbJwt.verifyKb rejects a cnf with a jkt when no hasher is given to compute the thumbprint with', async () => {
    const holder = createTestKey()
    const encoded = await new KbJwt({
      header: { typ: KB_JWT_TYP },
      payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce', sd_hash: 'hash' },
    }).sign({ signJws: holder.signJws, signer: holder.signer })

    await expect(
      KbJwt.fromKbEncode(encoded).verifyKb({
        verifyJws: holder.verifyJws,
        cnf: { jkt: thumbprintOf(holder.publicJwk) },
        nonce: 'nonce',
      })
    ).rejects.toEqual(validationIssue(['kbJwt'], 'invalid_argument', { argument: 'hasher' }))
  })
})

describe('key binding to a cnf with a kid', () => {
  test('gives the callback a custom signer with the kid, which the callback resolves', async () => {
    const holder = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { kid: 'holder-key-1' },
      signingKey: holder,
      verifyKbJws: createKeyResolvingVerifyJws((signer) =>
        signer.method === 'custom' && signer.kid === 'holder-key-1' ? holder.publicJwk : undefined
      ),
    })

    const { kb } = await instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(kb?.signer).toEqual({ method: 'custom', alg: 'EdDSA', kid: 'holder-key-1', publicJwk: holder.publicJwk })
  })
})

describe('key binding to a cnf that names no key the library can bind', () => {
  test('rejects a cnf that names the key by an x5t#S256 only', async () => {
    const holder = createTestKey()
    const { instance, presentation } = await presentWithKeyBinding({
      cnf: { 'x5t#S256': 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2' },
      signingKey: holder,
      verifyKbJws: holder.verifyJws,
    })

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt', 'cnf'], 'key_not_found')
    )
  })

  test('rejects a cnf whose jwk was selectively disclosable and not disclosed', async () => {
    const issuerKey = createTestKey()
    const holder = createTestKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuerKey.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuerKey.verifyJws,
      keyBinding: { signJws: holder.signJws, signAlg: 'EdDSA', verifyJws: holder.verifyJws },
    })
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' }, { cnf: { _sd: ['jwk'] } })
    const presentation = await instance.present(
      credential,
      {},
      {
        kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
      }
    )

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt', 'cnf'], 'key_not_found')
    )
  })
})

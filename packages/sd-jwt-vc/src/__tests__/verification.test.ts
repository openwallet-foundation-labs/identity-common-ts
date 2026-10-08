import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import type { Jwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'
import { StatusList, StatusType, signStatusListJwt } from '@owf/token-status-list'
import { SdJwtInstance } from '@sd-jwt/core'
import { describe, expect, test, vi } from 'vitest'
import { SdJwtVcInstance } from '..'
import { sdJwtIssue, statusListIssue } from './helpers/issues'

/** An ES256 key with jose sign and verify callbacks, built on WebCrypto. */
async function createKey() {
  const keyPair = await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])
  const {
    ext: _ext,
    key_ops: _keyOps,
    ...publicJwk
  } = (await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey)) as Jwk

  const signJws: SignJwsCallback = async (_signer, { signingInputBytes }) => {
    const signature = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      signingInputBytes as Uint8Array<ArrayBuffer>
    )
    return { signature: base64url.encode(new Uint8Array(signature)), signerJwk: publicJwk }
  }

  const verifyJws: VerifyJwsCallback = async (_signer, { signingInputBytes, signature }) => {
    const verified = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      base64url.decode(signature) as Uint8Array<ArrayBuffer>,
      signingInputBytes as Uint8Array<ArrayBuffer>
    )
    return verified ? { verified: true, signerJwk: publicJwk } : { verified: false }
  }

  return { publicJwk, signJws, verifyJws }
}

const vct = 'https://credentials.example.com/identity_credential'
const statusListUri = 'https://example.com/status-list'
const iat = Math.floor(Date.now() / 1000)

describe('SD-JWT VC verification', () => {
  test('issues and verifies an SD-JWT VC with jose callbacks, including its status', async () => {
    const issuer = await createKey()
    const statusListIssuer = await createKey()

    const { jwt: statusListJwt } = await signStatusListJwt({
      statusList: new StatusList([0, 1], 1),
      payload: { iss: 'https://example.com', sub: statusListUri, iat },
      signer: { method: 'custom', alg: 'ES256' },
      signJwsCallback: statusListIssuer.signJws,
    })
    const verifyStatusJws = vi.fn(statusListIssuer.verifyJws)

    const instance = new SdJwtVcInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      verifyJws: issuer.verifyJws,
      status: { verifyJws: verifyStatusJws, fetchStatusList: async () => statusListJwt },
    })

    const credential = await instance.issue(
      {
        vct,
        iss: 'https://issuer.example',
        aud: 'https://verifier.example',
        status: { status_list: { uri: statusListUri, idx: 0 } },
        name: 'Ada',
      },
      { _sd: ['name'] },
      { signer: { method: 'jwk', alg: 'ES256', publicJwk: issuer.publicJwk } }
    )

    // The expected audience is about the credential, and is not applied to the Status List Token
    const result = await instance.verify(credential, { expectedAudience: 'https://verifier.example' })
    expect(result.header.typ).toBe('dc+sd-jwt')
    expect(result.signer?.publicJwk).toEqual(issuer.publicJwk)
    expect(verifyStatusJws).toHaveBeenCalledTimes(1)

    const revoked = await instance.issue({ vct, status: { status_list: { uri: statusListUri, idx: 1 } } }, undefined, {
      signer: { method: 'custom', alg: 'ES256' },
    })
    await expect(instance.verify(revoked)).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: 1, status: StatusType.Invalid })
    )
  })

  // SD-JWT VC draft 23, Section 2.2.1: dc+sd-jwt replaced vc+sd-jwt, which is rejected too
  test('requires the typ of an SD-JWT VC, and rejects the legacy vc+sd-jwt', async () => {
    const issuer = await createKey()
    const core = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      signAlg: 'ES256',
    })
    const vc = new SdJwtVcInstance({ hasher: digest, saltGenerator: generateSalt, verifyJws: issuer.verifyJws })

    const withoutTyp = await core.issue({ vct })
    await expect(vc.verify(withoutTyp)).rejects.toEqual(sdJwtIssue(['typ'], 'invalid_typ'))

    const legacyTyp = await core.issue({ vct }, undefined, { header: { typ: 'vc+sd-jwt' } })
    await expect(vc.verify(legacyTyp)).rejects.toEqual(sdJwtIssue(['typ'], 'invalid_typ'))
  })

  test('requires vct to issue', async () => {
    const issuer = await createKey()
    const vc = new SdJwtVcInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      signAlg: 'ES256',
      verifyJws: issuer.verifyJws,
    })

    await expect(vc.issue({ name: 'Ada' } as never)).rejects.toEqual(sdJwtIssue(['vct'], 'missing_value'))
  })
})

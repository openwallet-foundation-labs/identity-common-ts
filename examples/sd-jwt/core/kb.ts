import type { DisclosureFrame } from '@sd-jwt/core'
import { SdJwtInstance } from '@sd-jwt/core'
import { createSignerVerifier, digest, ES256, generateSalt } from './utils'

;(async () => {
  // The issuer and the holder use the same key in this example
  const { signJws, verifyJws, publicJwk } = await createSignerVerifier()

  // Create SdJwt instance for use
  const sdjwt = new SdJwtInstance({
    signJws,
    signAlg: ES256.alg,
    verifyJws,
    hasher: digest,
    saltGenerator: generateSalt,
    keyBinding: { signAlg: ES256.alg },
  })
  const claims = {
    // The key of the holder, which the key binding JWT is verified with
    cnf: { jwk: publicJwk },
    firstname: 'John',
    lastname: 'Doe',
    ssn: '123-45-6789',
    id: '1234',
  }
  const disclosureFrame: DisclosureFrame<typeof claims> = {
    _sd: ['ssn', 'id'],
  }

  const KbJwtPayload = {
    iat: Math.floor(Date.now() / 1000),
    aud: 'https://example.com',
    nonce: '1234',
    custom: 'data',
  }

  const encodedSdjwt = await sdjwt.issue(claims, disclosureFrame)
  console.log('encodedSdjwt:', encodedSdjwt)
  const sdjwttoken = await sdjwt.decode(encodedSdjwt)
  console.log(sdjwttoken)

  const presentedSdJwt = await sdjwt.present<typeof claims>(
    encodedSdjwt,
    { id: true },
    {
      kb: {
        payload: KbJwtPayload,
      },
    }
  )

  const verified = await sdjwt.verify(presentedSdJwt, {
    requiredClaimKeys: ['id'],
    keyBinding: { nonce: '1234' },
  })
  console.log(verified)
})()

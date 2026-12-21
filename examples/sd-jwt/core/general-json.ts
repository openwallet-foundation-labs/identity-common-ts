import type { DisclosureFrame } from '@sd-jwt/core'
import { GeneralJson, SdJwtGeneralJsonInstance, SdJwtInstance } from '@sd-jwt/core'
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
  const generalJsonSdJwt = new SdJwtGeneralJsonInstance({
    hasher: digest,
    verifyJws,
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
    _sd: ['firstname', 'id'],
  }

  const KbJwtPayload = {
    iat: Math.floor(Date.now() / 1000),
    aud: 'https://example.com',
    nonce: '1234',
    custom: 'data',
  }

  const encodedSdjwt = await sdjwt.issue(claims, disclosureFrame)
  console.log('encodedSdjwt:', encodedSdjwt)

  const generalJson = GeneralJson.fromEncode(encodedSdjwt)
  console.log('generalJson(credential): ', generalJson.toJson())

  const presentedSdJwt = await sdjwt.present<typeof claims>(
    encodedSdjwt,
    { id: true },
    {
      kb: {
        payload: KbJwtPayload,
      },
    }
  )

  const generalPresentationJson = GeneralJson.fromEncode(presentedSdJwt)

  await generalPresentationJson.addSignature({
    protectedHeader: {
      typ: 'sd+jwt',
      kid: 'key-1',
    },
    signJws,
    signer: { method: 'custom', alg: ES256.alg },
    kid: 'key-1',
  })

  console.log('flattenJson(presentation): ', JSON.stringify(generalPresentationJson.toJson(), null, 2))

  const verified = await sdjwt.verify(presentedSdJwt, {
    requiredClaimKeys: ['id'],
    keyBinding: { nonce: '1234' },
  })
  console.log(verified)

  const generalVerified = await generalJsonSdJwt.verify(generalJson)
  console.log(generalVerified)
})()

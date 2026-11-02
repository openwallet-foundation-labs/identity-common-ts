import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc'
import { createSignerVerifier, digest, ES256, generateSalt } from './utils'

;(async () => {
  const { signJws, verifyJws, publicJwk } = await createSignerVerifier()

  // Create SdJwt instance for use
  const sdjwt = new SdJwtVcInstance({
    signJws,
    signAlg: ES256.alg,
    verifyJws,
    hasher: digest,
    saltGenerator: generateSalt,
  })

  // this is an example of an SD-JWT VC, which the holder received from the issuer
  const data = await sdjwt.issue(
    {
      iss: 'https://example.com/issuer',
      iat: 1683000000,
      exp: 1883000000,
      vct: 'https://credentials.example.com/identity_credential',
      cnf: { jwk: publicJwk },
      given_name: 'John',
      family_name: 'Doe',
      email: 'johndoe@example.com',
      phone_number: '+1-202-555-0101',
      address: {
        street_address: '123 Main St',
        locality: 'Anytown',
        region: 'Anystate',
        country: 'US',
      },
      birthdate: '1940-01-01',
      is_over_18: true,
      is_over_21: true,
      is_over_65: true,
    },
    {
      _sd: [
        'given_name',
        'family_name',
        'email',
        'phone_number',
        'address',
        'birthdate',
        'is_over_18',
        'is_over_21',
        'is_over_65',
      ],
    }
  )

  const decodedObject = await sdjwt.decode(data)
  console.log(decodedObject)

  const claims = await sdjwt.getClaims(data)
  console.log(claims)
})()

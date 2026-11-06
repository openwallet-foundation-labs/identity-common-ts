import { base64url, parseWithErrorHandling } from '@owf/identity-common'
import { JoseValidationError, jwsHeaderFromSigner, signCompactJws } from '@owf/jose'
import { splitSdJwt } from './decode'
import type { JwtSigning } from './jwt'
import { SD_SEPARATOR } from './types'
import { SdJwtError } from './utils'
import { zSdJwtHeader } from './z-sd-jwt'

export type GeneralJsonData = {
  payload: string
  disclosures: Array<string>
  kb_jwt?: string
  signatures: Array<{
    protected: string
    signature: string
    kid?: string
  }>
}

export type GeneralJsonSerialized = {
  payload: string
  signatures: Array<{
    header: {
      disclosures?: Array<string>
      kid?: string
      kb_jwt?: string
      [key: string]: unknown
    }
    protected: string
    signature: string
  }>
}

export class GeneralJson {
  public payload: string
  public disclosures: Array<string>
  public kb_jwt?: string
  public signatures: Array<{
    protected: string
    signature: string
    kid?: string
  }>

  constructor(data: GeneralJsonData) {
    this.payload = data.payload
    this.disclosures = data.disclosures
    this.kb_jwt = data.kb_jwt
    this.signatures = data.signatures
  }

  public static fromEncode(encodedSdJwt: string) {
    const { jwt, disclosures, kbJwt } = splitSdJwt(encodedSdJwt)

    const { 0: protectedHeader, 1: payload, 2: signature } = jwt.split('.')
    if (!protectedHeader || !payload || !signature) {
      throw new SdJwtError('Invalid JWT')
    }

    return new GeneralJson({
      payload,
      disclosures,
      kb_jwt: kbJwt,
      signatures: [
        {
          protected: protectedHeader,
          signature,
        },
      ],
    })
  }

  public static fromSerialized(json: GeneralJsonSerialized) {
    if (!json.signatures[0]) {
      throw new SdJwtError('Invalid JSON')
    }
    // RFC 7515 Section 4.1.11: crit MUST be integrity protected
    if (json.signatures.some((s) => s.header && 'crit' in s.header)) {
      throw new SdJwtError('crit MUST only appear in the protected header')
    }
    for (let index = 1; index < json.signatures.length; index++) {
      const header = json.signatures[index].header
      if (header && ('disclosures' in header || 'kb_jwt' in header)) {
        throw new SdJwtError('disclosures and kb_jwt MUST only appear in the first unprotected header')
      }
    }
    const disclosures = json.signatures[0].header?.disclosures ?? []
    const kb_jwt = json.signatures[0].header?.kb_jwt
    return new GeneralJson({
      payload: json.payload,
      disclosures,
      kb_jwt,
      signatures: json.signatures.map((s) => {
        return {
          protected: s.protected,
          signature: s.signature,
          kid: s.header?.kid,
        }
      }),
    })
  }

  public toJson() {
    return {
      payload: this.payload,
      signatures: this.signatures.map((s, i) => {
        if (i !== 0) {
          // If present, disclosures and kb_jwt, MUST be included in the first unprotected header and
          // MUST NOT be present in any following unprotected headers.
          return {
            header: {
              kid: s.kid,
            },
            protected: s.protected,
            signature: s.signature,
          }
        }
        return {
          header: {
            disclosures: this.disclosures,
            kid: s.kid,
            kb_jwt: this.kb_jwt,
          },
          protected: s.protected,
          signature: s.signature,
        }
      }),
    }
  }

  public toEncoded(index: number) {
    if (index < 0 || index >= this.signatures.length) {
      throw new SdJwtError('Index out of bounds')
    }
    const data: string[] = []

    const { protected: protectedHeader, signature } = this.signatures[index]
    const jwt = `${protectedHeader}.${this.payload}.${signature}`
    data.push(jwt)

    if (this.disclosures && this.disclosures.length > 0) {
      const disclosures = this.disclosures.join(SD_SEPARATOR)
      data.push(disclosures)
    }

    const kb = this.kb_jwt ?? ''
    data.push(kb)
    return data.join(SD_SEPARATOR)
  }

  /**
   * Adds a signature over the payload. The header parameters that identify the signer are added to the
   * protected header, as `SdJwtGeneralJsonInstance.issue` adds them, and `alg` is taken from the signer.
   * The protected header is validated as the header of an issuer-signed JWT.
   *
   * The signature is over the payload exactly as it is serialized, so the payload has to be canonical
   * base64url.
   */
  public async addSignature({
    protectedHeader,
    signJws,
    signer,
    kid,
  }: JwtSigning & { protectedHeader: Record<string, unknown>; kid?: string }) {
    const header = parseWithErrorHandling(
      zSdJwtHeader,
      { ...jwsHeaderFromSigner(signer), ...protectedHeader, alg: signer.alg },
      'Unable to add the signature, invalid protected header',
      JoseValidationError
    )

    // The signature is computed over the payload as it is encoded again, which only is the payload
    // that is stored when that is canonical: a signature over any other encoding never verifies.
    const payload = base64url.decode(this.payload)
    if (base64url.encode(payload) !== this.payload) {
      throw new SdJwtError('Unable to add the signature, the payload is not canonical base64url')
    }

    const { compact, signature } = await signCompactJws({
      protectedHeader: header,
      payload,
      signer,
      signJwsCallback: signJws,
    })

    const [encodedProtectedHeader] = compact.split('.')
    this.signatures.push({
      protected: encodedProtectedHeader,
      signature,
      kid,
    })
  }
}

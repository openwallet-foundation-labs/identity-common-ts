import { splitSdJwt } from './decode'
import { SD_SEPARATOR } from './types'
import { SdJwtError } from './utils'

export type FlattenJsonData = {
  jwtData: {
    protected: string
    payload: string
    signature: string
  }
  disclosures: Array<string>
  kb_jwt?: string
}

export type FlattenJsonSerialized = {
  payload: string
  signature: string
  protected: string
  header: {
    disclosures: Array<string>
    kb_jwt?: string
  }
}

export class FlattenJson {
  public disclosures: Array<string>
  public kb_jwt?: string

  public payload: string
  public signature: string
  public protected: string

  constructor(data: FlattenJsonData) {
    this.disclosures = data.disclosures
    this.kb_jwt = data.kb_jwt
    this.payload = data.jwtData.payload
    this.signature = data.jwtData.signature
    this.protected = data.jwtData.protected
  }

  public static fromEncode(encodedSdJwt: string) {
    const { jwt, disclosures, kbJwt } = splitSdJwt(encodedSdJwt)

    const { 0: protectedHeader, 1: payload, 2: signature } = jwt.split('.')
    if (!protectedHeader || !payload || !signature) {
      throw new SdJwtError('Invalid JWT', { code: 'invalid_format', context: { format: 'jwt' } })
    }

    return new FlattenJson({
      jwtData: {
        protected: protectedHeader,
        payload,
        signature,
      },
      disclosures,
      kb_jwt: kbJwt,
    })
  }

  public static fromSerialized(json: FlattenJsonSerialized) {
    return new FlattenJson({
      jwtData: {
        protected: json.protected,
        payload: json.payload,
        signature: json.signature,
      },
      disclosures: json.header.disclosures,
      kb_jwt: json.header.kb_jwt,
    })
  }

  public toJson(): FlattenJsonSerialized {
    return {
      payload: this.payload,
      signature: this.signature,
      protected: this.protected,
      header: {
        disclosures: this.disclosures,
        kb_jwt: this.kb_jwt,
      },
    }
  }

  public toEncoded() {
    const data: string[] = []

    const jwt = `${this.protected}.${this.payload}.${this.signature}`
    data.push(jwt)

    if (this.disclosures && this.disclosures.length > 0) {
      const disclosures = this.disclosures.join(SD_SEPARATOR)
      data.push(disclosures)
    }

    const kb_jwt = this.kb_jwt ?? ''
    data.push(kb_jwt)
    return data.join(SD_SEPARATOR)
  }
}

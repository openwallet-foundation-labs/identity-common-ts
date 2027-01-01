import { CoseKey, type DigestAlgorithm, type SignatureAlgorithm } from '@owf/cose'
import type { MdocContext } from './context'
import type {
  DeviceKeyInfo,
  DeviceKeyInfoOptions,
  DocType,
  IssuerSigned,
  Namespace,
  NamespaceElements,
  Status,
  StatusOptions,
  ValidityInfo,
  ValidityInfoOptions,
} from './mdoc'
import { IssuerSignedBuilder } from './mdoc/builders'

export class Issuer {
  private isb: IssuerSignedBuilder

  public constructor(docType: DocType, ctx: Pick<MdocContext, 'cose' | 'crypto'>) {
    this.isb = new IssuerSignedBuilder(docType, ctx)
  }

  /**
   * Add data elements to a namespace. The elements of the mDL and EU PID namespaces are typed, and validated by
   * {@link sign}.
   */
  public addIssuerNamespace<Name extends Namespace>(namespace: Name, value: NamespaceElements<Name>) {
    this.isb = this.isb.addIssuerNamespace(namespace, value)
    return this
  }

  /**
   * @throws InvalidDataElementsError when the elements of an mDL or EU PID namespace do not conform to its specification
   */
  public async sign(options: {
    signingKey: CoseKey | Record<string | number, unknown>
    algorithm: SignatureAlgorithm
    digestAlgorithm: DigestAlgorithm
    validityInfo: ValidityInfo | ValidityInfoOptions
    deviceKeyInfo: DeviceKeyInfo | DeviceKeyInfoOptions
    certificates: Uint8Array[]
    /**
     * Optional Status structure to embed in the MSO. See
     * ISO/IEC 18013-5 second edition (CD), 12.3.6.
     */
    status?: Status | StatusOptions
    /**
     * Add a SHA-256 `x5t` of the leaf certificate to the protected header, as the second edition of
     * ISO/IEC 18013-5 recommends. Off by default, as the first edition has nothing but `alg` there.
     */
    includeX5t?: boolean
  }): Promise<IssuerSigned> {
    const signingKey = options.signingKey instanceof CoseKey ? options.signingKey : CoseKey.fromJwk(options.signingKey)
    return await this.isb.sign({ ...options, signingKey })
  }
}

import { CborStructure, TypedMap, typedMap } from '@owf/cose'
import { base64url, errorMessageValue, hasValidationErrors, prefixIssuePaths } from '@owf/identity-common'
import { z } from 'zod'
import type { MdocContext } from '../../context'
import { assertVerified, MdocVerificationIssues } from '../verification-result'
import {
  IssuerAuth,
  type IssuerAuthEncodedStructure,
  type IssuerAuthVerificationResult,
  type IssuerAuthVerifyOptions,
} from './issuer-auth'
import { IssuerNamespaces, type IssuerNamespacesEncodedStructure } from './issuer-namespaces'
import type { IssuerSignedItem } from './issuer-signed-item'
import type { Namespace } from './namespace'

// 18013-5 8.3.2.1.2.2: `nameSpaces` is optional, and left out when no issuer-signed element is
// disclosed, as `IssuerNameSpaces` must have at least one namespace.
const zIssuerSigned = typedMap([
  ['nameSpaces', z.instanceof(IssuerNamespaces).exactOptional()],
  ['issuerAuth', z.instanceof(IssuerAuth)],
])

export type IssuerSignedDecodedStructure = z.output<typeof zIssuerSigned>
export type IssuerSignedEncodedStructure = z.input<typeof zIssuerSigned>

export type IssuerSignedOptions = {
  issuerNamespaces?: IssuerNamespaces
  issuerAuth: IssuerAuth
}

export type IssuerSignedVerificationResult = IssuerAuthVerificationResult

export class IssuerSigned extends CborStructure<IssuerSignedEncodedStructure, IssuerSignedDecodedStructure> {
  public static override get encodingSchema() {
    return z.codec(zIssuerSigned.in, zIssuerSigned.out, {
      decode: (input) => {
        const map: IssuerSignedDecodedStructure = TypedMap.fromMap(input)

        // Need to transform namespace into class type
        if (input.has('nameSpaces')) {
          map.set(
            'nameSpaces',
            IssuerNamespaces.fromEncodedStructure(input.get('nameSpaces') as IssuerNamespacesEncodedStructure)
          )
        }

        // Need to transform namespace into class type
        map.set('issuerAuth', IssuerAuth.fromEncodedStructure(input.get('issuerAuth') as IssuerAuthEncodedStructure))

        return map
      },
      encode: (output) => {
        const map = output.toMap() as Map<unknown, unknown>
        const nameSpaces = output.get('nameSpaces')
        if (nameSpaces !== undefined) map.set('nameSpaces', nameSpaces.encodedStructure)
        map.set('issuerAuth', output.get('issuerAuth').encodedStructure)

        return map
      },
    })
  }

  public get issuerNamespaces() {
    return this.structure.get('nameSpaces')
  }

  public get issuerAuth() {
    return this.structure.get('issuerAuth')
  }

  public getIssuerNamespace(namespace: Namespace) {
    return this.issuerNamespaces?.getIssuerNamespace(namespace)
  }

  public getPrettyClaims(namespace: Namespace) {
    const issuerSignedItems = this.getIssuerNamespace(namespace)
    if (!issuerSignedItems) return undefined

    return Object.fromEntries(issuerSignedItems.map((item) => [item.elementIdentifier, item.elementValue]))
  }

  public get encodedForOid4Vci() {
    return base64url.encode(this.encode())
  }

  public static fromEncodedForOid4Vci(encoded: string): IssuerSigned {
    // biome-ignore lint/complexity/noThisInStatic: this.decode is intentional for subclass support
    return this.decode(base64url.decode(encoded)) as IssuerSigned
  }

  /**
   * Verify the digests of the elements, and the issuer auth with its status.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public async verify(
    options: IssuerAuthVerifyOptions,
    ctx: Pick<MdocContext, 'x509' | 'crypto' | 'cose' | 'fetch' | 'fetchLimits'>
  ): Promise<IssuerSignedVerificationResult> {
    return assertVerified(await this.safeVerify(options, ctx))
  }

  /** {@link IssuerSigned.verify}, but returns a failed check as an issue of a result that is not `valid` */
  public async safeVerify(
    options: IssuerAuthVerifyOptions,
    ctx: Pick<MdocContext, 'x509' | 'crypto' | 'cose' | 'fetch' | 'fetchLimits'>
  ): Promise<IssuerSignedVerificationResult> {
    const { valueDigests, digestAlgorithm } = this.issuerAuth.mobileSecurityObject

    const issues = new MdocVerificationIssues()

    if (!digestAlgorithm) {
      issues.add({
        code: 'unsupported',
        path: ['issuerAuth', 'mobileSecurityObject', 'digestAlgorithm'],
        message: 'Issuer Auth must include a supported digestAlgorithm element',
      })
    }

    const namespaces = this.issuerNamespaces?.issuerNamespaces ?? new Map<string, IssuerSignedItem[]>()

    await Promise.all(
      Array.from(namespaces.entries()).map(async ([ns, nsItems]) => {
        const namespace = errorMessageValue(ns)
        const path = ['issuerNamespaces', ns]

        if (!valueDigests?.valueDigests.has(ns)) {
          issues.add({
            code: 'missing_value',
            path: ['issuerAuth', 'mobileSecurityObject', 'valueDigests', ns],
            message: `Issuer Auth must include digests for namespace: ${namespace}`,
            context: { expected: 'digests' },
          })
        }

        // 18013-5 8.3.2.1.2.2: the mdoc shall not include two or more IssuerSignedItem elements with
        // the same element identifier in a single namespace and document.
        const elementIdentifiers = nsItems.map((item) => item.elementIdentifier)
        const duplicates = new Set(elementIdentifiers.filter((id, index) => elementIdentifiers.indexOf(id) !== index))
        for (const id of duplicates) {
          issues.add({
            code: 'duplicate_element',
            path: [...path, id],
            message: `Namespace ${namespace} includes multiple elements for '${errorMessageValue(id)}'`,
          })
        }

        const verifications = await Promise.all(
          nsItems.map(async (ev) => ({ ev, isValid: await ev.isValid(ns, this.issuerAuth, ctx) }))
        )

        for (const { ev } of verifications.filter((v) => !v.isValid)) {
          issues.add({
            code: 'digest_mismatch',
            path: [...path, ev.elementIdentifier],
            message: `The calculated digest for ${namespace}/${errorMessageValue(ev.elementIdentifier)} attribute must match the digest in the issuerAuth element`,
          })
        }

        if (ns === 'org.iso.18013.5.1') {
          const certificateData = await ctx.x509.getCertificateData({
            certificate: this.issuerAuth.certificate,
          })
          if (!certificateData.issuerName) {
            issues.add({
              code: 'missing_value',
              path: ['issuerAuth', 'certificateChain'],
              message:
                "The 'issuing_country' and 'issuing_jurisdiction' cannot be verified because the DS certificate was not provided",
              context: { expected: 'issuer name' },
            })
          } else {
            const subjectFields = [
              ['issuing_country', 'countryName', this.issuerAuth.getIssuingCountry(ctx)],
              ['issuing_jurisdiction', 'stateOrProvinceName', this.issuerAuth.getIssuingStateOrProvince(ctx)],
            ] as const
            for (const [elementIdentifier, subjectField, expected] of subjectFields) {
              const invalid = verifications.find(
                (v) =>
                  v.ev.elementIdentifier === elementIdentifier &&
                  (!v.isValid || !v.ev.matchCertificate(this.issuerAuth, ctx))
              )
              if (!invalid) continue

              const actual = invalid.ev.elementValue
              issues.add({
                code: 'issuer_certificate_mismatch',
                path: [...path, elementIdentifier],
                message: `The '${elementIdentifier}' (${errorMessageValue(String(actual))}) must match the '${subjectField}' (${errorMessageValue(String(expected))}) in the subject field within the issuer certificate`,
                context: { expected, actual },
              })
            }
          }
        }
      })
    )

    // The issuer auth comes last, as it ends with the status check of the MSO, which must not run for an
    // mdoc that fails a check that needs no network access (Token Status List § 8.3).
    const issuerAuthResult = await this.issuerAuth.safeVerify(
      { ...options, status: hasValidationErrors(issues.issues) ? { disableValidation: true } : options.status },
      ctx
    )
    issues.issues.push(...prefixIssuePaths('issuerAuth', issuerAuthResult.issues))

    return { ...issuerAuthResult, ...issues.result() }
  }

  public static create(options: IssuerSignedOptions): IssuerSigned {
    const map: IssuerSignedDecodedStructure = new TypedMap([])

    if (options.issuerNamespaces) {
      map.set('nameSpaces', options.issuerNamespaces)
    }

    map.set('issuerAuth', options.issuerAuth)

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }
}

import { hasher } from '@owf/crypto'
import { base64, compareBytes, errorMessageValue } from '@owf/identity-common'
import { parseWithSchemaMetaError, SchemaMetaError } from './schema-meta-error'
import { mergeTypeMetadata, type TypeMetadata, zTypeMetadata } from './type-metadata'
import type { ResolvedSchemaReference, ResolverContent, ResolveSchemaReferencesOptions, SchemaUri } from './types'

const DEFAULT_MAX_EXTENDS_DEPTH = 10

interface FetchOptions {
  resolve: ResolveSchemaReferencesOptions['resolve']
  verifyIntegrity: boolean
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseSri(integrity: string): { algorithm: 'sha256'; digest: Uint8Array } {
  const token = integrity.trim().split(/\s+/)[0]
  const separatorIndex = token.indexOf('-')

  if (separatorIndex <= 0 || separatorIndex >= token.length - 1) {
    throw new SchemaMetaError(`integrity invalid format '${errorMessageValue(integrity)}'`)
  }

  const algorithm = token.slice(0, separatorIndex)
  const digestValue = token.slice(separatorIndex + 1)

  if (algorithm !== 'sha256') {
    throw new SchemaMetaError(`integrity unsupported algorithm '${errorMessageValue(algorithm)}'`)
  }

  let digest: Uint8Array
  try {
    digest = base64.decode(digestValue)
  } catch {
    throw new SchemaMetaError(`integrity invalid base64 digest`)
  }

  if (digest.length === 0) {
    throw new SchemaMetaError(`integrity invalid base64 digest`)
  }

  return { algorithm, digest }
}

/**
 * SRI is defined over the bytes as transferred, so a resolver that returns already-parsed
 * content has destroyed the only thing the digest can be checked against.
 */
function verifySriIntegrity(content: ResolverContent, integrity: string): void {
  if (typeof content !== 'string' && !(content instanceof Uint8Array)) {
    throw new SchemaMetaError(
      'integrity cannot be verified over parsed content: return the response body as a string or Uint8Array'
    )
  }

  const { algorithm, digest } = parseSri(integrity)
  // Hash a copy of the view's bytes: content.buffer is the whole backing buffer, which is larger than the view
  // for a subarray or a pooled Node.js Buffer, while only the view is parsed. Buffer#slice() would not copy.
  const actual = hasher(content instanceof Uint8Array ? new Uint8Array(content).buffer : content, algorithm)

  if (!compareBytes(actual, digest)) {
    throw new SchemaMetaError('integrity mismatch')
  }
}

function parseJsonContent(content: ResolverContent): unknown {
  if (content instanceof Uint8Array) {
    return JSON.parse(new TextDecoder().decode(content)) as unknown
  }

  if (typeof content === 'string') {
    return JSON.parse(content) as unknown
  }

  return content
}

async function fetchDocument(
  uri: string,
  integrity: string | undefined,
  context: string,
  options: FetchOptions
): Promise<unknown> {
  let content: ResolverContent

  try {
    const result = await options.resolve(uri)
    content = result.content
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new SchemaMetaError(`${context} resolve failed: ${message}`)
  }

  if (options.verifyIntegrity && integrity) {
    try {
      verifySriIntegrity(content, integrity)
    } catch (error) {
      if (error instanceof SchemaMetaError) {
        throw new SchemaMetaError(`${context.replace(/\.uri$/, '')}.${error.message}`)
      }

      const message = error instanceof Error ? error.message : String(error)
      throw new SchemaMetaError(`${context}.integrity verification failed: ${message}`)
    }
  }

  try {
    return parseJsonContent(content)
  } catch {
    throw new SchemaMetaError(`${context} is not valid JSON`)
  }
}

function parseTypeMetadata(document: unknown, context: string): TypeMetadata {
  return parseWithSchemaMetaError(zTypeMetadata, document, `${context} is not valid SD-JWT VC Type Metadata`)
}

/**
 * Walk the `extends` chain towards its root and fold the documents back together, so the
 * returned document carries the inherited claims and members.
 */
async function resolveExtendsChain(
  document: TypeMetadata,
  context: string,
  options: FetchOptions & { maxExtendsDepth: number; visited: Set<string> }
): Promise<TypeMetadata> {
  const chain: TypeMetadata[] = [document]
  let current = document
  let depth = 0

  while (current.extends !== undefined) {
    if (depth >= options.maxExtendsDepth) {
      throw new SchemaMetaError(`${context}.extends exceeds the maximum depth of ${options.maxExtendsDepth}`)
    }

    if (options.visited.has(current.extends)) {
      throw new SchemaMetaError(`${context}.extends forms a cycle at '${errorMessageValue(current.extends)}'`)
    }

    options.visited.add(current.extends)

    const extendsContext = `${context}.extends[${depth}]`
    const parentDocument = await fetchDocument(current.extends, current['extends#integrity'], extendsContext, options)

    current = parseTypeMetadata(parentDocument, extendsContext)
    chain.push(current)
    depth += 1
  }

  return chain.reduceRight((parent, child) => mergeTypeMetadata(parent, child))
}

async function resolveSdJwtReference(
  document: unknown,
  schemaUri: Extract<SchemaUri, { formatIdentifier: 'dc+sd-jwt' }>,
  context: string,
  options: FetchOptions & { maxExtendsDepth: number }
): Promise<{ typeMetadata?: TypeMetadata; parsedSchema?: Record<string, unknown> }> {
  // References that are a plain JSON Schema rather than Type Metadata stay supported.
  if (!isPlainObject(document) || typeof document.vct !== 'string') {
    return { parsedSchema: isPlainObject(document) ? document : undefined }
  }

  const typeMetadata = await resolveExtendsChain(parseTypeMetadata(document, context), context, {
    ...options,
    visited: new Set<string>([schemaUri.uri]),
  })

  if (typeMetadata.vct !== schemaUri.meta.vct) {
    throw new SchemaMetaError(
      `${context}.vct '${errorMessageValue(typeMetadata.vct)}' does not match the catalogue entry vct '${errorMessageValue(schemaUri.meta.vct)}'`
    )
  }

  return { typeMetadata }
}

export async function resolveSchemaReferences(
  options: ResolveSchemaReferencesOptions
): Promise<ResolvedSchemaReference[]> {
  const {
    schemaMeta,
    selectedFormats,
    resolve,
    verifyIntegrity = true,
    maxExtendsDepth = DEFAULT_MAX_EXTENDS_DEPTH,
  } = options
  const selectedSet = selectedFormats ? new Set(selectedFormats) : undefined
  const fetchOptions: FetchOptions = { resolve, verifyIntegrity }
  const resolved: ResolvedSchemaReference[] = []

  for (const [index, schemaUri] of schemaMeta.schemaURIs.entries()) {
    if (selectedSet && !selectedSet.has(schemaUri.formatIdentifier)) {
      continue
    }

    const context = `schemaURIs[${index}]`
    const rawSchema = await fetchDocument(schemaUri.uri, schemaUri.integrity, `${context}.uri`, fetchOptions)

    const { typeMetadata, parsedSchema } =
      schemaUri.formatIdentifier === 'dc+sd-jwt'
        ? await resolveSdJwtReference(rawSchema, schemaUri, context, { ...fetchOptions, maxExtendsDepth })
        : { typeMetadata: undefined, parsedSchema: isPlainObject(rawSchema) ? rawSchema : undefined }

    resolved.push({
      format: schemaUri.formatIdentifier,
      uri: schemaUri.uri,
      integrity: schemaUri.integrity,
      meta: schemaUri.meta,
      rawSchema,
      typeMetadata,
      parsedSchema,
    })
  }

  return resolved
}

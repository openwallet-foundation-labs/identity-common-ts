import { IdentityError, parseWithSchema, validationErrorMessage } from '@owf/identity-common'
import type { z } from 'zod'

export class SchemaMetaError extends IdentityError {
  constructor(message: string, details?: unknown) {
    super(message, details)
    this.name = 'SchemaMetaError'
  }
}

/**
 * Parse a value with a schema, throwing a {@link SchemaMetaError} that lists the errors when it does not
 * validate. The message escapes and limits the paths and messages, as they can hold the input, see
 * {@link validationErrorMessage}.
 */
export function parseWithSchemaMetaError<Schema extends z.ZodType>(
  schema: Schema,
  value: unknown,
  message: string
): z.output<Schema> {
  const result = parseWithSchema(schema, value)
  if (!result.success) throw new SchemaMetaError(validationErrorMessage(message, result.issues))
  return result.data
}

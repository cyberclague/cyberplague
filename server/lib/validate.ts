import Ajv, { type ErrorObject } from "ajv";
import { badRequest } from "./http-error";

const ajv = new Ajv({
  allErrors: true,
  strict: false,
  allowUnionTypes: true,
  validateFormats: false,
});

export type SchemaValidationError = {
  path: string;
  message: string;
  keyword: string;
};

function formatErrors(errors: ErrorObject[] | null | undefined): SchemaValidationError[] {
  return (errors ?? []).map(error => ({
    path: error.instancePath || "/",
    message: error.message ?? "Invalid value",
    keyword: error.keyword,
  }));
}

/**
 * Validate an item against its collection schema.
 * An empty or missing schema means "accept any JSON object".
 */
export function validateItemData(
  schema: Record<string, unknown> | null | undefined,
  data: unknown
): void {
  if (!schema || Object.keys(schema).length === 0) return;

  let validate;
  try {
    validate = ajv.compile(schema);
  } catch (error) {
    throw badRequest(`Invalid collection schema: ${(error as Error).message}`);
  }

  if (!validate(data)) {
    throw badRequest("Item does not match the collection schema", formatErrors(validate.errors));
  }
}

/** Compile a collection schema without requiring any instance to match it. */
export function assertValidSchema(schema: Record<string, unknown> | null | undefined): void {
  if (!schema || Object.keys(schema).length === 0) return;
  try {
    ajv.compile(schema);
  } catch (error) {
    throw badRequest(`Invalid collection schema: ${(error as Error).message}`);
  }
}

export function assertJsonObject(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(`${field} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

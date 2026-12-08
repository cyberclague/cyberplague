/** Error shape shared by the public REST API and the panel's tRPC layer. */
export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message: string, details?: unknown) =>
  new ApiError(400, "bad_request", message, details);

export const unauthorized = (message = "Invalid or missing API key") =>
  new ApiError(401, "unauthorized", message);

export const forbidden = (message = "This key does not grant the required scope") =>
  new ApiError(403, "forbidden", message);

export const notFound = (message = "Resource not found") =>
  new ApiError(404, "not_found", message);

export const conflict = (message: string) => new ApiError(409, "conflict", message);

export const gone = (message = "Resource is no longer available") =>
  new ApiError(410, "gone", message);

export const tooManyRequests = (retryAfter: number) =>
  new ApiError(429, "rate_limited", "Too many requests", { retryAfter });

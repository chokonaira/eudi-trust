/** Why a trusted list, a signature or a certificate was refused. */
export type TrustErrorCode =
  | 'XML_INVALID'
  | 'XML_FORBIDDEN'
  | 'XML_TOO_LARGE'
  | 'SIGNATURE_MISSING'
  | 'SIGNATURE_SCOPE'
  | 'SIGNATURE_INVALID'
  | 'SIGNATURE_UNTRUSTED'
  | 'LIST_INVALID'
  | 'LIST_EXPIRED'
  | 'LIST_MISMATCH'
  | 'LIST_ROLLBACK'
  | 'FETCH_FAILED'
  | 'CERTIFICATE_INVALID'
  | 'OPTIONS_INVALID';

/** Every failure this library reports on purpose is a `TrustError` with a stable `code`. */
export class TrustError extends Error {
  readonly code: TrustErrorCode;

  constructor(code: TrustErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'TrustError';
    this.code = code;
  }
}

export function isTrustError(value: unknown): value is TrustError {
  return value instanceof TrustError;
}

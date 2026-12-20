import { isTrustError, parseCertificate, type X509Certificate } from 'eudi-trust';

/** Limits on one call. */
export const MAX_INPUT_CHARS = 64 * 1024;
export const MAX_CERTIFICATES = 10;

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
const BASE64 = /^[A-Za-z0-9+/=\s]+$/;

/** A problem with what the caller sent; the message says how to fix it. */
export class InputError extends Error {}

/**
 * Read certificates from text, leaf first: one or more PEM blocks (text around them is ignored) or
 * a single base64 DER certificate.
 */
export function readCertificates(text: string): X509Certificate[] {
  if (text.length > MAX_INPUT_CHARS) {
    throw new InputError(`That is ${Math.round(text.length / 1024)} KB of text; up to 64 KB is accepted.`);
  }
  const blocks = [...text.matchAll(PEM_BLOCK)].map((m) => `-----BEGIN CERTIFICATE-----${m[1]}-----END CERTIFICATE-----`);
  if (blocks.length === 0) {
    const trimmed = text.trim();
    if (trimmed === '') throw new InputError('No certificate was given. Pass PEM text (-----BEGIN CERTIFICATE-----) or base64 DER.');
    if (!BASE64.test(trimmed)) throw new InputError('No certificate found. Pass PEM text (-----BEGIN CERTIFICATE-----) or base64 DER.');
    blocks.push(trimmed.replace(/\s+/g, ''));
  }
  if (blocks.length > MAX_CERTIFICATES) {
    throw new InputError(`That is ${blocks.length} certificates; up to ${MAX_CERTIFICATES} are checked at a time.`);
  }
  return blocks.map((block, i) => {
    try {
      return parseCertificate(block);
    } catch (error) {
      if (!isTrustError(error)) throw error;
      throw new InputError(
        blocks.length === 1
          ? 'That is not an X.509 certificate eudi-trust can read. Pass PEM (-----BEGIN CERTIFICATE-----) or base64 DER.'
          : `Certificate ${i + 1} of ${blocks.length} is not an X.509 certificate eudi-trust can read.`,
      );
    }
  });
}

/** Read an ISO 8601 date ("2026-12-18", noon UTC) or date-time; undefined means now. */
export function readTime(value: string | undefined): Date {
  if (value === undefined || value.trim() === '') return new Date();
  const text = value.trim();
  const date = /^\d{4}-\d{2}-\d{2}$/.test(text) ? new Date(`${text}T12:00:00Z`) : new Date(text);
  if (!/^\d{4}-\d{2}-\d{2}/.test(text) || Number.isNaN(date.getTime())) {
    throw new InputError(`"${text.slice(0, 40)}" is not an ISO 8601 date or date-time, such as 2026-12-18 or 2026-12-18T09:30:00Z.`);
  }
  return date;
}

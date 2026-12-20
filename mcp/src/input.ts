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

const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})$/;

/** Whether year, month and day name a real calendar day (no 30 February). */
function realDay(year: number, month: number, day: number): boolean {
  const d = new Date(Date.UTC(year, month - 1, day));
  return d.getUTCFullYear() === year && d.getUTCMonth() === month - 1 && d.getUTCDate() === day;
}

/**
 * Read the time a question is about. Accepts an ISO 8601 date ("2026-12-18", read as 12:00 UTC
 * that day) or a date-time with a time zone ("2026-12-18T09:30:00Z", "2026-12-18T10:30:00+01:00").
 * A date-time without a time zone is refused, because it would mean different moments on different
 * servers. Undefined or empty means now.
 */
export function readTime(value: string | undefined): Date {
  if (value === undefined || value.trim() === '') return new Date();
  const text = value.trim();
  const bad = () =>
    new InputError(
      `"${text.slice(0, 40)}" is not a date this server reads. Use an ISO 8601 date such as 2026-12-18 (read as 12:00 UTC), ` +
        'or a date-time with a time zone such as 2026-12-18T09:30:00Z or 2026-12-18T10:30:00+01:00.',
    );
  const dateOnly = DATE_ONLY.exec(text);
  const dateTime = dateOnly ? null : DATE_TIME.exec(text);
  const parts = dateOnly ?? dateTime;
  if (!parts) throw bad();
  const [year, month, day] = [Number(parts[1]), Number(parts[2]), Number(parts[3])];
  if (!realDay(year, month, day)) throw bad();
  if (dateTime) {
    const [hour, minute, second] = [Number(dateTime[4]), Number(dateTime[5]), Number(dateTime[6] ?? 0)];
    if (hour > 23 || minute > 59 || second > 59) throw bad();
    const offset = dateTime[7]!;
    if (offset !== 'Z' && (Number(offset.slice(1, 3)) > 14 || Number(offset.slice(4, 6)) > 59)) throw bad();
  }
  const date = dateOnly ? new Date(Date.UTC(year, month - 1, day, 12)) : new Date(text);
  if (Number.isNaN(date.getTime())) throw bad();
  return date;
}

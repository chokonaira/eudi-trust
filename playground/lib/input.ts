/** Limits on what one request may send. */
export const MAX_INPUT_CHARS = 64 * 1024;
export const MAX_CERTIFICATES = 10;

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
const BASE64 = /^[A-Za-z0-9+/=\s]+$/;

export class InputError extends Error {}

/**
 * Split pasted text into certificates, leaf first, as eudi-trust expects. Accepts PEM blocks (one
 * or more, any text around them is ignored) or a single bare base64 DER certificate.
 */
export function splitCertificates(text: string): string[] {
  if (text.length > MAX_INPUT_CHARS) {
    throw new InputError(`That is ${Math.round(text.length / 1024)} KB of text; the playground accepts up to 64 KB.`);
  }
  const blocks = [...text.matchAll(PEM_BLOCK)].map((m) => `-----BEGIN CERTIFICATE-----${m[1]}-----END CERTIFICATE-----`);
  if (blocks.length === 0) {
    const trimmed = text.trim();
    if (trimmed === '') throw new InputError('Paste a certificate first.');
    if (!BASE64.test(trimmed)) {
      throw new InputError('No certificate found. Paste PEM text (-----BEGIN CERTIFICATE-----) or base64 DER.');
    }
    blocks.push(trimmed.replace(/\s+/g, ''));
  }
  if (blocks.length > MAX_CERTIFICATES) {
    throw new InputError(`That is ${blocks.length} certificates; the playground checks up to ${MAX_CERTIFICATES} at a time.`);
  }
  return blocks;
}

export interface CertificateSummary {
  /** The common name, or the organisation when there is no common name. */
  name: string;
  /** The full distinguished name, in the order eudi-trust uses in its reasons. */
  subject: string;
  issuerName: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint: string;
}

/** "C=DE, O=…, CN=…" from Node's newline-separated distinguished name. */
export function oneLine(name: string): string {
  return name
    .split('\n')
    .map((part) => part.trim())
    .filter(Boolean)
    .join(', ');
}

/** The CN of a distinguished name, else its O, else the whole name. */
export function shortName(name: string): string {
  const parts = name.split('\n').map((part) => part.trim());
  const pick = (key: string) => parts.find((p) => p.startsWith(`${key}=`))?.slice(key.length + 1);
  return pick('CN') ?? pick('O') ?? oneLine(name);
}

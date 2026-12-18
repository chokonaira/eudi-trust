import { X509Certificate } from 'node:crypto';
import { TrustError } from './errors.js';

export { X509Certificate };

/** A certificate as PEM text, bare base64 DER, raw DER bytes, or an already parsed certificate. */
export type CertificateInput = string | Uint8Array | ArrayBuffer | X509Certificate;

/** Parse one certificate from PEM, base64 DER or DER bytes. Throws `CERTIFICATE_INVALID`. */
export function parseCertificate(input: CertificateInput): X509Certificate {
  if (input instanceof X509Certificate) return input;
  try {
    if (typeof input === 'string') {
      const trimmed = input.trim();
      if (trimmed.startsWith('-----BEGIN')) return new X509Certificate(trimmed);
      const base64 = trimmed.replace(/\s+/g, '');
      if (base64 === '' || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw new Error('not PEM or base64');
      return new X509Certificate(Buffer.from(base64, 'base64'));
    }
    if (input instanceof ArrayBuffer) return new X509Certificate(Buffer.from(new Uint8Array(input)));
    if (ArrayBuffer.isView(input)) return new X509Certificate(Buffer.from(input.buffer, input.byteOffset, input.byteLength));
    throw new Error('unsupported input type');
  } catch (error) {
    throw new TrustError('CERTIFICATE_INVALID', 'The certificate could not be parsed as X.509.', { cause: error });
  }
}

/** True when both certificates carry the same public key (SubjectPublicKeyInfo). */
export function sameKey(a: X509Certificate, b: X509Certificate): boolean {
  const x = a.publicKey.export({ type: 'spki', format: 'der' });
  const y = b.publicKey.export({ type: 'spki', format: 'der' });
  return x.equals(y);
}

/**
 * True when `parent` may have issued `child`: names match and, where present, the key
 * identifiers and key usage agree (OpenSSL X509_check_issued). Does not check the signature.
 */
export function issuedBy(child: X509Certificate, parent: X509Certificate): boolean {
  try {
    return child.checkIssued(parent);
  } catch {
    return false;
  }
}

/** True when `parent`'s key verifies the signature on `child`. Never throws. */
export function signedBy(child: X509Certificate, parent: X509Certificate): boolean {
  try {
    return child.verify(parent.publicKey);
  } catch {
    return false;
  }
}

/** True when the certificate is a CA (basic constraints, cA = true; RFC 5280 section 4.2.1.9). */
export function isCa(cert: X509Certificate): boolean {
  return cert.ca === true;
}

export function notBefore(cert: X509Certificate): Date {
  return new Date(cert.validFrom);
}

export function notAfter(cert: X509Certificate): Date {
  return new Date(cert.validTo);
}

/** True when `at` lies inside the certificate's validity period (RFC 5280 section 4.1.2.5). */
export function validAt(cert: X509Certificate, at: Date): boolean {
  const from = notBefore(cert).getTime();
  const to = notAfter(cert).getTime();
  if (Number.isNaN(from) || Number.isNaN(to)) return false;
  return from <= at.getTime() && at.getTime() <= to;
}

/** A one-line description of the certificate's subject, for messages. */
export function subjectOf(cert: X509Certificate): string {
  return cert.subject.split('\n').join(', ');
}

/** The certificate as PEM text. */
export function toPem(cert: X509Certificate): string {
  return cert.toString();
}

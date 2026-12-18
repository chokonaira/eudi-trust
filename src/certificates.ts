import { createHash, X509Certificate } from 'node:crypto';
import { TrustError } from './errors.js';

export { X509Certificate };

/** A certificate as PEM text, bare base64 DER, raw DER bytes, or an already parsed certificate. */
export type CertificateInput = string | Uint8Array | ArrayBuffer | X509Certificate;

/** What this library reads from a certificate's DER beyond what Node exposes. */
export interface CertificateDetails {
  /** SHA-256 of the whole certificate (DER), hex. */
  fingerprint: string;
  /** SHA-256 of the SubjectPublicKeyInfo (DER), hex; undefined when Node cannot load the key. */
  keyId: string | undefined;
  /** The key type, such as `rsa` or `ec`; undefined when Node cannot load the key. */
  keyType: string | undefined;
  /** The OID of the algorithm the issuer signed the certificate with. */
  signatureAlgorithm: string;
  /** True when that algorithm is on the allow-list: SHA-2 with RSA, RSA-PSS or ECDSA, or EdDSA. */
  strongSignature: boolean;
  /**
   * Whether the key may verify other certificates: `strong`; `weak` (RSA under 2048 bits, DSA up
   * to 3072 bits); or `refused` (keys that are unusually slow to verify with, or unknown types).
   */
  issuerKey: 'strong' | 'weak' | 'refused';
  /** basicConstraints pathLenConstraint, when present (RFC 5280 section 4.2.1.9). */
  pathLength: number | undefined;
  /** OIDs of the extensions marked critical. */
  criticalExtensions: string[];
}

/** Parse one certificate from PEM, base64 DER or DER bytes. Throws `CERTIFICATE_INVALID`. */
export function parseCertificate(input: CertificateInput): X509Certificate {
  let cert: X509Certificate;
  if (input instanceof X509Certificate) {
    cert = input;
  } else {
    try {
      if (typeof input === 'string') {
        const trimmed = input.trim();
        if (trimmed.startsWith('-----BEGIN')) {
          cert = new X509Certificate(trimmed);
        } else {
          const base64 = trimmed.replace(/\s+/g, '');
          if (base64 === '' || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw new Error('not PEM or base64');
          cert = new X509Certificate(Buffer.from(base64, 'base64'));
        }
      } else if (input instanceof ArrayBuffer) {
        cert = new X509Certificate(Buffer.from(new Uint8Array(input)));
      } else if (ArrayBuffer.isView(input)) {
        cert = new X509Certificate(Buffer.from(input.buffer, input.byteOffset, input.byteLength));
      } else {
        throw new Error('unsupported input type');
      }
    } catch (error) {
      throw new TrustError('CERTIFICATE_INVALID', 'The certificate could not be parsed as X.509.', { cause: error });
    }
  }
  let details: CertificateDetails;
  try {
    details = detailsOf(cert);
  } catch (error) {
    throw new TrustError('CERTIFICATE_INVALID', 'The certificate could not be parsed as X.509.', { cause: error });
  }
  if (details.keyId === undefined) {
    throw new TrustError('CERTIFICATE_INVALID', `The public key of "${subjectOf(cert)}" uses an algorithm that cannot be loaded.`);
  }
  return cert;
}

// ---------------------------------------------------------------------------------------------
// A small DER reader (ITU-T X.690), enough to walk a certificate's TBSCertificate (RFC 5280 4.1).

interface Tlv {
  tag: number;
  start: number;
  contentStart: number;
  end: number;
}

function readTlv(der: Buffer, at: number, limit: number): Tlv {
  if (at + 2 > limit) throw new Error('truncated DER');
  const tag = der[at]!;
  if ((tag & 0x1f) === 0x1f) throw new Error('high-tag-number form is not used in certificates');
  let length = der[at + 1]!;
  let contentStart = at + 2;
  if (length & 0x80) {
    const bytes = length & 0x7f;
    if (bytes === 0 || bytes > 4 || contentStart + bytes > limit) throw new Error('bad DER length');
    length = 0;
    for (let i = 0; i < bytes; i++) length = length * 256 + der[contentStart + i]!;
    contentStart += bytes;
  }
  const end = contentStart + length;
  if (end > limit) throw new Error('truncated DER');
  return { tag, start: at, contentStart, end };
}

function childrenOf(der: Buffer, parent: Tlv): Tlv[] {
  const found: Tlv[] = [];
  for (let at = parent.contentStart; at < parent.end; ) {
    const item = readTlv(der, at, parent.end);
    found.push(item);
    at = item.end;
  }
  return found;
}

function oidOf(der: Buffer, tlv: Tlv): string {
  if (tlv.tag !== 0x06) throw new Error('expected an OBJECT IDENTIFIER');
  const bytes = der.subarray(tlv.contentStart, tlv.end);
  if (bytes.length === 0) throw new Error('empty OBJECT IDENTIFIER');
  const parts: number[] = [];
  let value = 0;
  for (const byte of bytes) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      parts.push(value);
      value = 0;
    }
  }
  const first = parts.shift() ?? 0;
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...parts].join('.');
}

function integerOf(der: Buffer, tlv: Tlv): number {
  if (tlv.tag !== 0x02) throw new Error('expected an INTEGER');
  let value = 0;
  for (const byte of der.subarray(tlv.contentStart, tlv.end)) value = value * 256 + byte;
  return value;
}

const BASIC_CONSTRAINTS = '2.5.29.19';
const details = new WeakMap<X509Certificate, CertificateDetails>();

function sha256(data: Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Read the parts of a certificate this library needs. Cached per certificate object. */
export function detailsOf(cert: X509Certificate): CertificateDetails {
  const cached = details.get(cert);
  if (cached) return cached;
  const der = cert.raw;
  const certificate = readTlv(der, 0, der.length);
  const [tbs, signatureAlgorithm] = childrenOf(der, certificate);
  if (!tbs || !signatureAlgorithm) throw new Error('not a certificate');
  const algorithmOid = childrenOf(der, signatureAlgorithm)[0];
  if (!algorithmOid) throw new Error('no signature algorithm');

  let pathLength: number | undefined;
  const criticalExtensions: string[] = [];
  const extensionsWrapper = childrenOf(der, tbs).find((item) => item.tag === 0xa3);
  const extensions = extensionsWrapper ? childrenOf(der, extensionsWrapper)[0] : undefined;
  for (const extension of extensions ? childrenOf(der, extensions) : []) {
    const parts = childrenOf(der, extension);
    if (parts.length < 2) throw new Error('malformed extension');
    const oid = oidOf(der, parts[0]!);
    const critical = parts.length === 3 && parts[1]!.tag === 0x01 && der[parts[1]!.contentStart] !== 0;
    if (critical) criticalExtensions.push(oid);
    if (oid === BASIC_CONSTRAINTS) {
      const value = parts[parts.length - 1]!;
      const sequence = readTlv(der, value.contentStart, value.end);
      const pathLen = childrenOf(der, sequence).find((item) => item.tag === 0x02);
      if (pathLen) pathLength = integerOf(der, pathLen);
    }
  }

  let keyId: string | undefined;
  let keyType: string | undefined;
  let issuerKey: CertificateDetails['issuerKey'] = 'refused';
  try {
    const key = cert.publicKey;
    keyId = sha256(key.export({ type: 'spki', format: 'der' }));
    keyType = key.asymmetricKeyType;
    issuerKey = issuerKeyStrength(key);
  } catch {
    // An algorithm Node cannot load: such a certificate can never verify or match anything.
  }

  const result: CertificateDetails = {
    fingerprint: sha256(der),
    keyId,
    keyType,
    signatureAlgorithm: oidOf(der, algorithmOid),
    strongSignature: strongSignatureAlgorithm(der, signatureAlgorithm),
    issuerKey,
    pathLength,
    criticalExtensions,
  };
  details.set(cert, result);
  return result;
}

const SHA2 = new Set([
  '2.16.840.1.101.3.4.2.1', // SHA-256
  '2.16.840.1.101.3.4.2.2', // SHA-384
  '2.16.840.1.101.3.4.2.3', // SHA-512
  '2.16.840.1.101.3.4.2.4', // SHA-224
]);
/** Certificate signature algorithms accepted by default (RFC 4055, RFC 5758, RFC 8410). */
const STRONG_SIGNATURE_ALGORITHMS = new Set([
  '1.2.840.113549.1.1.11', // sha256WithRSAEncryption
  '1.2.840.113549.1.1.12', // sha384WithRSAEncryption
  '1.2.840.113549.1.1.13', // sha512WithRSAEncryption
  '1.2.840.113549.1.1.14', // sha224WithRSAEncryption
  '1.2.840.10045.4.3.1', // ecdsa-with-SHA224
  '1.2.840.10045.4.3.2', // ecdsa-with-SHA256
  '1.2.840.10045.4.3.3', // ecdsa-with-SHA384
  '1.2.840.10045.4.3.4', // ecdsa-with-SHA512
  '1.3.101.112', // Ed25519
  '1.3.101.113', // Ed448
]);
const RSASSA_PSS = '1.2.840.113549.1.1.10';
const MGF1 = '1.2.840.113549.1.1.8';

/** True for an allow-listed algorithm, or RSA-PSS whose hash and MGF1 hash are both SHA-2 (RFC 4055 section 3.1). */
function strongSignatureAlgorithm(der: Buffer, algorithm: Tlv): boolean {
  const [oid, parameters] = childrenOf(der, algorithm);
  if (!oid) return false;
  const name = oidOf(der, oid);
  if (STRONG_SIGNATURE_ALGORITHMS.has(name)) return true;
  if (name !== RSASSA_PSS || !parameters || parameters.tag !== 0x30) return false;
  const fields = childrenOf(der, parameters);
  const hashField = fields.find((field) => field.tag === 0xa0);
  const mgfField = fields.find((field) => field.tag === 0xa1);
  if (!hashField || !mgfField) return false; // the defaults are SHA-1
  const hashOid = childrenOf(der, childrenOf(der, hashField)[0]!)[0];
  const [mgfOid, mgfHash] = childrenOf(der, childrenOf(der, mgfField)[0]!);
  const mgfHashOid = mgfHash ? childrenOf(der, mgfHash)[0] : undefined;
  return (
    hashOid !== undefined &&
    SHA2.has(oidOf(der, hashOid)) &&
    mgfOid !== undefined &&
    oidOf(der, mgfOid) === MGF1 &&
    mgfHashOid !== undefined &&
    SHA2.has(oidOf(der, mgfHashOid))
  );
}

/**
 * How suitable a key is for verifying other certificates. RSA keys over 8192 bits or with a
 * public exponent over 2^32 are refused: they verify thousands of times more slowly than normal
 * keys, so an attacker could use them to tie up a server.
 */
function issuerKeyStrength(key: import('node:crypto').KeyObject): CertificateDetails['issuerKey'] {
  const details = key.asymmetricKeyDetails ?? {};
  switch (key.asymmetricKeyType) {
    case 'rsa':
    case 'rsa-pss': {
      const bits = details.modulusLength ?? 0;
      const exponent = details.publicExponent ?? 0n;
      if (bits > 8192 || exponent > 2n ** 32n || exponent < 3n) return 'refused';
      return bits >= 2048 ? 'strong' : 'weak';
    }
    case 'ec':
    case 'ed25519':
    case 'ed448':
      return 'strong';
    case 'dsa':
      return (details.modulusLength ?? Infinity) <= 3072 ? 'weak' : 'refused';
    default:
      return 'refused';
  }
}

/** False when the certificate is signed with SHA-1, MD5 or any algorithm not on the allow-list. */
export function hasStrongSignature(cert: X509Certificate): boolean {
  return detailsOf(cert).strongSignature;
}

/**
 * Extensions this library either processes or that do not affect path validation, so they may
 * be critical (RFC 5280 section 4.2). Any other critical extension makes the certificate
 * unusable on a path, as RFC 5280 requires. Name constraints and policy constraints are not
 * processed yet, so a critical one is refused rather than ignored.
 */
const UNDERSTOOD_CRITICAL_EXTENSIONS = new Set([
  '2.5.29.15', // keyUsage
  '2.5.29.19', // basicConstraints
  '2.5.29.37', // extKeyUsage
  '2.5.29.17', // subjectAltName
  '2.5.29.18', // issuerAltName
  '2.5.29.32', // certificatePolicies (no policy constraints are processed, so any policy is acceptable)
  '2.5.29.14', // subjectKeyIdentifier
  '2.5.29.35', // authorityKeyIdentifier
  '2.5.29.31', // cRLDistributionPoints
  '2.5.29.9', // subjectDirectoryAttributes
  '1.3.6.1.5.5.7.1.1', // authorityInfoAccess
  '1.3.6.1.5.5.7.1.3', // qcStatements (ETSI EN 319 412-5)
  '1.3.6.1.5.5.7.48.1.5', // id-pkix-ocsp-nocheck
]);

/** The first critical extension this library does not understand, if any. */
export function unknownCriticalExtension(cert: X509Certificate): string | undefined {
  return detailsOf(cert).criticalExtensions.find((oid) => !UNDERSTOOD_CRITICAL_EXTENSIONS.has(oid));
}

/** The key type, such as `rsa` or `ec`, or `unknown`. Never throws. */
export function keyType(cert: X509Certificate): string {
  try {
    return detailsOf(cert).keyType ?? 'unknown';
  } catch {
    return 'unknown';
  }
}

/** SHA-256 of the SubjectPublicKeyInfo, or undefined when the key cannot be loaded. Never throws. */
export function keyIdOf(cert: X509Certificate): string | undefined {
  try {
    return detailsOf(cert).keyId;
  } catch {
    return undefined;
  }
}

/** True when both certificates carry the same, loadable public key. Never throws. */
export function sameKey(a: X509Certificate, b: X509Certificate): boolean {
  const x = keyIdOf(a);
  return x !== undefined && x === keyIdOf(b);
}

/** True when both are the very same certificate, byte for byte. */
export function sameCertificate(a: X509Certificate, b: X509Certificate): boolean {
  return a === b || a.raw.equals(b.raw);
}

/**
 * True when `parent` may have issued `child`: names match and, where present, the key
 * identifiers and key usage (keyCertSign) agree (OpenSSL X509_check_issued). Does not check
 * the signature.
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

/** True when subject and issuer are the same name (RFC 5280 section 6.1, "self-issued"). */
export function selfIssued(cert: X509Certificate): boolean {
  return nameKey(cert.subject) === nameKey(cert.issuer);
}

/**
 * A comparison key for a distinguished name as Node prints it (one attribute per line): escapes
 * undone, leading, trailing and repeated spaces and case ignored, close to how OpenSSL compares
 * names (RFC 5280 section 7.1). Used only to find candidate issuers; `checkIssued` decides.
 */
export function nameKey(name: string): string {
  return name
    .split('\n')
    .map((line) => {
      const at = line.indexOf('=');
      const type = line.slice(0, at).trim().toLowerCase();
      const value = line.slice(at + 1).replace(/\\(.)/g, '$1').trim().replace(/\s+/g, ' ').toLowerCase();
      return `${type}=${value}`;
    })
    .join('\n');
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

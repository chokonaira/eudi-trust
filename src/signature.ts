import { createPrivateKey, createPublicKey, KeyObject, sign, verify, type KeyLike } from 'node:crypto';
import { SignedXml, type SignatureAlgorithm } from 'xml-crypto';
import { NS } from './constants.js';
import { TrustError } from './errors.js';
import { children, parseXml } from './xml.js';
import { toPem, type X509Certificate } from './certificates.js';

/**
 * ECDSA for XML Signature (RFC 4051 section 3.4.1). The signature value is r and s
 * concatenated, which Node calls 'ieee-p1363'.
 */
function asKey(key: KeyLike, kind: 'private' | 'public'): KeyObject {
  if (key instanceof KeyObject) return key;
  const material = typeof key === 'string' ? key : Buffer.from(key as Uint8Array);
  return kind === 'private' ? createPrivateKey(material) : createPublicKey(material);
}

function ecdsa(uri: string, hash: string): new () => SignatureAlgorithm {
  class EcdsaAlgorithm {
    getSignature(signedInfo: string | Buffer, privateKey: KeyLike): string {
      const key = asKey(privateKey, 'private');
      return sign(hash, Buffer.from(signedInfo), { key, dsaEncoding: 'ieee-p1363' }).toString('base64');
    }
    verifySignature(material: string, publicKey: KeyLike, signatureValue: string): boolean {
      const key = asKey(publicKey, 'public');
      return verify(hash, Buffer.from(material), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signatureValue, 'base64'));
    }
    getAlgorithmName(): string {
      return uri;
    }
  }
  return EcdsaAlgorithm as unknown as new () => SignatureAlgorithm;
}

/** Signature algorithms accepted for trusted lists (ETSI TS 119 612 relies on XAdES, i.e. XML-DSig). */
export const ECDSA_ALGORITHMS = {
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'sha256'),
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384', 'sha384'),
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512', 'sha512'),
} as const;

const SHA1_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const SHA1_DIGEST = 'http://www.w3.org/2000/09/xmldsig#sha1';

export interface VerifySignatureOptions {
  /** Largest document accepted, in bytes. */
  maxBytes: number;
  /** Accept SHA-1 signatures and digests. Off by default: SHA-1 is broken for signatures. */
  allowSha1?: boolean;
}

/** Make a `SignedXml` that verifies with exactly one key and never trusts the document's own KeyInfo. */
export function signedXml(publicCert: string | undefined, allowSha1: boolean): SignedXml {
  const sx = new SignedXml({ publicCert, getCertFromKeyInfo: () => null });
  Object.assign(sx.SignatureAlgorithms, ECDSA_ALGORITHMS);
  if (!allowSha1) {
    delete (sx.SignatureAlgorithms as Record<string, unknown>)[SHA1_SIGNATURE];
    delete (sx.HashAlgorithms as Record<string, unknown>)[SHA1_DIGEST];
  }
  return sx;
}

/**
 * Verify the enveloped XML signature of a whole document against a set of expected
 * signer certificates, and return the document exactly as it was signed.
 *
 * Rules (protecting against signature wrapping):
 * - exactly one `ds:Signature` in the document, a direct child of the root element;
 * - one of its references covers the root element (`URI=""`, or `#` and the root's Id);
 * - the key comes only from `signers`, never from the document's `KeyInfo`;
 * - the caller gets back the signed bytes (as canonicalised by the reference), not
 *   the original string, so nothing outside the signature can reach later steps.
 */
export function verifyEnvelopedSignature(
  xml: string,
  signers: readonly X509Certificate[],
  options: VerifySignatureOptions,
): string {
  const doc = parseXml(xml, options.maxBytes);
  const root = doc.documentElement;
  if (!root) throw new TrustError('XML_INVALID', 'The document has no root element.');

  const all = doc.getElementsByTagNameNS(NS.ds, 'Signature');
  if (all.length === 0) throw new TrustError('SIGNATURE_MISSING', 'The document is not signed.');
  const direct = children(root, NS.ds, 'Signature');
  if (all.length !== 1 || direct.length !== 1) {
    throw new TrustError(
      'SIGNATURE_SCOPE',
      `Expected exactly one signature as a child of the root element, found ${all.length} in the document.`,
    );
  }
  const signature = direct[0]!;
  const transforms = signature.getElementsByTagNameNS(NS.ds, 'Transform');
  for (let i = 0; i < transforms.length; i++) {
    if (!transforms.item(i)?.getAttribute('Algorithm')) {
      throw new TrustError('SIGNATURE_INVALID', 'A signature transform has no Algorithm.');
    }
  }
  const rootId = root.getAttribute('Id') ?? root.getAttribute('ID') ?? root.getAttribute('id') ?? '';
  if (signers.length === 0) {
    throw new TrustError('OPTIONS_INVALID', 'At least one expected signer certificate is required.');
  }

  // xml-crypto checks every reference digest first (false = the signed content changed),
  // then the signature value with the given key (throws "invalid signature" = another key).
  let wrongKey = 0;
  let otherError: unknown;
  for (const signer of signers) {
    const sx = signedXml(toPem(signer), options.allowSha1 ?? false);
    let ok: boolean;
    try {
      sx.loadSignature(signature as unknown as Node);
      ok = sx.checkSignature(xml);
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('invalid signature')) wrongKey++;
      else otherError = error;
      continue;
    }
    if (!ok) {
      throw new TrustError('SIGNATURE_INVALID', 'The document was changed after it was signed (a reference digest does not match).');
    }

    const references = sx.getReferences();
    const signed = sx.getSignedReferences();
    const index = references.findIndex(
      (ref) => ref.isEmptyUri || ref.uri === '' || (rootId !== '' && ref.uri === `#${rootId}`),
    );
    const content = index >= 0 ? signed[index] : undefined;
    if (index < 0 || content === undefined || signed.length !== references.length) {
      throw new TrustError('SIGNATURE_SCOPE', 'The signature does not cover the whole document.');
    }
    const signedRoot = parseXml(content, options.maxBytes).documentElement;
    if (!signedRoot || signedRoot.namespaceURI !== root.namespaceURI || signedRoot.localName !== root.localName) {
      throw new TrustError('SIGNATURE_SCOPE', 'The signed content is not the document root.');
    }
    return content;
  }

  if (wrongKey === signers.length) {
    throw new TrustError(
      'SIGNATURE_UNTRUSTED',
      `The signature does not verify with any of the ${signers.length} expected signer certificate(s).`,
    );
  }
  const detail = otherError instanceof Error ? `: ${otherError.message}` : '';
  throw new TrustError('SIGNATURE_INVALID', `The signature could not be verified${detail}.`, { cause: otherError });
}

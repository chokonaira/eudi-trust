import { constants, createHash, createPrivateKey, createPublicKey, KeyObject, sign, timingSafeEqual, verify, type KeyLike } from 'node:crypto';
import {
  C14nCanonicalization,
  C14nCanonicalizationWithComments,
  ExclusiveCanonicalization,
  ExclusiveCanonicalizationWithComments,
  SignedXml,
  type HashAlgorithm,
  type SignatureAlgorithm,
} from 'xml-crypto';
import { NS } from './constants.js';
import { TrustError } from './errors.js';
import { child, children, parseXml, stripBom, text, type Element, type XmlNode } from './xml.js';
import { keyType, toPem, type X509Certificate } from './certificates.js';

function asKey(key: KeyLike, kind: 'private' | 'public'): KeyObject {
  if (key instanceof KeyObject) return key;
  const material = typeof key === 'string' ? key : Buffer.from(key as Uint8Array);
  return kind === 'private' ? createPrivateKey(material) : createPublicKey(material);
}

/**
 * ECDSA for XML Signature (RFC 4051 section 3.4.1, RFC 6931). The signature value is r and s
 * concatenated, which Node calls 'ieee-p1363'.
 */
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

/** RSA PKCS#1 v1.5, or RSASSA-PSS with MGF1 and a salt as long as the digest (RFC 6931 section 2.3.10). */
function rsa(uri: string, hash: string, pss: boolean): new () => SignatureAlgorithm {
  const padding = pss ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST } : {};
  class RsaAlgorithm {
    getSignature(signedInfo: string | Buffer, privateKey: KeyLike): string {
      return sign(hash, Buffer.from(signedInfo), { key: asKey(privateKey, 'private'), ...padding }).toString('base64');
    }
    verifySignature(material: string, publicKey: KeyLike, signatureValue: string): boolean {
      const key = asKey(publicKey, 'public');
      return verify(hash, Buffer.from(material), { key, ...padding }, Buffer.from(signatureValue, 'base64'));
    }
    getAlgorithmName(): string {
      return uri;
    }
  }
  return RsaAlgorithm as unknown as new () => SignatureAlgorithm;
}

class Sha384 {
  getHash(xml: string): string {
    return createHash('sha384').update(xml, 'utf8').digest('base64');
  }
  getAlgorithmName(): string {
    return 'http://www.w3.org/2001/04/xmldsig-more#sha384';
  }
}

/** ECDSA signature algorithms (RFC 6931 section 2.3.6). */
export const ECDSA_ALGORITHMS = {
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'sha256'),
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384', 'sha384'),
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': ecdsa('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512', 'sha512'),
} as const;

/** RSA signature algorithms that xml-crypto does not register itself (RFC 6931 sections 2.3.2 and 2.3.10). */
export const EXTRA_RSA_ALGORITHMS = {
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384': rsa('http://www.w3.org/2001/04/xmldsig-more#rsa-sha384', 'sha384', false),
  'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1': rsa('http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1', 'sha384', true),
  'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1': rsa('http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1', 'sha512', true),
} as const;

const SHA1_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const SHA1_DIGEST = 'http://www.w3.org/2000/09/xmldsig#sha1';
const XML_NAMESPACE = 'http://www.w3.org/XML/1998/namespace';

/** Canonicalization methods accepted for SignedInfo (W3C XML-DSig 1.1 section 6.5). */
type Canonicalizer = new () => { process(node: unknown, options: unknown): unknown };
const SIGNED_INFO_CANONICALIZATION: Record<string, Canonicalizer> = {
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315': C14nCanonicalization,
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments': C14nCanonicalizationWithComments,
  'http://www.w3.org/2001/10/xml-exc-c14n#': ExclusiveCanonicalization,
  'http://www.w3.org/2001/10/xml-exc-c14n#WithComments': ExclusiveCanonicalizationWithComments,
};

export interface VerifySignatureOptions {
  /** Largest document accepted, in bytes. */
  maxBytes: number;
  /** Accept SHA-1 signatures and digests. Off by default: SHA-1 is broken for signatures. */
  allowSha1?: boolean;
}

/** Make a `SignedXml` that verifies with exactly one key and never trusts the document's own KeyInfo. */
export function signedXml(publicCert: string | undefined, allowSha1: boolean): SignedXml {
  const sx = new SignedXml({ publicCert, getCertFromKeyInfo: () => null });
  Object.assign(sx.SignatureAlgorithms, ECDSA_ALGORITHMS, EXTRA_RSA_ALGORITHMS);
  (sx.HashAlgorithms as Record<string, new () => HashAlgorithm>)['http://www.w3.org/2001/04/xmldsig-more#sha384'] =
    Sha384 as unknown as new () => HashAlgorithm;
  if (!allowSha1) {
    delete (sx.SignatureAlgorithms as Record<string, unknown>)[SHA1_SIGNATURE];
    delete (sx.HashAlgorithms as Record<string, unknown>)[SHA1_DIGEST];
  }
  return sx;
}

/** Look up a URI in a table without ever reaching Object.prototype ("constructor", "toString"). */
function lookup<T>(table: Record<string, T>, key: string): T | undefined {
  return Object.hasOwn(table, key) ? table[key] : undefined;
}

/** Limits that keep hostile input from making canonicalization expensive. */
const MAX_NAMESPACES_IN_SCOPE = 64;
const MAX_PREFIX_LIST = 16;
const MAX_SIGNED_INFO_ELEMENTS = 128;
const MAX_SIGNED_INFO_REFERENCES = 8;
const MAX_SIGNED_INFO_OUTPUT = 256 * 1024;
const ESCAPED = /[&<>"\r\n\t]/g;
const NOT_XML_CHARACTERS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function escapedLength(value: string): number {
  return value.length + 5 * (value.match(ESCAPED)?.length ?? 0);
}

/**
 * Refuse content whose canonical form could be far larger than the content itself, before
 * canonicalizing it. Canonicalization repeats namespace declarations: Exclusive XML
 * Canonicalization writes a declaration on every element that uses its prefix when no output
 * ancestor wrote it, and Canonical XML writes every inherited one on the first element. This
 * walk adds those costs up in one pass and limits the namespaces in scope, so a small hostile
 * document cannot make the canonicalizer build gigabytes of output.
 */
function checkCanonicalCost(
  target: XmlNode,
  inherited: ReadonlyArray<{ prefix: string; namespaceURI: string }>,
  exclusive: boolean,
  limit: number,
): void {
  const initial = new Map(inherited.map((ns) => [ns.prefix, ns.namespaceURI] as const));
  let total = exclusive ? 0 : inherited.reduce((sum, ns) => sum + ns.prefix.length + ns.namespaceURI.length + 10, 0);
  const stack: Array<[XmlNode, Map<string, string>]> = [[target, initial]];
  while (stack.length > 0) {
    const [node, scope] = stack.pop()!;
    let inScope = scope;
    if (node.nodeType === 1) {
      const element = node as Element;
      const used = new Set<string>([element.prefix ?? '']);
      for (let i = 0; i < element.attributes.length; i++) {
        const attribute = element.attributes.item(i)!;
        total += attribute.nodeName.length + escapedLength(attribute.value) + 4;
        if (attribute.nodeName === 'xmlns' || attribute.nodeName.startsWith('xmlns:')) {
          if (inScope === scope) inScope = new Map(scope);
          inScope.set(attribute.nodeName.replace(/^xmlns:?/, ''), attribute.value);
        } else if (attribute.prefix && attribute.prefix !== 'xml') {
          used.add(attribute.prefix);
        }
      }
      if (inScope.size > MAX_NAMESPACES_IN_SCOPE) {
        throw new TrustError('SIGNATURE_INVALID', `More than ${MAX_NAMESPACES_IN_SCOPE} namespaces are in scope in the signed content.`);
      }
      total += 2 * element.nodeName.length + 5;
      if (exclusive) for (const prefix of used) total += prefix.length + (inScope.get(prefix)?.length ?? 0) + 10;
    } else if (node.nodeType === 3 || node.nodeType === 4) {
      total += escapedLength((node as unknown as { data: string }).data);
    } else if (node.nodeType === 7) {
      total += (node as unknown as { data: string }).data.length + node.nodeName.length + 5;
    }
    if (total > limit) {
      throw new TrustError('SIGNATURE_INVALID', `The signed content would canonicalize to more than ${limit} bytes.`);
    }
    for (let next = node.firstChild; next; next = next.nextSibling) stack.push([next, inScope]);
  }
}

/** Canonical text that is not valid XML text (lone surrogates, control characters) is refused. */
function checkCharacters(canonical: string): void {
  if (NOT_XML_CHARACTERS.test(canonical)) {
    throw new TrustError('SIGNATURE_INVALID', 'The signed content contains characters that XML does not allow.');
  }
}

function prefixListOf(parent: Element): string[] {
  const list = child(parent, EXCLUSIVE_C14N, 'InclusiveNamespaces')?.getAttribute('PrefixList') ?? '';
  const prefixes = list.split(/\s+/).filter(Boolean);
  if (prefixes.length > MAX_PREFIX_LIST) {
    throw new TrustError('SIGNATURE_INVALID', `An InclusiveNamespaces PrefixList names more than ${MAX_PREFIX_LIST} prefixes.`);
  }
  return prefixes;
}

/**
 * SignedInfo is read before it is authenticated, so it must have the plain shape XML-DSig gives
 * it (section 4.4): a CanonicalizationMethod, a SignatureMethod and a few References, nothing more.
 */
function checkSignedInfoShape(signedInfo: Element): void {
  let elements = 0;
  const stack: Element[] = [signedInfo];
  while (stack.length > 0) {
    const element = stack.pop()!;
    if (++elements > MAX_SIGNED_INFO_ELEMENTS) {
      throw new TrustError('SIGNATURE_INVALID', `SignedInfo has more than ${MAX_SIGNED_INFO_ELEMENTS} elements.`);
    }
    for (let next = element.firstChild; next; next = next.nextSibling) if (next.nodeType === 1) stack.push(next as Element);
  }
  const counts = new Map<string, number>();
  for (let next = signedInfo.firstChild; next; next = next.nextSibling) {
    if (next.nodeType !== 1) continue;
    const element = next as Element;
    const name = element.namespaceURI === NS.ds ? (element.localName ?? '') : '';
    if (!['CanonicalizationMethod', 'SignatureMethod', 'Reference'].includes(name)) {
      throw new TrustError('SIGNATURE_INVALID', `SignedInfo contains an unexpected element "${element.nodeName}".`);
    }
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  if (counts.get('CanonicalizationMethod') !== 1 || counts.get('SignatureMethod') !== 1) {
    throw new TrustError('SIGNATURE_INVALID', 'SignedInfo must contain one CanonicalizationMethod and one SignatureMethod.');
  }
  const references = counts.get('Reference') ?? 0;
  if (references < 1 || references > MAX_SIGNED_INFO_REFERENCES) {
    throw new TrustError('SIGNATURE_INVALID', `SignedInfo must contain from 1 to ${MAX_SIGNED_INFO_REFERENCES} references.`);
  }
}

/** The key type an XML signature algorithm needs, so a key of another type is never used with it. */
function keyTypesFor(algorithm: string): readonly string[] {
  if (algorithm.includes('#ecdsa-')) return ['ec'];
  if (algorithm.endsWith('-rsa-MGF1')) return ['rsa', 'rsa-pss'];
  return ['rsa'];
}

/**
 * The namespaces and xml:* attributes that SignedInfo inherits from its ancestors, which
 * inclusive canonicalization must render (W3C Canonical XML 1.0, section 2.4).
 */
function ancestorContext(element: Element) {
  const seen = new Set<string>();
  const namespaces: { prefix: string; namespaceURI: string }[] = [];
  const xmlAttributes = new Map<string, string>();
  for (let node = element.parentNode; node && node.nodeType === 1; node = node.parentNode) {
    const attributes = (node as Element).attributes;
    for (let i = 0; i < attributes.length; i++) {
      const attribute = attributes.item(i);
      if (!attribute) continue;
      if (attribute.nodeName === 'xmlns' || attribute.nodeName.startsWith('xmlns:')) {
        const prefix = attribute.nodeName.replace(/^xmlns:?/, '');
        if (seen.has(prefix)) continue;
        seen.add(prefix);
        if (attribute.nodeValue) namespaces.push({ prefix, namespaceURI: attribute.nodeValue });
      } else if (attribute.namespaceURI === XML_NAMESPACE && attribute.localName && !xmlAttributes.has(attribute.localName)) {
        xmlAttributes.set(attribute.localName, attribute.value);
      }
    }
  }
  const own = new Set<string>([element.prefix ?? '']);
  for (let i = 0; i < element.attributes.length; i++) {
    const name = element.attributes.item(i)?.nodeName ?? '';
    if (name === 'xmlns' || name.startsWith('xmlns:')) own.add(name.replace(/^xmlns:?/, ''));
  }
  return {
    ancestorNamespaces: namespaces.filter((ns) => !own.has(ns.prefix)),
    ancestorXmlAttributes: Array.from(xmlAttributes, ([localName, value]) => ({ localName, value })),
  };
}

/**
 * Check the signature value over SignedInfo with each expected signer, before any reference is
 * dereferenced. Only signers whose key verifies it are returned. This runs in time linear in the
 * size of the document, so unsigned or wrongly signed input never reaches the more expensive
 * reference processing.
 */
function signersOfSignedInfo(signature: Element, signers: readonly X509Certificate[], allowSha1: boolean): X509Certificate[] {
  const signedInfos = children(signature, NS.ds, 'SignedInfo');
  if (signedInfos.length !== 1) throw new TrustError('SIGNATURE_INVALID', 'The signature must contain exactly one SignedInfo.');
  const signedInfo = signedInfos[0]!;
  checkSignedInfoShape(signedInfo);
  const canonicalizationMethod = child(signedInfo, NS.ds, 'CanonicalizationMethod')!;
  const canonicalization = canonicalizationMethod.getAttribute('Algorithm') ?? '';
  const Canonicalizer = lookup(SIGNED_INFO_CANONICALIZATION, canonicalization);
  if (!Canonicalizer) {
    throw new TrustError('SIGNATURE_INVALID', `The canonicalization method "${canonicalization}" is not supported.`);
  }
  const method = child(signedInfo, NS.ds, 'SignatureMethod')?.getAttribute('Algorithm') ?? '';
  const Algorithm = lookup(signedXml(undefined, allowSha1).SignatureAlgorithms as Record<string, new () => SignatureAlgorithm>, method);
  if (!Algorithm) throw new TrustError('SIGNATURE_INVALID', `The signature algorithm "${method}" is not supported.`);
  const signatureValue = text(child(signature, NS.ds, 'SignatureValue')).replace(/\s+/g, '');
  if (!signatureValue) throw new TrustError('SIGNATURE_INVALID', 'The signature has no SignatureValue.');

  const context = ancestorContext(signedInfo);
  const exclusive = canonicalization.startsWith(EXCLUSIVE_C14N);
  const prefixList = exclusive ? prefixListOf(canonicalizationMethod) : [];
  checkCanonicalCost(signedInfo, context.ancestorNamespaces, exclusive, MAX_SIGNED_INFO_OUTPUT);
  let canonical: string;
  try {
    canonical = String(
      new Canonicalizer().process(signedInfo.cloneNode(true), {
        ...context,
        inclusiveNamespacesPrefixList: prefixList,
        defaultNsForPrefix: SignedXml.defaultNsForPrefix,
      }),
    );
  } catch (error) {
    throw new TrustError('SIGNATURE_INVALID', 'SignedInfo could not be canonicalized.', { cause: error });
  }
  checkCharacters(canonical);

  const allowedKeys = keyTypesFor(method);
  return signers.filter((signer) => {
    if (!allowedKeys.includes(keyType(signer))) return false;
    try {
      return new Algorithm().verifySignature(canonical, toPem(signer), signatureValue) === true;
    } catch {
      return false;
    }
  });
}

const ENVELOPED_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const EXCLUSIVE_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const DIGESTS: Record<string, string> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};
const ID_ATTRIBUTES = new Set(['Id', 'ID', 'id']);

/** Elements by their Id, ID or id attribute (any prefix), found in one pass over the document. */
function elementsById(root: Element): Map<string, Element[]> {
  const found = new Map<string, Element[]>();
  const stack: Element[] = [root];
  while (stack.length > 0) {
    const element = stack.pop()!;
    for (let i = 0; i < element.attributes.length; i++) {
      const attribute = element.attributes.item(i);
      if (attribute && ID_ATTRIBUTES.has(attribute.localName ?? '')) {
        const list = found.get(attribute.value);
        if (list) list.push(element);
        else found.set(attribute.value, [element]);
      }
    }
    for (let next = element.firstChild; next; next = next.nextSibling) {
      if (next.nodeType === 1) stack.push(next as Element);
    }
  }
  return found;
}

function contains(ancestor: XmlNode, node: XmlNode): boolean {
  for (let current: XmlNode | null = node; current; current = current.parentNode) {
    if (current === ancestor) return true;
  }
  return false;
}

/** Where `node` sits below `ancestor`, as child indexes, so the same node can be found in a clone. */
function pathFrom(ancestor: XmlNode, node: XmlNode): number[] {
  const path: number[] = [];
  for (let current = node; current !== ancestor; current = current.parentNode!) {
    let index = 0;
    for (let sibling = current.previousSibling; sibling; sibling = sibling.previousSibling) index++;
    path.unshift(index);
  }
  return path;
}

/**
 * Compute a reference's digest over `target` and compare it with its DigestValue. Only the
 * transforms trusted lists use are accepted: the enveloped signature transform, then one
 * canonicalization (W3C Canonical XML 1.0 or Exclusive Canonical XML 1.0). Runs in time
 * linear in the size of `target`.
 */
function checkReference(
  reference: Element,
  target: XmlNode,
  signature: Element,
  allowSha1: boolean,
  outputLimit: number,
): string {
  const transforms = child(reference, NS.ds, 'Transforms');
  let enveloped = false;
  let canonicalization: string | undefined;
  let prefixList: string[] = [];
  for (const transform of transforms ? children(transforms, NS.ds, 'Transform') : []) {
    const algorithm = transform.getAttribute('Algorithm') ?? '';
    if (canonicalization) throw new TrustError('SIGNATURE_INVALID', 'Canonicalization must be the last transform of a reference.');
    if (algorithm === ENVELOPED_SIGNATURE) {
      enveloped = true;
    } else if (lookup(SIGNED_INFO_CANONICALIZATION, algorithm)) {
      canonicalization = algorithm;
      if (algorithm.startsWith(EXCLUSIVE_C14N)) prefixList = prefixListOf(transform);
    } else {
      throw new TrustError('SIGNATURE_INVALID', `The reference transform "${algorithm}" is not supported.`);
    }
  }
  if (enveloped && !contains(target, signature)) {
    throw new TrustError('SIGNATURE_INVALID', 'The enveloped signature transform is used on content that does not contain the signature.');
  }
  const digestMethod = child(reference, NS.ds, 'DigestMethod')?.getAttribute('Algorithm') ?? '';
  const hash = lookup(DIGESTS, digestMethod) ?? (allowSha1 && digestMethod === SHA1_DIGEST ? 'sha1' : undefined);
  if (!hash) throw new TrustError('SIGNATURE_INVALID', `The digest method "${digestMethod}" is not supported.`);

  const context = target.nodeType === 1 ? ancestorContext(target as Element) : { ancestorNamespaces: [], ancestorXmlAttributes: [] };
  const signaturePath = enveloped ? pathFrom(target, signature) : undefined;
  const copy = target.cloneNode(true);
  // Remove the signature first: its path was measured with the comments still in place.
  if (signaturePath) {
    const signatureCopy = signaturePath.reduce<XmlNode | null>((node, index) => node?.childNodes.item(index) ?? null, copy);
    if (!signatureCopy?.parentNode) throw new TrustError('SIGNATURE_INVALID', 'The signature could not be located in the signed content.');
    signatureCopy.parentNode.removeChild(signatureCopy);
  }
  // A same-document reference is dereferenced without comments (XML-DSig 1.1 section 4.4.3.3),
  // so the "with comments" variants give the same result as the plain ones, which skip comments.
  const plain = (canonicalization ?? 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315').replace('#WithComments', '');
  const Canonicalizer = lookup(SIGNED_INFO_CANONICALIZATION, plain.endsWith('xml-exc-c14n') ? EXCLUSIVE_C14N : plain)!;
  checkCanonicalCost(copy, context.ancestorNamespaces, Canonicalizer === ExclusiveCanonicalization, outputLimit);
  let canonical: string;
  try {
    canonical = String(
      new Canonicalizer().process(copy, {
        ...context,
        inclusiveNamespacesPrefixList: prefixList,
        defaultNsForPrefix: SignedXml.defaultNsForPrefix,
      }),
    );
  } catch (error) {
    throw new TrustError('SIGNATURE_INVALID', 'A signed reference could not be canonicalized.', { cause: error });
  }
  checkCharacters(canonical);
  const expected = Buffer.from(text(child(reference, NS.ds, 'DigestValue')).replace(/\s+/g, ''), 'base64');
  const computed = createHash(hash).update(canonical, 'utf8').digest();
  if (expected.length !== computed.length || !timingSafeEqual(expected, computed)) {
    throw new TrustError('SIGNATURE_INVALID', 'The document was changed after it was signed (a reference digest does not match).');
  }
  return canonical;
}

/**
 * Verify the enveloped XML signature of a whole document against a set of expected
 * signer certificates, and return the document exactly as it was signed.
 *
 * The checks follow XML-DSig core validation (W3C XML Signature 1.1, section 3.2), in an
 * order that protects against signature wrapping and resource exhaustion:
 * - exactly one `ds:Signature` in the document, a direct child of the root element;
 * - the signature value over SignedInfo must verify with one of `signers`, with a key type
 *   that matches the signature algorithm, before any reference is processed;
 * - exactly one reference covers the root element (`URI=""`, or `#` and the root's Id); any
 *   other reference must point inside the signature itself (such as XAdES SignedProperties),
 *   and Ids must be unique;
 * - every reference digest must match, using only the enveloped signature transform and
 *   Canonical XML 1.0 or Exclusive Canonical XML 1.0;
 * - the key comes only from `signers`, never from the document's `KeyInfo`;
 * - the caller gets back the signed bytes (the canonical form of the root reference), not
 *   the original string, so nothing outside the signature can reach later steps.
 * Every step takes time linear in the size of the document.
 */
export function verifyEnvelopedSignature(
  input: string,
  signers: readonly X509Certificate[],
  options: VerifySignatureOptions,
): string {
  if (signers.length === 0) {
    throw new TrustError('OPTIONS_INVALID', 'At least one expected signer certificate is required.');
  }
  const xml = stripBom(input);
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
  const allowSha1 = options.allowSha1 ?? false;

  const matching = signersOfSignedInfo(signature, signers, allowSha1);
  if (matching.length === 0) {
    throw new TrustError(
      'SIGNATURE_UNTRUSTED',
      `The signature does not verify with any of the ${signers.length} expected signer certificate(s).`,
    );
  }

  // SignedInfo is now authenticated, so its references can be followed.
  const signedInfo = child(signature, NS.ds, 'SignedInfo')!;
  const references = children(signedInfo, NS.ds, 'Reference');
  if (references.length === 0) throw new TrustError('SIGNATURE_INVALID', 'The signature has no Reference.');
  const ids = elementsById(root);
  const rootIds = ['Id', 'ID', 'id'].map((name) => root.getAttribute(name)).filter((id): id is string => !!id);
  // A document-level processing instruction belongs to what URI="" covers (XML-DSig 1.1 section 4.4.3.3).
  let documentLevelPi = false;
  for (let node = doc.firstChild; node; node = node.nextSibling) if (node.nodeType === 7) documentLevelPi = true;

  let content: string | undefined;
  for (const reference of references) {
    const uri = reference.getAttribute('URI');
    if (uri === null) throw new TrustError('SIGNATURE_SCOPE', 'A signature reference has no URI.');
    const coversRoot = uri === '' || (uri.startsWith('#') && rootIds.includes(uri.slice(1)));
    let target: XmlNode;
    if (coversRoot) {
      if (content !== undefined) throw new TrustError('SIGNATURE_SCOPE', 'The root element is referenced more than once.');
      target = uri === '' && documentLevelPi ? doc : root;
    } else {
      const found = uri.startsWith('#') ? (ids.get(uri.slice(1)) ?? []) : [];
      if (found.length !== 1) {
        throw new TrustError('SIGNATURE_SCOPE', `The reference "${uri}" must point to exactly one element, found ${found.length}.`);
      }
      if (!contains(signature, found[0]!)) {
        throw new TrustError('SIGNATURE_SCOPE', `The reference "${uri}" points outside the signature and the document root.`);
      }
      target = found[0]!;
    }
    if (coversRoot && rootIds.some((id) => (ids.get(id) ?? []).length !== 1)) {
      throw new TrustError('SIGNATURE_SCOPE', 'The root element\'s Id is not unique in the document.');
    }
    const canonical = checkReference(reference, target, signature, allowSha1, 2 * options.maxBytes);
    if (coversRoot) content = canonical;
  }
  if (content === undefined) throw new TrustError('SIGNATURE_SCOPE', 'The signature does not cover the whole document.');

  const signedRoot = parseXml(content, options.maxBytes).documentElement;
  if (!signedRoot || signedRoot.namespaceURI !== root.namespaceURI || signedRoot.localName !== root.localName) {
    throw new TrustError('SIGNATURE_SCOPE', 'The signed content is not the document root.');
  }
  return content;
}

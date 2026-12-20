import 'reflect-metadata';
import { beforeAll, describe, expect, it } from 'vitest';
import { createSign, webcrypto, X509Certificate } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { AsnConvert } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo } from '@peculiar/asn1-x509';
import { verifyTrustedList, loadTrustedLists, fetchText } from '../src/load.js';
import { verifyEnvelopedSignature } from '../src/signature.js';
import { parseTrustedList } from '../src/trusted-list.js';
import { TrustStore } from '../src/store.js';
import { parseCertificate } from '../src/certificates.js';
import { TrustError } from '../src/errors.js';
import { DEFAULTS, EU_LOTL_URL, LIST_TYPE } from '../src/constants.js';
import { signedXml } from '../src/signature.js';
import { ALG, CA_QC, GRANTED, NOW, WITHDRAWN, fakeFetch, identity, listXml, sign, type Identity } from './helpers.js';

// Each test here reproduces a finding of the security review of December 2026 and pins the fix.

const MAX = DEFAULTS.maxBytes;
const DAY = 24 * 60 * 60 * 1000;
const opts = { maxBytes: MAX };

function code(run: () => unknown): string {
  try {
    run();
    return 'ACCEPTED';
  } catch (error) {
    if (error instanceof TrustError) return error.code;
    throw error;
  }
}

function storeWith(services: Parameters<typeof listXml>[0] extends infer S ? S extends { providers?: infer P } ? P : never : never) {
  return new TrustStore([parseTrustedList(listXml({ territory: 'DE', providers: services }), MAX)]);
}

let ec: Identity;
let rsa: Identity;
let root: Identity;

beforeAll(async () => {
  ec = await identity({ subject: 'CN=EC signer' });
  rsa = await identity({ subject: 'CN=RSA signer', kind: 'rsa' });
  root = await identity({ subject: 'CN=Root QC CA,O=Example Trust,C=DE', ca: true });
});

describe('signature checks run in linear time', () => {
  it('refuses a genuine list stuffed with 30,000 unsigned elements quickly', () => {
    const signed = sign(listXml(), ec);
    const stuffed = signed.replace('</tsl:SchemeInformation>', '</tsl:SchemeInformation>' + '<x/>'.repeat(30_000));
    const started = Date.now();
    expect(code(() => verifyTrustedList(stuffed, [ec.cert], { now: NOW }))).toBe('SIGNATURE_INVALID');
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('reads a list stuffed with 30,000 comments quickly, and returns only the signed content', () => {
    const signed = sign(listXml(), ec);
    const stuffed = signed.replace('</tsl:SchemeInformation>', '</tsl:SchemeInformation>' + '<!--x-->'.repeat(30_000));
    const started = Date.now();
    const list = verifyTrustedList(stuffed, [ec.cert], { now: NOW });
    expect(Date.now() - started).toBeLessThan(3000);
    expect(list).toEqual(verifyTrustedList(signed, [ec.cert], { now: NOW }));
  });

  it('refuses unsigned documents nested deeper than 100 levels before any signature work', () => {
    const deep = `<a>${'<b>'.repeat(6000)}${'</b>'.repeat(6000)}</a>`;
    expect(code(() => verifyEnvelopedSignature(deep, [ec.cert, rsa.cert, root.cert], opts))).toBe('XML_INVALID');
  });

  it('refuses stuffing inside the signature element quickly', () => {
    const signed = sign(listXml(), ec);
    const stuffed = signed.replace('</ds:SignatureValue>', `</ds:SignatureValue><ds:Object>${'<x/>'.repeat(30_000)}</ds:Object>`);
    const started = Date.now();
    // The stuffing is not signed, so it cannot change what is returned; it must not cost time either.
    expect(['ACCEPTED', 'SIGNATURE_INVALID']).toContain(code(() => verifyTrustedList(stuffed, [ec.cert], { now: NOW })));
    expect(Date.now() - started).toBeLessThan(3000);
  });
});

describe('signature algorithms and keys', () => {
  it('refuses an algorithm URI that does not match the key type', () => {
    expect(code(() => verifyEnvelopedSignature(sign(listXml(), rsa, { algorithm: ALG.ecdsaSha256 }), [rsa.cert], opts))).toBe(
      'SIGNATURE_UNTRUSTED',
    );
    const sx = signedXml(undefined, true);
    sx.privateKey = ec.privatePem;
    sx.signatureAlgorithm = ALG.rsaSha256 as never;
    sx.canonicalizationAlgorithm = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    sx.addReference({
      xpath: '/*',
      transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' as never,
      isEmptyUri: true,
    });
    sx.computeSignature(listXml(), { location: { reference: '/*', action: 'append' } });
    expect(code(() => verifyEnvelopedSignature(sx.getSignedXml(), [ec.cert], opts))).toBe('SIGNATURE_UNTRUSTED');
  });

  it.each([
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
    'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
    'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1',
    'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1',
  ])('accepts %s', (algorithm) => {
    expect(code(() => verifyEnvelopedSignature(sign(listXml(), rsa, { algorithm }), [rsa.cert], opts))).toBe('ACCEPTED');
  });

  it('accepts SHA-384 and SHA-512 digests', () => {
    for (const digest of ['http://www.w3.org/2001/04/xmldsig-more#sha384', 'http://www.w3.org/2001/04/xmlenc#sha512']) {
      expect(code(() => verifyEnvelopedSignature(sign(listXml(), ec, { digest }), [ec.cert], opts))).toBe('ACCEPTED');
    }
  });

  it('refuses a second reference that points into the signed list instead of the signature', () => {
    const sx = signedXml(undefined, true);
    sx.privateKey = ec.privatePem;
    sx.signatureAlgorithm = ALG.ecdsaSha256 as never;
    sx.canonicalizationAlgorithm = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    const transforms = ['http://www.w3.org/2001/10/xml-exc-c14n#'];
    sx.addReference({
      xpath: '/*',
      transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', ...transforms],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' as never,
      isEmptyUri: true,
    });
    sx.addReference({
      xpath: "//*[local-name(.)='SchemeTerritory']",
      transforms,
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' as never,
    });
    sx.computeSignature(listXml(), { location: { reference: '/*', action: 'append' } });
    expect(code(() => verifyEnvelopedSignature(sx.getSignedXml(), [ec.cert], opts))).toBe('SIGNATURE_SCOPE');
  });
});

describe('XML input handling', () => {
  it('refuses malformed attributes instead of repairing them', () => {
    const signed = sign(listXml(), ec);
    expect(code(() => verifyTrustedList(signed.replace('Id="tsl-1"', 'Id=tsl-1'), [ec.cert], { now: NOW }))).toBe('XML_INVALID');
  });

  it('accepts a leading byte order mark', () => {
    expect(code(() => verifyTrustedList('\uFEFF' + sign(listXml(), ec), [ec.cert], { now: NOW }))).toBe('ACCEPTED');
  });

  it('accepts a comment that mentions <!DOCTYPE, but still refuses a real DOCTYPE', () => {
    const signed = sign(listXml(), ec);
    const commented = signed.replace('<tsl:SchemeInformation>', '<!-- see <!DOCTYPE note --><tsl:SchemeInformation>');
    expect(code(() => verifyTrustedList(commented, [ec.cert], { now: NOW }))).toBe('ACCEPTED');
    const doctype = signed.replace('<?xml version="1.0" encoding="UTF-8"?>', '<?xml version="1.0"?><!-- c --><!DOCTYPE x>');
    expect(code(() => verifyTrustedList(doctype, [ec.cert], { now: NOW }))).toBe('XML_FORBIDDEN');
  });
});

describe('chain checks', () => {
  it('does not trust a certificate that merely copies the public key of a listed certificate', async () => {
    const listed = await identity({ subject: 'CN=Listed signer,C=DE', notAfter: new Date(NOW.getTime() - 30 * DAY) });
    const attacker = await identity({ subject: 'CN=Attacker', ca: true });
    const forged = await identity({
      subject: 'CN=Evil Corp,C=XX',
      issuer: attacker,
      keys: { publicKey: listed.keys.publicKey, privateKey: attacker.keys.privateKey },
    });
    const store = storeWith([{ name: 'Example', services: [{ type: 'http://example.test/EE', certs: [listed.certB64] }] }]);
    const result = await store.verifyChain([forged.certPem], { at: NOW });
    expect(result.trusted).toBe(false);
  });

  it('trusts a listed end-entity certificate presented byte for byte', async () => {
    const listed = await identity({ subject: 'CN=Listed TSA,C=DE' });
    const store = storeWith([{ name: 'Example', services: [{ type: 'http://example.test/TSA', certs: [listed.certB64] }] }]);
    const result = await store.verifyChain([listed.certPem], { at: NOW });
    expect(result.trusted && result.anchor.certificate.raw.equals(listed.cert.raw)).toBe(true);
  });

  it('refuses a path whose listed CA certificate has expired, unless told to ignore it', async () => {
    const expired = await identity({
      subject: 'CN=Expired Root,C=DE',
      ca: true,
      notBefore: new Date(NOW.getTime() - 3000 * DAY),
      notAfter: new Date(NOW.getTime() - 100 * DAY),
    });
    const leaf = await identity({ subject: 'CN=Fresh leaf,C=DE', issuer: expired });
    const store = storeWith([{ name: 'Example', services: [{ certs: [expired.certB64] }] }]);
    const strict = await store.verifyChain([leaf.certPem], { at: NOW });
    expect(strict.trusted ? 'trusted' : strict.code).toBe('ANCHOR_NOT_VALID_AT_TIME');
    const anchorModel = await store.verifyChain([leaf.certPem], { at: NOW, checkAnchorValidity: false });
    expect(anchorModel.trusted).toBe(true);
  });

  it('enforces pathLenConstraint', async () => {
    const constrained = await identity({ subject: 'CN=Root pathLen 0,C=DE', ca: true, pathLength: 0 });
    const sub = await identity({ subject: 'CN=Sub CA,C=DE', ca: true, issuer: constrained });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: sub });
    const store = storeWith([{ name: 'Example', services: [{ certs: [constrained.certB64] }] }]);
    const result = await store.verifyChain([leaf.certPem, sub.certPem], { at: NOW });
    expect(result.trusted ? 'trusted' : result.code).toBe('PATH_LENGTH_EXCEEDED');
    const direct = await identity({ subject: 'CN=Direct leaf,C=DE', issuer: constrained });
    expect((await store.verifyChain([direct.certPem], { at: NOW })).trusted).toBe(true);
  });

  it('does not let a listed end-entity certificate act as an issuer', async () => {
    const endEntity = await identity({ subject: 'CN=Listed EE,C=DE', noKeyUsage: true });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: endEntity });
    const store = storeWith([{ name: 'Example', services: [{ certs: [endEntity.certB64] }] }]);
    expect((await store.verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(false);
  });

  it('refuses an unknown critical extension', async () => {
    const leaf = await identity({
      subject: 'CN=Leaf,C=DE',
      issuer: root,
      extensions: [new x509.Extension('1.3.6.1.4.1.99999.7', true, new Uint8Array([0x05, 0x00]))],
    });
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    const result = await store.verifyChain([leaf.certPem], { at: NOW });
    expect(result.trusted ? 'trusted' : result.code).toBe('UNSUPPORTED_CRITICAL_EXTENSION');
  });

  it('refuses certificates signed with SHA-1 unless allowed', async () => {
    const leaf = await identity({ subject: 'CN=SHA-1 leaf,C=DE', issuer: root, hash: 'SHA-1' });
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    const result = await store.verifyChain([leaf.certPem], { at: NOW });
    expect(result.trusted ? 'trusted' : result.code).toBe('WEAK_SIGNATURE');
    expect((await store.verifyChain([leaf.certPem], { at: NOW, allowWeakCertificateSignatures: true })).trusted).toBe(true);
  });

  it('finds the path through cross-certificates in either order', async () => {
    const sub = await identity({ subject: 'CN=Sub CA,C=DE', ca: true, issuer: root });
    const other = await identity({ subject: 'CN=Unlisted root,C=XX', ca: true });
    const cross = await identity({ subject: 'CN=Sub CA,C=DE', ca: true, issuer: other, keys: sub.keys });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: sub });
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    expect((await store.verifyChain([leaf.certPem, cross.certPem, sub.certPem], { at: NOW })).trusted).toBe(true);
    expect((await store.verifyChain([leaf.certPem, sub.certPem, cross.certPem], { at: NOW })).trusted).toBe(true);
  });

  it('refuses invalid maxDepth values', async () => {
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    for (const maxDepth of [Number.NaN, -1, 1.5, 100]) {
      await expect(store.verifyChain([root.certPem], { at: NOW, maxDepth })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    }
  });

  it('keeps working when a list carries a certificate whose key cannot be loaded', async () => {
    const odd = await identity({ subject: 'CN=Odd key,C=FR', ca: true });
    const parsed = AsnConvert.parse(odd.generated.rawData, Certificate);
    parsed.tbsCertificate.subjectPublicKeyInfo = new SubjectPublicKeyInfo({
      algorithm: new AlgorithmIdentifier({ algorithm: '1.3.6.1.4.1.99999.1' }),
      subjectPublicKey: parsed.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey,
    });
    const tbs = Buffer.from(AsnConvert.serialize(parsed.tbsCertificate));
    parsed.signatureValue = new Uint8Array(createSign('SHA256').update(tbs).sign(odd.privatePem)).buffer;
    const oddB64 = Buffer.from(AsnConvert.serialize(parsed)).toString('base64');
    expect(() => new X509Certificate(Buffer.from(oddB64, 'base64')).publicKey).toThrow();

    const fr = parseTrustedList(listXml({ territory: 'FR', providers: [{ name: 'FR', services: [{ certs: [oddB64] }] }] }), MAX);
    expect(fr.warnings).toHaveLength(1);
    const de = parseTrustedList(listXml({ territory: 'DE', providers: [{ name: 'DE', services: [{ certs: [root.certB64] }] }] }), MAX);
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: root });
    expect((await new TrustStore([fr, de]).verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(true);
    expect(code(() => parseCertificate(oddB64))).toBe('CERTIFICATE_INVALID');
  });

  it('stays fast with 5,000 listed certificates and a hostile chain', async () => {
    const base = await identity({ subject: 'CN=Listed,C=DE', ca: true });
    const services = Array.from({ length: 5000 }, (_, i) => ({ name: `S${i}`, certs: [base.certB64] }));
    const store = storeWith([{ name: 'Example', services }]);
    const chainCas: Identity[] = [];
    let issuer = await identity({ subject: 'CN=Hostile 0', ca: true });
    for (let i = 1; i < 9; i++) {
      issuer = await identity({ subject: `CN=Hostile ${i}`, ca: true, issuer });
      chainCas.push(issuer);
    }
    const leaf = await identity({ subject: 'CN=Hostile leaf', issuer });
    const started = Date.now();
    const result = await store.verifyChain([leaf.certPem, ...chainCas.map((c) => c.certPem)], { at: NOW });
    expect(result.trusted).toBe(false);
    expect(Date.now() - started).toBeLessThan(500);
  });

  it('uses the service identity for history entries that list no certificate', async () => {
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: root });
    const xml = listXml({
      territory: 'DE',
      providers: [
        {
          name: 'Example',
          services: [
            {
              certs: [root.certB64],
              status: WITHDRAWN,
              since: '2026-06-01T00:00:00Z',
              history: [{ status: GRANTED, since: '2020-01-01T00:00:00Z', certs: [] }],
            },
          ],
        },
      ],
    });
    const store = new TrustStore([parseTrustedList(xml, MAX)]);
    expect((await store.verifyChain([leaf.certPem], { at: new Date('2026-03-01T00:00:00Z') })).trusted).toBe(true);
    expect((await store.verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(false);
  });
});

describe('list reading', () => {
  it('refuses dates without a time zone', () => {
    expect(code(() => parseTrustedList(listXml({ nextUpdate: '2027-06-01T00:00:00' }), MAX))).toBe('LIST_INVALID');
    expect(code(() => parseTrustedList(listXml({ nextUpdate: 'June 1 2027' }), MAX))).toBe('LIST_INVALID');
  });

  it('refuses a list with no NextUpdate element, and flags a closed list', () => {
    const missing = listXml().replace(/<tsl:NextUpdate>.*?<\/tsl:NextUpdate>/s, '');
    expect(code(() => parseTrustedList(missing, MAX))).toBe('LIST_INVALID');
    expect(parseTrustedList(listXml({ nextUpdate: null }), MAX).warnings).toContain('The list is closed: its NextUpdate is empty.');
  });

  it('refuses a list with two SchemeTerritory elements', () => {
    const twice = listXml().replace('<tsl:SchemeTerritory>DE</tsl:SchemeTerritory>', '<tsl:SchemeTerritory>DE</tsl:SchemeTerritory><tsl:SchemeTerritory>FR</tsl:SchemeTerritory>');
    expect(code(() => parseTrustedList(twice, MAX))).toBe('LIST_INVALID');
  });
});

describe('loading', () => {
  let lotlSigner: Identity;
  let deSigner: Identity;
  const DE = 'https://tl.example.de/tl.xml';
  const lotl = (extra: { sequence?: string; pointerTerritory?: string | null; type?: string } = {}) =>
    sign(
      listXml({
        territory: 'EU',
        type: extra.type ?? LIST_TYPE.euListOfTheLists,
        sequence: extra.sequence ?? '300',
        pointers: [{ location: DE, ...(extra.pointerTerritory === null ? {} : { territory: extra.pointerTerritory ?? 'DE' }), signers: [deSigner.certB64] }],
      }),
      lotlSigner,
    );
  const national = (sequence: string) => sign(listXml({ territory: 'DE', sequence, providers: [{ name: 'DE', services: [{ certs: [root.certB64] }] }] }), deSigner);

  beforeAll(async () => {
    lotlSigner = await identity({ subject: 'CN=LOTL signer' });
    deSigner = await identity({ subject: 'CN=DE signer' });
  });

  it('refuses a replayed older national list and keeps the newer one', async () => {
    const first = await loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: national('43') }) });
    const replay = await loadTrustedLists({
      lotlSigners: [lotlSigner.cert],
      now: NOW,
      previous: first,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: national('42') }),
    });
    expect(replay.failures.map((f) => f.code)).toEqual(['LIST_ROLLBACK']);
    expect(replay.lists.map((l) => l.sequenceNumber)).toEqual([43]);
  });

  it('refuses a replayed older list of lists', async () => {
    const first = await loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: national('43') }) });
    await expect(
      loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, previous: first, fetch: fakeFetch({ [EU_LOTL_URL]: lotl({ sequence: '299' }) }) }),
    ).rejects.toMatchObject({ code: 'LIST_ROLLBACK' });
  });

  it('refuses a pointer without a territory, and a LOTL of the wrong type', async () => {
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.cert],
      now: NOW,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl({ pointerTerritory: null }), [DE]: national('43') }),
    });
    expect(store.failures.map((f) => f.code)).toEqual(['LIST_MISMATCH']);
    await expect(
      loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, fetch: fakeFetch({ [EU_LOTL_URL]: lotl({ type: LIST_TYPE.euGeneric }) }) }),
    ).rejects.toMatchObject({ code: 'LIST_MISMATCH' });
  });

  it('refuses invalid numeric options', async () => {
    for (const bad of [{ concurrency: Number.NaN }, { timeoutMs: -1 }, { maxBytes: 0 }]) {
      await expect(loadTrustedLists({ lotlSigners: [lotlSigner.cert], fetch: fakeFetch({}), ...bad })).rejects.toMatchObject({
        code: 'OPTIONS_INVALID',
      });
    }
  });

  it('follows redirects only to http and https, at most five times, and releases failed bodies', async () => {
    const redirect = (location: string) => new Response(null, { status: 302, headers: { location } });
    expect(await fetchText('https://a.test/x', async (url) => (url.endsWith('/x') ? redirect('/y') : new Response('ok')), 1000, 100)).toBe('ok');
    await expect(fetchText('https://a.test/x', async () => redirect('file:///etc/passwd'), 1000, 100)).rejects.toMatchObject({ code: 'FETCH_FAILED' });
    await expect(fetchText('https://a.test/x', async () => redirect('/again'), 1000, 100)).rejects.toThrow(/too many times/);
    let cancelled = false;
    const body = new ReadableStream({ cancel: () => void (cancelled = true) });
    await expect(fetchText('https://a.test/x', async () => new Response(body, { status: 500 }), 1000, 100)).rejects.toMatchObject({ code: 'FETCH_FAILED' });
    expect(cancelled).toBe(true);
  });
});

void webcrypto;

describe('second review', () => {
  const ds = 'http://www.w3.org/2000/09/xmldsig#';
  const unsigned = (signedInfoBody: string, canonicalization = 'http://www.w3.org/2001/10/xml-exc-c14n#', rootAttributes = '') =>
    `<r${rootAttributes}><ds:Signature xmlns:ds="${ds}"><ds:SignedInfo>` +
    `<ds:CanonicalizationMethod Algorithm="${canonicalization}"/>` +
    `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>` +
    `${signedInfoBody}</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></r>`;

  function timed(run: () => unknown): { result: string; ms: number } {
    const started = Date.now();
    const result = code(run);
    return { result, ms: Date.now() - started };
  }

  it('refuses a 1 MB unsigned document built to blow up namespace rendering, without work', () => {
    const blowUp = unsigned(`<x xmlns:p="${'u'.repeat(1_000_000)}">${'<p:a/>'.repeat(2500)}</x>`);
    const { result, ms } = timed(() => verifyEnvelopedSignature(blowUp, [ec.cert], opts));
    expect(result).toBe('SIGNATURE_INVALID');
    expect(ms).toBeLessThan(1000);
  });

  it('refuses many inherited namespaces and long prefix lists before canonicalizing', () => {
    const declarations = Array.from({ length: 20_000 }, (_, i) => ` xmlns:n${i}="urn:n${i}"`).join('');
    const reference = '<ds:Reference URI=""><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference>';
    const inclusive = unsigned(reference, 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315', declarations);
    expect(timed(() => verifyEnvelopedSignature(inclusive, [ec.cert], opts)).ms).toBeLessThan(1000);
    expect(code(() => verifyEnvelopedSignature(inclusive, [ec.cert], opts))).toBe('SIGNATURE_INVALID');
    const prefixes = Array.from({ length: 40_000 }, (_, i) => `p${i}`).join(' ');
    const longList = unsigned(reference).replace(
      '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>',
      `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="${prefixes}"/></ds:CanonicalizationMethod>`,
    );
    expect(code(() => verifyEnvelopedSignature(longList, [ec.cert], opts))).toBe('SIGNATURE_INVALID');
  });

  it('refuses a SignedInfo with anything but the three expected kinds of element', () => {
    const extra = unsigned('<ds:Reference URI=""/><ds:Object/>');
    expect(code(() => verifyEnvelopedSignature(extra, [ec.cert], opts))).toBe('SIGNATURE_INVALID');
  });

  it('bounds the work on a replayed genuine signature over stuffed content', () => {
    const signed = sign(listXml(), ec);
    const stuffed = signed.replace(
      '</tsl:SchemeInformation>',
      `</tsl:SchemeInformation><x xmlns:p="${'u'.repeat(100_000)}">${'<p:a/>'.repeat(3000)}</x>`,
    );
    const { result, ms } = timed(() => verifyTrustedList(stuffed, [ec.cert], { now: NOW }));
    expect(result).toBe('SIGNATURE_INVALID');
    expect(ms).toBeLessThan(2000);
  });

  it('handles 40,000 duplicate Ids in linear time', () => {
    const signed = sign(listXml(), ec);
    const stuffed = signed.replace('</tsl:SchemeInformation>', '</tsl:SchemeInformation>' + '<x Id="d"/>'.repeat(40_000));
    const { result, ms } = timed(() => verifyTrustedList(stuffed, [ec.cert], { now: NOW }));
    expect(result).toBe('SIGNATURE_INVALID');
    expect(ms).toBeLessThan(2000);
  });

  it('refuses a lone surrogate that would verify against a signature over U+FFFD', () => {
    const signed = sign(listXml({ providers: [{ name: 'Provider \uFFFD', services: [] }] }), ec);
    expect(code(() => verifyTrustedList(signed, [ec.cert], { now: NOW }))).toBe('ACCEPTED');
    const surrogate = signed.replace('\uFFFD', '&#xD800;');
    expect(code(() => verifyTrustedList(surrogate, [ec.cert], { now: NOW }))).toBe('SIGNATURE_INVALID');
  });

  async function withSignatureAlgorithm(base: Identity, oid: string): Promise<string> {
    const cert = AsnConvert.parse(base.generated.rawData, Certificate);
    cert.tbsCertificate.signature = new AlgorithmIdentifier({ algorithm: oid });
    cert.signatureAlgorithm = new AlgorithmIdentifier({ algorithm: oid });
    return Buffer.from(AsnConvert.serialize(cert)).toString('base64');
  }

  it('refuses signature algorithms outside the allow-list, such as MD5 under an OIW OID and RSA-PSS with SHA-1 defaults', async () => {
    const rsaRoot = await identity({ subject: 'CN=RSA Root,C=DE', ca: true, kind: 'rsa' });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: rsaRoot });
    const store = storeWith([{ name: 'Example', services: [{ certs: [rsaRoot.certB64] }] }]);
    for (const oid of ['1.3.14.3.2.3', '1.2.840.113549.1.1.10']) {
      const result = await store.verifyChain([await withSignatureAlgorithm(leaf, oid)], { at: NOW });
      expect(result.trusted ? 'trusted' : result.code).toBe('WEAK_SIGNATURE');
    }
    expect((await store.verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(true);
  });

  it('refuses issuer keys built to be slow to verify with, before verifying anything', async () => {
    const rsaCa = await identity({ subject: 'CN=Slow CA,C=DE', ca: true, kind: 'rsa', issuer: root });
    const jwk = (await webcrypto.subtle.exportKey('jwk', rsaCa.keys.publicKey)) as { n: string };
    const huge = Buffer.from('01' + 'ff'.repeat(15) + '01', 'hex').toString('base64url'); // e > 2^32
    const { createPublicKey } = await import('node:crypto');
    const spki = createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: huge }, format: 'jwk' }).export({ type: 'spki', format: 'der' });
    const cert = AsnConvert.parse(rsaCa.generated.rawData, Certificate);
    cert.tbsCertificate.subjectPublicKeyInfo = AsnConvert.parse(spki, SubjectPublicKeyInfo);
    const slowCa = Buffer.from(AsnConvert.serialize(cert)).toString('base64');
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: rsaCa });
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    const result = await store.verifyChain([leaf.certPem, slowCa], { at: NOW });
    expect(result.trusted ? 'trusted' : result.code).toBe('WEAK_SIGNATURE');
  });

  it('refuses RSA issuer keys under 2048 bits unless weak signatures are allowed', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const small = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const keys = {
      publicKey: await webcrypto.subtle.importKey('spki', small.publicKey.export({ type: 'spki', format: 'der' }), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']),
      privateKey: await webcrypto.subtle.importKey('pkcs8', small.privateKey.export({ type: 'pkcs8', format: 'der' }), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']),
    } as CryptoKeyPair;
    const weakRoot = await identity({ subject: 'CN=Weak root,C=DE', ca: true, kind: 'rsa', keys });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: weakRoot });
    const store = storeWith([{ name: 'Example', services: [{ certs: [weakRoot.certB64] }] }]);
    const strict = await store.verifyChain([leaf.certPem], { at: NOW });
    expect(strict.trusted ? 'trusted' : strict.code).toBe('WEAK_SIGNATURE');
    expect((await store.verifyChain([leaf.certPem], { at: NOW, allowWeakCertificateSignatures: true })).trusted).toBe(true);
  });

  it('checks each pair of certificates at most once, so a loop of 31 same-name CAs stays fast', async () => {
    const first = await identity({ subject: 'CN=Loop CA', ca: true });
    const loop: Identity[] = [first];
    for (let i = 1; i < 31; i++) loop.push(await identity({ subject: 'CN=Loop CA', ca: true, issuer: loop[0]!, keys: first.keys }));
    const leaf = await identity({ subject: 'CN=Leaf', issuer: first });
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    const started = Date.now();
    const result = await store.verifyChain([leaf.certPem, ...loop.map((c) => c.certPem)], { at: NOW, maxDepth: 16 });
    expect(result.trusted).toBe(false);
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it('trusts a certificate only in the service state that lists it', async () => {
    const oldCa = await identity({ subject: 'CN=Old CA key,C=DE', ca: true });
    const newCa = await identity({ subject: 'CN=New CA key,C=DE', ca: true });
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: oldCa });
    const xml = listXml({
      providers: [
        {
          name: 'Example',
          services: [
            { certs: [newCa.certB64], since: '2026-06-01T00:00:00Z', history: [{ status: GRANTED, since: '2020-01-01T00:00:00Z', certs: [oldCa.certB64] }] },
          ],
        },
      ],
    });
    const store = new TrustStore([parseTrustedList(xml, MAX)]);
    expect((await store.verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(false);
    expect((await store.verifyChain([leaf.certPem], { at: new Date('2026-03-01T00:00:00Z') })).trusted).toBe(true);
  });

  it('matches issuer names with stray spaces as OpenSSL does', async () => {
    const leaf = await identity({ subject: 'CN=Leaf,C=DE', issuer: root, issuerName: 'CN= Root QC CA ,O=Example Trust,C=DE' });
    expect(leaf.cert.checkIssued(root.cert)).toBe(true);
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    expect((await store.verifyChain([leaf.certPem], { at: NOW })).trusted).toBe(true);
  });

  it('refuses invalid option values instead of failing open or throwing a TypeError', async () => {
    const expired = sign(listXml({ nextUpdate: '2020-01-01T00:00:00Z' }), ec);
    expect(code(() => verifyTrustedList(expired, [ec.cert], { now: new Date('x') }))).toBe('OPTIONS_INVALID');
    const store = storeWith([{ name: 'Example', services: [{ certs: [root.certB64] }] }]);
    await expect(store.verifyChain([root.certPem], { statuses: GRANTED as never })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    await expect(store.verifyChain([root.certPem], { territories: 'DE' as never })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    for (const bad of [{ timeoutMs: 2 ** 32 }, { territories: 'DE' as never }]) {
      await expect(loadTrustedLists({ lotlSigners: [ec.cert], fetch: fakeFetch({}), ...bad })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    }
  });
});

describe('second review: rollback across loads', () => {
  let lotlSigner: Identity;
  let deSigner: Identity;
  const DE = 'https://tl.example.de/tl.xml';
  const lotl = () => sign(listXml({ territory: 'EU', type: LIST_TYPE.euListOfTheLists, sequence: '300', pointers: [{ location: DE, territory: 'DE', signers: [deSigner.certB64] }] }), lotlSigner);
  const national = (sequence: string, status = GRANTED) =>
    sign(listXml({ territory: 'DE', sequence, providers: [{ name: 'DE', services: [{ certs: [root.certB64], status }] }] }), deSigner);

  beforeAll(async () => {
    lotlSigner = await identity({ subject: 'CN=LOTL signer 2' });
    deSigner = await identity({ subject: 'CN=DE signer 2' });
  });

  it('keeps refusing an older list after a load in which the list could not be fetched', async () => {
    const load = (documents: Record<string, string>, previous?: TrustStore) =>
      loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), ...documents }), ...(previous ? { previous } : {}) });
    const first = await load({ [DE]: national('43', WITHDRAWN) });
    const missing = await load({}, first);
    expect(missing.failures.map((f) => f.code)).toEqual(['FETCH_FAILED']);
    // The list from the first load is kept while it is current, so the withdrawal stays visible.
    expect(missing.failures).toEqual([expect.objectContaining({ code: 'FETCH_FAILED', kept: true })]);
    expect(missing.lists[0]?.providers[0]?.services[0]?.status).toBe(WITHDRAWN);
    const replay = await load({ [DE]: national('42') }, missing);
    expect(replay.failures.map((f) => f.code)).toEqual(['LIST_ROLLBACK']);
    expect(replay.lists[0]?.sequenceNumber).toBe(43);
    expect(replay.lists[0]?.providers[0]?.services[0]?.status).toBe(WITHDRAWN);
  });

  it('keeps the previous list while it is current when a country fails to load, and drops it once expired', async () => {
    const shortLived = sign(
      listXml({ territory: 'DE', sequence: '43', nextUpdate: '2027-01-15T00:00:00Z', providers: [{ name: 'DE', services: [{ certs: [root.certB64] }] }] }),
      deSigner,
    );
    const load = (documents: Record<string, string>, now: Date, previous?: TrustStore) =>
      loadTrustedLists({ lotlSigners: [lotlSigner.cert], now, fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), ...documents }), ...(previous ? { previous } : {}) });
    const first = await load({ [DE]: shortLived }, NOW);

    const down = await load({}, NOW, first);
    expect(down.lists.map((l) => l.territory)).toEqual(['DE']);
    expect(down.failures).toEqual([expect.objectContaining({ territory: 'DE', code: 'FETCH_FAILED', kept: true })]);

    // Once the kept list is past its NextUpdate, it is no longer kept.
    const afterExpiry = await load({}, new Date('2027-02-01T00:00:00Z'), down);
    expect(afterExpiry.lists).toEqual([]);
    expect(afterExpiry.failures).toEqual([expect.objectContaining({ territory: 'DE', code: 'FETCH_FAILED' })]);
    expect(afterExpiry.failures[0]?.kept).toBeUndefined();
  });

  it('refuses a list with the same sequence number but different content', async () => {
    const first = await loadTrustedLists({ lotlSigners: [lotlSigner.cert], now: NOW, fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: national('43', WITHDRAWN) }) });
    const swapped = await loadTrustedLists({
      lotlSigners: [lotlSigner.cert],
      now: NOW,
      previous: first,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: national('43', GRANTED) }),
    });
    expect(swapped.failures.map((f) => f.code)).toEqual(['LIST_ROLLBACK']);
    expect(swapped.lists[0]?.providers[0]?.services[0]?.status).toBe(WITHDRAWN);
  });
});

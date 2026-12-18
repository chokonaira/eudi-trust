import { beforeAll, describe, expect, it } from 'vitest';
import { signedXml, verifyEnvelopedSignature } from '../src/signature.js';
import { TrustError } from '../src/errors.js';
import { ALG, identity, listXml, sign, type Identity } from './helpers.js';

const opts = { maxBytes: 1024 * 1024 };
let rsa: Identity;
let ec: Identity;
let other: Identity;

beforeAll(async () => {
  rsa = await identity({ subject: 'CN=LOTL signer RSA', kind: 'rsa' });
  ec = await identity({ subject: 'CN=LOTL signer EC', kind: 'ec' });
  other = await identity({ subject: 'CN=Someone else', kind: 'ec' });
});

function code(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(TrustError);
    return (error as TrustError).code;
  }
  return undefined;
}

describe('verifyEnvelopedSignature', () => {
  it('accepts an RSA-SHA256 signature and returns the signed document', () => {
    const signed = sign(listXml(), rsa);
    const content = verifyEnvelopedSignature(signed, [rsa.cert], opts);
    expect(content).toContain('TrustServiceStatusList');
    expect(content).not.toContain('SignatureValue');
  });

  it('accepts an ECDSA-SHA256 signature (RFC 4051)', () => {
    const signed = sign(listXml(), ec);
    expect(verifyEnvelopedSignature(signed, [ec.cert], opts)).toContain('TSLSequenceNumber');
  });

  it('accepts a reference to the root element by Id', () => {
    const signed = sign(listXml(), ec, { uri: 'id' });
    expect(signed).toContain('URI="#tsl-1"');
    expect(verifyEnvelopedSignature(signed, [ec.cert], opts)).toContain('TSLSequenceNumber');
  });

  it('accepts when any of several expected signers matches', () => {
    const signed = sign(listXml(), ec);
    expect(verifyEnvelopedSignature(signed, [other.cert, rsa.cert, ec.cert], opts)).toContain('TSLSequenceNumber');
  });

  it('rejects a document changed after signing', () => {
    const signed = sign(listXml({ sequence: '42' }), ec).replace('>42<', '>43<');
    expect(code(() => verifyEnvelopedSignature(signed, [ec.cert], opts))).toBe('SIGNATURE_INVALID');
  });

  it('rejects a signature by a key that is not expected', () => {
    const signed = sign(listXml(), other);
    expect(code(() => verifyEnvelopedSignature(signed, [ec.cert, rsa.cert], opts))).toBe('SIGNATURE_UNTRUSTED');
  });

  it('ignores a certificate the document puts in its own KeyInfo', () => {
    const signed = sign(listXml(), other, { keyInfoCertPem: ec.certPem });
    expect(code(() => verifyEnvelopedSignature(signed, [ec.cert], opts))).toBe('SIGNATURE_UNTRUSTED');
  });

  it('rejects an unsigned document', () => {
    expect(code(() => verifyEnvelopedSignature(listXml(), [ec.cert], opts))).toBe('SIGNATURE_MISSING');
  });

  it('rejects two signatures', () => {
    const once = sign(listXml(), ec);
    const signature = once.slice(once.indexOf('<Signature'), once.indexOf('</Signature>') + '</Signature>'.length);
    const twice = once.replace('</tsl:TrustServiceStatusList>', `${signature}</tsl:TrustServiceStatusList>`);
    expect(code(() => verifyEnvelopedSignature(twice, [ec.cert], opts))).toBe('SIGNATURE_SCOPE');
  });

  it('rejects signature wrapping: a signed list moved inside a forged one', () => {
    const genuine = sign(listXml({ sequence: '42' }), ec);
    const inner = genuine.replace(/^<\?xml[^>]*\?>\s*/, '');
    const forged = listXml({ sequence: '999' }).replace(
      '</tsl:TrustServiceStatusList>',
      `<tsl:Hidden xmlns:tsl="http://uri.etsi.org/02231/v2#">${inner}</tsl:Hidden></tsl:TrustServiceStatusList>`,
    );
    expect(code(() => verifyEnvelopedSignature(forged, [ec.cert], opts))).toBe('SIGNATURE_SCOPE');
  });

  it('rejects a signature that covers only part of the document', () => {
    const xml = listXml();
    const sx = signedXml(undefined, false);
    sx.privateKey = ec.privatePem;
    sx.publicCert = ec.certPem;
    sx.signatureAlgorithm = ALG.ecdsaSha256 as never;
    sx.canonicalizationAlgorithm = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    sx.addReference({
      xpath: "//*[local-name(.)='SchemeOperatorName']",
      transforms: ['http://www.w3.org/2001/10/xml-exc-c14n#'],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' as never,
    });
    sx.computeSignature(xml, { location: { reference: '/*', action: 'append' } });
    const partial = sx.getSignedXml().replace('>42<', '>43<');
    expect(code(() => verifyEnvelopedSignature(partial, [ec.cert], opts))).toBe('SIGNATURE_SCOPE');
  });

  it('rejects SHA-1 unless allowed', () => {
    const signed = sign(listXml(), rsa, {
      algorithm: ALG.rsaSha1,
      digest: 'http://www.w3.org/2000/09/xmldsig#sha1',
    });
    expect(code(() => verifyEnvelopedSignature(signed, [rsa.cert], opts))).toBe('SIGNATURE_INVALID');
    expect(verifyEnvelopedSignature(signed, [rsa.cert], { ...opts, allowSha1: true })).toContain('TSLSequenceNumber');
  });

  it('rejects a DOCTYPE and entity declarations', () => {
    const signed = sign(listXml(), ec);
    const withDoctype = signed.replace('<tsl:TrustServiceStatusList', '<!DOCTYPE x [<!ENTITY a "aaaa">]><tsl:TrustServiceStatusList');
    expect(code(() => verifyEnvelopedSignature(withDoctype, [ec.cert], opts))).toBe('XML_FORBIDDEN');
  });

  it('rejects a document over the size limit', () => {
    const signed = sign(listXml(), ec);
    expect(code(() => verifyEnvelopedSignature(signed, [ec.cert], { maxBytes: 100 }))).toBe('XML_TOO_LARGE');
  });

  it('rejects malformed XML', () => {
    expect(code(() => verifyEnvelopedSignature('<tsl:TrustServiceStatusList>', [ec.cert], opts))).toBe('XML_INVALID');
    expect(code(() => verifyEnvelopedSignature('', [ec.cert], opts))).toBe('XML_INVALID');
  });

  it('rejects a transform without an Algorithm', () => {
    const signed = sign(listXml(), ec).replace(
      /<Transform Algorithm="http:\/\/www.w3.org\/2000\/09\/xmldsig#enveloped-signature"\/>/,
      '<Transform/>',
    );
    expect(signed).toContain('<Transform/>');
    expect(code(() => verifyEnvelopedSignature(signed, [ec.cert], opts))).toBe('SIGNATURE_INVALID');
  });

  it('rejects input that is not a string', () => {
    expect(code(() => verifyEnvelopedSignature(42 as never, [ec.cert], opts))).toBe('XML_INVALID');
  });

  it('requires at least one expected signer', () => {
    const signed = sign(listXml(), ec);
    expect(code(() => verifyEnvelopedSignature(signed, [], opts))).toBe('OPTIONS_INVALID');
  });
});

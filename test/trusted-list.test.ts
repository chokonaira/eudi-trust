import { beforeAll, describe, expect, it } from 'vitest';
import { parseTrustedList, isXmlPointer } from '../src/trusted-list.js';
import { verifyTrustedList } from '../src/load.js';
import { TrustError, isTrustError } from '../src/errors.js';
import { CA_QC, GRANTED, NOW, WITHDRAWN, identity, listXml, sign, type Identity } from './helpers.js';

const MAX = 1024 * 1024;
let signer: Identity;
let ca: Identity;
let ca2: Identity;

beforeAll(async () => {
  signer = await identity({ subject: 'CN=DE list signer' });
  ca = await identity({ subject: 'CN=Test QC CA', ca: true });
  ca2 = await identity({ subject: 'CN=Older CA', ca: true });
});

function codeOf(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(TrustError);
    return (error as TrustError).code;
  }
  return undefined;
}

describe('parseTrustedList', () => {
  it('reads the scheme information', () => {
    const list = parseTrustedList(listXml({ territory: 'DE', sequence: '108' }), MAX);
    expect(list).toMatchObject({
      territory: 'DE',
      sequenceNumber: 108,
      type: 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric',
      operatorName: 'Test Supervisory Body',
    });
    expect(list.issued.toISOString()).toBe('2026-12-01T00:00:00.000Z');
    expect(list.nextUpdate?.toISOString()).toBe('2027-06-01T00:00:00.000Z');
  });

  it('reads providers, services, English names and history (newest first)', () => {
    const list = parseTrustedList(
      listXml({
        providers: [
          {
            name: 'Example Trust',
            services: [
              {
                certs: [ca.certB64],
                status: WITHDRAWN,
                since: '2026-06-01T00:00:00Z',
                history: [
                  { status: GRANTED, since: '2020-01-01T00:00:00Z' },
                  { status: GRANTED, since: '2023-01-01T00:00:00Z', certs: [ca2.certB64] },
                ],
              },
            ],
          },
        ],
      }),
      MAX,
    );
    const provider = list.providers[0]!;
    expect(provider.name).toBe('Example Trust');
    const service = provider.services[0]!;
    expect(service).toMatchObject({ type: CA_QC, status: WITHDRAWN, providerName: 'Example Trust', territory: 'DE' });
    expect(service.certificates).toHaveLength(1);
    expect(service.history.map((h) => h.since.getUTCFullYear())).toEqual([2023, 2020]);
    expect(service.history[0]!.certificates[0]!.subject).toContain('Older CA');
  });

  it('reads pointers with their signers, territory and MIME type', () => {
    const list = parseTrustedList(
      listXml({
        territory: 'EU',
        pointers: [
          { location: 'https://example.test/de.xml', territory: 'DE', signers: [signer.certB64] },
          { location: 'https://example.test/de.pdf', territory: 'DE', mimeType: 'application/pdf', signers: [signer.certB64] },
        ],
      }),
      MAX,
    );
    expect(list.pointers).toHaveLength(2);
    expect(list.pointers[0]).toMatchObject({ location: 'https://example.test/de.xml', territory: 'DE' });
    expect(list.pointers[0]!.signers).toHaveLength(1);
    expect(isXmlPointer(list.pointers[0]!)).toBe(true);
    expect(isXmlPointer(list.pointers[1]!)).toBe(false);
  });

  it('accepts a closed list without a NextUpdate date', () => {
    expect(parseTrustedList(listXml({ nextUpdate: null }), MAX).nextUpdate).toBeNull();
  });

  it('skips an unreadable certificate and says so', () => {
    const list = parseTrustedList(listXml({ providers: [{ name: 'P', services: [{ certs: ['bm90IGEgY2VydA=='] }] }] }), MAX);
    expect(list.providers[0]!.services[0]!.certificates).toHaveLength(0);
    expect(list.warnings).toHaveLength(1);
  });

  it('rejects documents that are not trusted lists, or that lack required fields', () => {
    expect(codeOf(() => parseTrustedList('<a/>', MAX))).toBe('LIST_INVALID');
    expect(codeOf(() => parseTrustedList(listXml({ sequence: 'x' }), MAX))).toBe('LIST_INVALID');
    expect(codeOf(() => parseTrustedList(listXml({ issued: 'yesterday' }), MAX))).toBe('LIST_INVALID');
    const noTerritory = listXml().replace(/<tsl:SchemeTerritory>DE<\/tsl:SchemeTerritory>/, '');
    expect(codeOf(() => parseTrustedList(noTerritory, MAX))).toBe('LIST_INVALID');
    const noStatus = listXml({ providers: [{ name: 'P', services: [{ certs: [] }] }] }).replace(
      /<tsl:ServiceStatus>[^<]*<\/tsl:ServiceStatus>/,
      '',
    );
    expect(codeOf(() => parseTrustedList(noStatus, MAX))).toBe('LIST_INVALID');
  });
});

describe('verifyTrustedList', () => {
  it('verifies, then reads', () => {
    const list = verifyTrustedList(sign(listXml(), signer), [signer.certPem], { now: NOW });
    expect(list.territory).toBe('DE');
  });

  it('accepts signer certificates as PEM, base64 or parsed', () => {
    const xml = sign(listXml(), signer);
    expect(verifyTrustedList(xml, [signer.certB64], { now: NOW }).territory).toBe('DE');
    expect(verifyTrustedList(xml, [signer.cert], { now: NOW }).territory).toBe('DE');
  });

  it('rejects a list past its NextUpdate unless told to accept it', () => {
    const xml = sign(listXml({ nextUpdate: '2026-12-01T00:00:00Z' }), signer);
    expect(codeOf(() => verifyTrustedList(xml, [signer.certPem], { now: NOW }))).toBe('LIST_EXPIRED');
    expect(verifyTrustedList(xml, [signer.certPem], { now: NOW, acceptExpired: true }).territory).toBe('DE');
  });

  it('marks its errors so callers can tell them apart', () => {
    try {
      verifyTrustedList('<x/>', [signer.certPem]);
    } catch (error) {
      expect(isTrustError(error)).toBe(true);
      expect(isTrustError(new Error('other'))).toBe(false);
    }
  });

  it('rejects a signer certificate it cannot read', () => {
    expect(codeOf(() => verifyTrustedList(sign(listXml(), signer), ['nonsense!'], { now: NOW }))).toBe('CERTIFICATE_INVALID');
  });
});

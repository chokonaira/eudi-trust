import { beforeAll, describe, expect, it } from 'vitest';
import { TrustStore, stateAt } from '../src/store.js';
import { parseTrustedList } from '../src/trusted-list.js';
import { SERVICE_STATUS, SERVICE_TYPE } from '../src/constants.js';
import { GRANTED, NOW, WITHDRAWN, identity, listXml, type Identity } from './helpers.js';

const MAX = 1024 * 1024;
const DAY = 24 * 60 * 60 * 1000;

let root: Identity;
let intermediate: Identity;
let leaf: Identity;
let leafDirect: Identity;
let listedLeaf: Identity;
let notCa: Identity;
let leafUnderNotCa: Identity;
let impostor: Identity;
let leafFromImpostor: Identity;
let expiredLeaf: Identity;
let otherRoot: Identity;

beforeAll(async () => {
  root = await identity({ subject: 'CN=Root QC CA,O=Example Trust,C=DE', ca: true, kind: 'rsa' });
  intermediate = await identity({ subject: 'CN=Issuing CA,O=Example Trust,C=DE', ca: true, issuer: root });
  leaf = await identity({ subject: 'CN=Leaf,O=Shop,C=DE', issuer: intermediate });
  leafDirect = await identity({ subject: 'CN=Direct leaf,C=DE', issuer: root });
  listedLeaf = await identity({ subject: 'CN=Listed end entity,C=DE' });
  notCa = await identity({ subject: 'CN=Not a CA,C=DE', ca: false, issuer: root });
  leafUnderNotCa = await identity({ subject: 'CN=Under not CA,C=DE', issuer: notCa });
  // Same subject name as the listed root, but another key.
  impostor = await identity({ subject: 'CN=Root QC CA,O=Example Trust,C=DE', ca: true });
  leafFromImpostor = await identity({ subject: 'CN=Forged leaf,C=DE', issuer: impostor });
  expiredLeaf = await identity({
    subject: 'CN=Expired leaf,C=DE',
    issuer: intermediate,
    notBefore: new Date(NOW.getTime() - 400 * DAY),
    notAfter: new Date(NOW.getTime() - 10 * DAY),
  });
  otherRoot = await identity({ subject: 'CN=FR Root,C=FR', ca: true });
});

function store(extra: { withdrawnSince?: string } = {}) {
  const de = parseTrustedList(
    listXml({
      territory: 'DE',
      providers: [
        {
          name: 'Example Trust',
          services: [
            extra.withdrawnSince
              ? {
                  certs: [root.certB64],
                  status: WITHDRAWN,
                  since: extra.withdrawnSince,
                  history: [{ status: GRANTED, since: '2020-01-01T00:00:00Z' }],
                }
              : { certs: [root.certB64] },
            { certs: [listedLeaf.certB64], type: 'http://example.test/Svctype/EndEntity', name: 'Listed EE' },
          ],
        },
      ],
    }),
    MAX,
  );
  const fr = parseTrustedList(
    listXml({ territory: 'FR', providers: [{ name: 'FR Trust', services: [{ certs: [otherRoot.certB64] }] }] }),
    MAX,
  );
  return new TrustStore([de, fr]);
}

describe('TrustStore.verifyChain', () => {
  it('trusts leaf → intermediate → listed root', async () => {
    const result = await store().verifyChain([leaf.certPem, intermediate.certPem], { at: NOW });
    expect(result.trusted).toBe(true);
    if (!result.trusted) return;
    expect(result.anchor).toMatchObject({ territory: 'DE', providerName: 'Example Trust', serviceType: SERVICE_TYPE.caQc, status: GRANTED });
    expect(result.path).toHaveLength(3);
  });

  it('takes intermediates in any order and ignores extra certificates', async () => {
    const result = await store().verifyChain([leaf.certB64, otherRoot.certPem, intermediate.cert], { at: NOW });
    expect(result.trusted).toBe(true);
  });

  it('trusts a leaf signed directly by a listed CA', async () => {
    expect((await store().verifyChain([leafDirect.certPem], { at: NOW })).trusted).toBe(true);
  });

  it('trusts a certificate that is itself listed', async () => {
    const result = await store().verifyChain([listedLeaf.certPem], { at: NOW });
    expect(result.trusted && result.anchor.serviceName).toBe('Listed EE');
  });

  it('refuses a chain that does not reach a listed certificate', async () => {
    const result = await store().verifyChain([leaf.certPem], { at: NOW });
    expect(result).toMatchObject({ trusted: false, code: 'NO_PATH' });
  });

  it('refuses an intermediate that is not a CA', async () => {
    const result = await store().verifyChain([leafUnderNotCa.certPem, notCa.certPem], { at: NOW });
    expect(result).toMatchObject({ trusted: false, code: 'NO_PATH' });
  });

  it('refuses a certificate whose issuer has the listed name but another key', async () => {
    expect(await store().verifyChain([leafFromImpostor.certPem], { at: NOW })).toMatchObject({ trusted: false, code: 'NO_PATH' });
    expect(await store().verifyChain([leafFromImpostor.certPem, impostor.certPem], { at: NOW })).toMatchObject({
      trusted: false,
      code: 'NO_PATH',
    });
  });

  it('skips a look-alike intermediate and uses the one whose key verifies', async () => {
    const lookAlike = await identity({ subject: 'CN=Issuing CA,O=Example Trust,C=DE', ca: true, issuer: root });
    const result = await store().verifyChain([leaf.certPem, lookAlike.certPem, intermediate.certPem], { at: NOW });
    expect(result.trusted).toBe(true);
  });

  it('refuses a certificate outside its validity period', async () => {
    const result = await store().verifyChain([expiredLeaf.certPem, intermediate.certPem], { at: NOW });
    expect(result).toMatchObject({ trusted: false, code: 'CERT_NOT_VALID_AT_TIME' });
  });

  it('follows the service history: trusted while granted, not after withdrawal', async () => {
    const s = store({ withdrawnSince: '2026-06-01T00:00:00Z' });
    const before = await s.verifyChain([leaf.certPem, intermediate.certPem], { at: new Date('2026-03-01T00:00:00Z') });
    expect(before.trusted).toBe(true);
    const after = await s.verifyChain([leaf.certPem, intermediate.certPem], { at: NOW });
    expect(after).toMatchObject({ trusted: false, code: 'NO_PATH' });
    const withdrawnCounts = await s.verifyChain([leaf.certPem, intermediate.certPem], {
      at: NOW,
      statuses: [SERVICE_STATUS.granted, SERVICE_STATUS.withdrawn],
    });
    expect(withdrawnCounts.trusted).toBe(true);
  });

  it('applies the service type and territory filters', async () => {
    const s = store();
    expect((await s.verifyChain([leafDirect.certPem], { at: NOW, serviceTypes: [SERVICE_TYPE.caPkc] })).trusted).toBe(false);
    expect((await s.verifyChain([leafDirect.certPem], { at: NOW, territories: ['fr'] })).trusted).toBe(false);
    expect((await s.verifyChain([leafDirect.certPem], { at: NOW, territories: ['de'], serviceTypes: [SERVICE_TYPE.caQc] })).trusted).toBe(true);
  });

  it('reports when no listed service matches at all', async () => {
    const result = await new TrustStore([]).verifyChain([leaf.certPem], { at: NOW });
    expect(result).toMatchObject({ trusted: false, code: 'NO_CANDIDATES' });
  });

  it('limits the path length', async () => {
    const result = await store().verifyChain([leaf.certPem, intermediate.certPem], { at: NOW, maxDepth: 0 });
    expect(result).toMatchObject({ trusted: false, code: 'PATH_TOO_LONG' });
  });

  it('rejects an empty chain, unreadable certificates and an invalid date', async () => {
    expect(await store().verifyChain([])).toMatchObject({ trusted: false, code: 'CHAIN_EMPTY' });
    await expect(store().verifyChain(['not a certificate'])).rejects.toMatchObject({ code: 'CERTIFICATE_INVALID' });
    await expect(store().verifyChain([leaf.certPem], { at: new Date('nonsense') })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
  });
});

describe('stateAt and services', () => {
  it('picks the newest state that had started by the given time', () => {
    const [service] = store({ withdrawnSince: '2026-06-01T00:00:00Z' }).allServices();
    expect(stateAt(service!, new Date('2019-01-01T00:00:00Z'))).toBeUndefined();
    expect(stateAt(service!, new Date('2021-01-01T00:00:00Z'))?.status).toBe(GRANTED);
    expect(stateAt(service!, NOW)?.status).toBe(WITHDRAWN);
  });

  it('lists granted services by default', () => {
    const s = store({ withdrawnSince: '2026-06-01T00:00:00Z' });
    expect(s.services({ at: NOW }).map(({ service }) => service.providerName).sort()).toEqual(['Example Trust', 'FR Trust']);
  });
});

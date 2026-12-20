import { createHash, X509Certificate } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadEuTrustedLists, OFFICIAL_JOURNAL } from '../src/official-journal.js';
import { EU_LOTL_URL } from '../src/constants.js';
import { TrustError } from '../src/errors.js';
import { NOW, fakeFetch, identity, listXml, sign, type Identity } from './helpers.js';

const LOTL_TYPE = 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists';
const DE = 'https://tl.example.test/de.xml';

let pinnedSigner: Identity;
let forger: Identity;
let deSigner: Identity;
let ca: Identity;

const fingerprint = (who: Identity) => createHash('sha256').update(new X509Certificate(who.certPem).raw).digest('hex');

beforeAll(async () => {
  pinnedSigner = await identity({ subject: 'CN=EU LOTL signer', kind: 'rsa' });
  forger = await identity({ subject: 'CN=EU LOTL signer', kind: 'rsa' });
  deSigner = await identity({ subject: 'CN=DE signer' });
  ca = await identity({ subject: 'CN=DE QC CA', ca: true });
});

/** A LOTL signed by `signer` that names `named` as the certificates allowed to sign it. */
function lotl(signer: Identity, named: Identity[]) {
  return sign(
    listXml({
      territory: 'EU',
      type: LOTL_TYPE,
      pointers: [
        { location: EU_LOTL_URL, territory: 'EU', type: LOTL_TYPE, signers: named.map((n) => n.certB64) },
        { location: DE, territory: 'DE', signers: [deSigner.certB64] },
      ],
    }),
    signer,
  );
}

const de = () => sign(listXml({ territory: 'DE', providers: [{ name: 'DE Trust', services: [{ certs: [ca.certB64] }] }] }), deSigner);

describe('OFFICIAL_JOURNAL', () => {
  it('holds six well-formed SHA-256 fingerprints and cannot be changed', () => {
    expect(OFFICIAL_JOURNAL.reference).toBe('C/2026/1944');
    expect(OFFICIAL_JOURNAL.fingerprints).toHaveLength(6);
    for (const f of OFFICIAL_JOURNAL.fingerprints) expect(f).toMatch(/^[0-9a-f]{64}$/);
    expect(Object.isFrozen(OFFICIAL_JOURNAL)).toBe(true);
    expect(Object.isFrozen(OFFICIAL_JOURNAL.fingerprints)).toBe(true);
  });
});

describe('loadEuTrustedLists', () => {
  it('loads the lists when a certificate the LOTL names is in the notice, fetching the LOTL once', async () => {
    const calls: string[] = [];
    const notice = { reference: 'TEST/1', url: 'https://example.test/notice', fingerprints: [fingerprint(pinnedSigner).toUpperCase()] };
    const { store, trustRoot } = await loadEuTrustedLists({
      officialJournal: notice,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(pinnedSigner, [pinnedSigner]), [DE]: de() }, calls),
      now: NOW,
    });
    expect(trustRoot).toEqual({ reference: 'TEST/1', url: 'https://example.test/notice', signers: 1 });
    expect(store.lists.map((l) => l.territory)).toEqual(['DE']);
    expect(calls.filter((c) => c === EU_LOTL_URL)).toHaveLength(1);
  });

  it('refuses a LOTL that names only certificates outside the notice', async () => {
    const notice = { reference: 'TEST/1', url: 'https://example.test/notice', fingerprints: [fingerprint(pinnedSigner)] };
    const attempt = loadEuTrustedLists({
      officialJournal: notice,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(forger, [forger]), [DE]: de() }),
      now: NOW,
    });
    await expect(attempt).rejects.toMatchObject({ code: 'SIGNATURE_UNTRUSTED' });
  });

  it('refuses a forged LOTL that names the pinned certificate but is signed by someone else', async () => {
    const notice = { reference: 'TEST/1', url: 'https://example.test/notice', fingerprints: [fingerprint(pinnedSigner)] };
    const attempt = loadEuTrustedLists({
      officialJournal: notice,
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(forger, [pinnedSigner, forger]), [DE]: de() }),
      now: NOW,
    });
    await expect(attempt).rejects.toBeInstanceOf(TrustError);
    await expect(attempt).rejects.toMatchObject({ code: 'SIGNATURE_UNTRUSTED' });
  });

  it('verifies the EU LOTL even if a JavaScript caller passes lotlUrl', async () => {
    const calls: string[] = [];
    const notice = { reference: 'TEST/1', url: 'https://example.test/notice', fingerprints: [fingerprint(pinnedSigner)] };
    const options = {
      officialJournal: notice,
      lotlUrl: 'https://evil.example.test/lotl.xml',
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(pinnedSigner, [pinnedSigner]), [DE]: de() }, calls),
      now: NOW,
    } as Parameters<typeof loadEuTrustedLists>[0];
    const { store } = await loadEuTrustedLists(options);
    expect(store.lotl?.territory).toBe('EU');
    expect(calls).not.toContain('https://evil.example.test/lotl.xml');
  });

  it('rejects a notice without valid fingerprints', async () => {
    for (const fingerprints of [[], ['abc'], [42]]) {
      await expect(
        loadEuTrustedLists({ officialJournal: { reference: 'X', url: 'https://x.test', fingerprints: fingerprints as string[] }, fetch: fakeFetch({}) }),
      ).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    }
  });

  it('checks maxBytes and timeoutMs before fetching anything', async () => {
    const calls: string[] = [];
    await expect(loadEuTrustedLists({ maxBytes: -1, fetch: fakeFetch({}, calls) })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    await expect(loadEuTrustedLists({ timeoutMs: 0, fetch: fakeFetch({}, calls) })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    expect(calls).toEqual([]);
  });
});

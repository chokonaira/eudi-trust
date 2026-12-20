import { describe, expect, it } from 'vitest';
import {
  EU_LOTL_URL,
  LIST_TYPE,
  SERVICE_TYPE,
  fetchText,
  loadEuTrustedLists,
  loadTrustedLists,
  OFFICIAL_JOURNAL,
  parseTrustedList,
  verifyTrustedList,
} from '../../src/index.js';

/*
 * Compatibility check against the real EU lists. It does NOT bootstrap trust: it takes the LOTL
 * signer certificates from the LOTL's own pointer to itself, only to check that this library can
 * read and verify everything the EU publishes. Production code takes them from the Official Journal.
 *
 * It fails when a list that could be downloaded cannot be read or verified, when more than a
 * few national servers cannot be reached, or when the chain checker cannot confirm the CA
 * certificates the lists themselves publish.
 */
describe('live EU trusted lists', () => {
  it('reads and verifies the LOTL and the national lists it points to', async () => {
    const raw = await fetchText(EU_LOTL_URL, fetch, 60_000, 32 * 1024 * 1024);
    const unverified = parseTrustedList(raw, 32 * 1024 * 1024);
    const self = unverified.pointers.find((p) => p.type === LIST_TYPE.euListOfTheLists);
    expect(self?.signers.length ?? 0).toBeGreaterThan(0);

    const lotl = verifyTrustedList(raw, self!.signers);
    expect(lotl.territory).toBe('EU');

    const started = Date.now();
    const store = await loadTrustedLists({ lotlSigners: self!.signers, timeoutMs: 60_000 });
    const loaded = store.lists.map((l) => l.territory).sort();
    console.log(`Loaded ${loaded.length} national lists in ${Date.now() - started} ms: ${loaded.join(' ')}`);
    for (const failure of store.failures) console.log(`Failed ${failure.territory}: ${failure.code} ${failure.message}`);
    for (const list of store.lists) {
      if (list.warnings.length > 0) console.log(`Warnings ${list.territory}: ${list.warnings.length} (${list.warnings[0]})`);
    }
    console.log(`Services: ${store.allServices().length}`);

    // A server that does not answer is not this library's fault; anything else is.
    const unexpected = store.failures.filter((f) => f.code !== 'FETCH_FAILED');
    expect(unexpected).toEqual([]);
    expect(store.failures.length).toBeLessThanOrEqual(8);
    expect(loaded.length).toBeGreaterThanOrEqual(23);
    expect(store.services().length).toBeGreaterThan(100);

    // Every CA/QC certificate that is valid today and listed for a granted service must be
    // confirmed by the chain checker, which exercises it on real certificates.
    const now = new Date();
    let checked = 0;
    const refused: string[] = [];
    const chainStarted = Date.now();
    for (const { service, state } of store.services({ serviceTypes: [SERVICE_TYPE.caQc] })) {
      for (const certificate of state.certificates) {
        if (new Date(certificate.validFrom) > now || new Date(certificate.validTo) < now) continue;
        checked++;
        const result = await store.verifyChain([certificate], { serviceTypes: [SERVICE_TYPE.caQc] });
        if (!result.trusted) refused.push(`${service.territory} ${certificate.subject.split('\n').join(', ')}: ${result.code} ${result.reason}`);
      }
    }
    console.log(`Chain checks: ${checked} listed CA/QC certificates in ${Date.now() - chainStarted} ms, ${refused.length} refused`);
    for (const line of refused.slice(0, 20)) console.log(`Refused ${line}`);
    expect(checked).toBeGreaterThan(100);
    expect(refused).toEqual([]);
  });

  it('loads with the trust root from the Official Journal notice this version pins', async () => {
    // Fails when the Commission has moved to signing certificates that are not in the notice
    // eudi-trust pins: then OFFICIAL_JOURNAL needs the new notice.
    const { store, trustRoot } = await loadEuTrustedLists({ timeoutMs: 60_000, concurrency: 12 });
    console.log(`Official Journal ${trustRoot.reference}: ${trustRoot.signers} of ${OFFICIAL_JOURNAL.fingerprints.length} pinned certificates sign the LOTL`);
    expect(trustRoot.signers).toBeGreaterThan(0);
    expect(store.lists.length).toBeGreaterThanOrEqual(23);
  });
});

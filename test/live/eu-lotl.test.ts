import { describe, expect, it } from 'vitest';
import { EU_LOTL_URL, LIST_TYPE, fetchText, loadTrustedLists, parseTrustedList, verifyTrustedList } from '../../src/index.js';

/*
 * Compatibility check against the real EU lists. It does NOT bootstrap trust: it takes the LOTL
 * signer certificates from the LOTL's own pointer to itself, only to check that this library can
 * read and verify everything the EU publishes. Production code takes them from the Official Journal.
 */
describe('live EU trusted lists', () => {
  it('reads and verifies the LOTL and the national lists it points to', async () => {
    const raw = await fetchText(EU_LOTL_URL, fetch, 60_000, 32 * 1024 * 1024);
    const unverified = parseTrustedList(raw, 32 * 1024 * 1024);
    const self = unverified.pointers.find((p) => p.type === LIST_TYPE.euListOfTheLists);
    expect(self?.signers.length ?? 0).toBeGreaterThan(0);

    const lotl = verifyTrustedList(raw, self!.signers);
    expect(lotl.territory).toBe('EU');

    const store = await loadTrustedLists({ lotlSigners: self!.signers, timeoutMs: 60_000 });
    const loaded = store.lists.map((l) => l.territory).sort();
    console.log(`Loaded ${loaded.length} national lists: ${loaded.join(' ')}`);
    for (const failure of store.failures) console.log(`Failed ${failure.territory}: ${failure.code} ${failure.message}`);
    console.log(`Services: ${store.allServices().length}`);

    expect(loaded.length).toBeGreaterThanOrEqual(25);
    expect(store.services().length).toBeGreaterThan(100);
  });
});

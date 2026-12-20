import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LIST_TYPE, SERVICE_STATUS, SERVICE_TYPE, TrustStore, parseCertificate, type TrustedList } from 'eudi-trust';
import type { Loaded } from './trust';

/**
 * Offline development only: when PLAYGROUND_FIXTURE_DIR is set, the playground uses demo lists
 * built from DE.pem, FR.pem and IT.pem in that folder instead of the live EU lists, so the page
 * can be worked on without network access. Chains are still checked by the real eudi-trust code.
 * Never set in production.
 */
const TERRITORIES = ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR', 'HR', 'HU', 'IE', 'IS', 'IT', 'LI', 'LT', 'LU', 'LV', 'MT', 'NL', 'NO', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK'];
const UNREACHABLE = new Set(['BG', 'CY']);

export function fixtureStore(dir: string): Loaded {
  const now = new Date();
  const next = new Date(now.getTime() + 180 * 24 * 3600 * 1000);
  const issued = new Date(now.getTime() - 20 * 24 * 3600 * 1000);
  const lists: TrustedList[] = TERRITORIES.filter((t) => !UNREACHABLE.has(t)).map((territory, i) => {
    let certificates: ReturnType<typeof parseCertificate>[] = [];
    try {
      certificates = [parseCertificate(readFileSync(join(dir, `${territory}.pem`), 'utf8'))];
    } catch {
      certificates = [];
    }
    const providerName = certificates[0]?.subject.split('\n').find((p) => p.startsWith('O='))?.slice(2) ?? `${territory} Demo Trust Services`;
    const service = {
      type: SERVICE_TYPE.caQc,
      name: `${providerName} Qualified Root CA`,
      status: SERVICE_STATUS.granted,
      since: new Date('2024-01-01T00:00:00Z'),
      certificates,
      additionalInformation: [],
      providerName,
      territory,
      history: [],
    };
    return {
      territory,
      type: LIST_TYPE.euGeneric,
      sequenceNumber: 40 + i,
      issued,
      nextUpdate: next,
      operatorName: `${territory} supervisory body (demo)`,
      pointers: [],
      providers: certificates.length ? [{ name: providerName, tradeNames: [], services: [service] }] : [],
      warnings: [],
      digest: '',
    };
  });
  const lotl: TrustedList = {
    territory: 'EU',
    type: LIST_TYPE.euListOfTheLists,
    sequenceNumber: 399,
    issued,
    nextUpdate: next,
    operatorName: 'European Commission',
    pointers: TERRITORIES.map((territory) => ({ location: `https://example.invalid/${territory}.xml`, territory, type: LIST_TYPE.euGeneric, signers: [] })),
    providers: [],
    warnings: [],
    digest: '',
  };
  const failures = [...UNREACHABLE].map((territory) => ({
    territory,
    location: `https://example.invalid/${territory}.xml`,
    code: 'FETCH_FAILED' as const,
    message: 'The server did not answer within 20 seconds.',
  }));
  return {
    store: new TrustStore(lists, { lotl, failures }),
    loadedAt: now,
    loadMs: 0,
    trustRoot: { reference: 'C/2026/1944', url: 'https://eur-lex.europa.eu/eli/C/2026/1944/oj/eng', signers: 6 },
  };
}

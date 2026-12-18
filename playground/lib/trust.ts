import { createHash } from 'node:crypto';
import {
  EU_LOTL_URL,
  LIST_TYPE,
  SERVICE_STATUS,
  SERVICE_TYPE,
  fetchText,
  loadTrustedLists,
  parseTrustedList,
  type FetchLike,
  type TrustStore,
  type X509Certificate,
} from 'eudi-trust';

/**
 * Where trust starts. The Commission publishes the certificates allowed to sign the EU List of
 * Trusted Lists (LOTL) in the Official Journal. These are the SHA-256 fingerprints of the six
 * certificates in notice C/2026/1944, checked by hand against the notice. The LOTL names its own
 * signers too, but a forged LOTL would name its forger, so only certificates whose fingerprint
 * appears here are passed to eudi-trust as LOTL signers.
 */
export const OFFICIAL_JOURNAL = {
  reference: 'C/2026/1944',
  url: 'https://eur-lex.europa.eu/eli/C/2026/1944/oj/eng',
  fingerprints: [
    'c0641c4f7d56c431b1c924742db7fce9c1eef7d7fd212113a2768486b3abcdc5',
    'e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1',
    'df7e29360c34b2b8d6d5f40325c1d4d12c9922cecd33b7407674a74b2b3ca1e5',
    'b63d416744e7098bf9ec2caa596a93bc2468e37f8284ba65ecc061711bcbaa18',
    '236103f03a8031ae8f47f9059bf8de38564cdbfebedde4a597d50f8980aa653b',
    'd2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474',
  ],
} as const;

const MAX_LIST_BYTES = 32 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 20_000;
/** Reload after this long, even if every list is still current. */
const REFRESH_AFTER_MS = 3 * 60 * 60 * 1000;

export interface Loaded {
  store: TrustStore;
  loadedAt: Date;
  loadMs: number;
  signers: number;
}

let current: Loaded | undefined;
let loading: Promise<Loaded> | undefined;

export function sha256(certificate: X509Certificate): string {
  return createHash('sha256').update(certificate.raw).digest('hex');
}

/**
 * Fetch the LOTL once, keep only the signers the Official Journal names, then let eudi-trust
 * verify the LOTL and every national list. The LOTL text is served from memory to the loader so
 * it is downloaded once.
 */
async function load(previous: TrustStore | undefined): Promise<Loaded> {
  const started = Date.now();
  const lotlXml = await fetchText(EU_LOTL_URL, fetch, FETCH_TIMEOUT_MS, MAX_LIST_BYTES);
  const unverified = parseTrustedList(lotlXml, MAX_LIST_BYTES);
  const named = unverified.pointers.find((p) => p.type === LIST_TYPE.euListOfTheLists)?.signers ?? [];
  const official = new Set<string>(OFFICIAL_JOURNAL.fingerprints);
  const signers = named.filter((certificate) => official.has(sha256(certificate)));
  if (signers.length === 0) {
    throw new Error('None of the LOTL signers matches the Official Journal notice; refusing to load.');
  }

  const cachedFetch: FetchLike = async (url, init) =>
    url === EU_LOTL_URL ? new Response(lotlXml, { status: 200 }) : fetch(url, init);

  const store = await loadTrustedLists({
    lotlSigners: signers,
    fetch: cachedFetch,
    timeoutMs: FETCH_TIMEOUT_MS,
    concurrency: 12,
    previous,
  });
  return { store, loadedAt: new Date(), loadMs: Date.now() - started, signers: signers.length };
}

function stale(loaded: Loaded, now: Date): boolean {
  if (now.getTime() - loaded.loadedAt.getTime() > REFRESH_AFTER_MS) return true;
  const next = loaded.store.nextUpdate;
  return next !== null && next.getTime() <= now.getTime();
}

function startLoad(): Promise<Loaded> {
  loading ??= load(current?.store)
    .then((loaded) => {
      current = loaded;
      return loaded;
    })
    .finally(() => {
      loading = undefined;
    });
  return loading;
}

/**
 * The current store. The first call waits for the lists; later calls get the cached store at once
 * and, when it is stale, start a reload in the background (pass the promise to `after()`).
 */
export async function getStore(): Promise<{ loaded: Loaded; refresh?: Promise<unknown> }> {
  const fixtureDir = process.env.PLAYGROUND_FIXTURE_DIR;
  if (fixtureDir) {
    current ??= (await import('./fixture')).fixtureStore(fixtureDir);
    return { loaded: current };
  }
  if (!current) return { loaded: await startLoad() };
  if (stale(current, new Date())) {
    const refresh = startLoad().catch(() => undefined);
    return { loaded: current, refresh };
  }
  return { loaded: current };
}

export const SERVICE_TYPES = {
  caQc: SERVICE_TYPE.caQc,
  caPkc: SERVICE_TYPE.caPkc,
  tsaQtst: SERVICE_TYPE.tsaQtst,
} as const;
export type ServiceTypeKey = keyof typeof SERVICE_TYPES | 'any';

/** Real listed CA certificates to try, one per country, valid today and under a granted service. */
export function samples(store: TrustStore, now: Date): Array<{ territory: string; provider: string; pem: string }> {
  const wanted = ['DE', 'IT', 'ES', 'AT', 'NL', 'FR'];
  const picked = new Map<string, { territory: string; provider: string; pem: string }>();
  for (const { service, state } of store.services({ serviceTypes: [SERVICE_TYPE.caQc], statuses: [SERVICE_STATUS.granted], at: now })) {
    if (!wanted.includes(service.territory) || picked.has(service.territory)) continue;
    const certificate = state.certificates.find(
      (c) => new Date(c.validFrom) <= now && new Date(c.validTo) > now,
    );
    if (!certificate) continue;
    picked.set(service.territory, { territory: service.territory, provider: service.providerName, pem: certificate.toString() });
  }
  return wanted.flatMap((t) => (picked.has(t) ? [picked.get(t)!] : [])).slice(0, 2);
}

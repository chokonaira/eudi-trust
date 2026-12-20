import { createHash } from 'node:crypto';
import { OFFICIAL_JOURNAL, SERVICE_STATUS, SERVICE_TYPE, type TrustStore, type X509Certificate } from 'eudi-trust';
import { createListLoader } from 'eudi-trust-mcp';

/**
 * Where trust starts: eudi-trust pins the certificates allowed to sign the EU List of Trusted Lists
 * to the ones in the Official Journal notice (OFFICIAL_JOURNAL), and only trusts a LOTL signed by
 * one of them.
 */
export { OFFICIAL_JOURNAL };

export interface Loaded {
  store: TrustStore;
  loadedAt: Date;
  loadMs: number;
  trustRoot: { reference: string; url: string; signers: number };
  /** The last reload that failed after these lists were loaded, if any. */
  refreshError?: { at: Date; message: string };
}

/**
 * The same loader the MCP server uses: it loads the lists once, keeps a country's current list when
 * its reload fails, reloads in the background when the lists are due, and backs off after failures.
 */
const loader = createListLoader();

export function sha256(certificate: X509Certificate): string {
  return createHash('sha256').update(certificate.raw).digest('hex');
}

let fixture: Loaded | undefined;

/**
 * The current store. The first call waits for the lists; later calls get the cached store at once.
 * When a reload is running, `refresh` is its promise: pass it to `after()` so the function keeps
 * running until it ends.
 */
export async function getStore(): Promise<{ loaded: Loaded; refresh?: Promise<unknown> }> {
  const fixtureDir = process.env.PLAYGROUND_FIXTURE_DIR;
  if (fixtureDir) {
    fixture ??= (await import('./fixture')).fixtureStore(fixtureDir);
    return { loaded: fixture };
  }
  const lists = await loader.get();
  const refresh = loader.pending()?.catch(() => undefined);
  return { loaded: { ...lists, loadMs: lists.loadMs ?? 0 }, ...(refresh ? { refresh } : {}) };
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

import { loadEuTrustedLists, type EuLoadOptions, type TrustStore } from 'eudi-trust';

/** The EU trusted lists as loaded, with where their trust starts. */
export interface LoadedLists {
  store: TrustStore;
  loadedAt: Date;
  trustRoot: { reference: string; url: string; signers: number };
}

/** Gives the current lists. Hosts that already keep a store (such as a web app) pass their own. */
export type GetLists = () => Promise<LoadedLists>;

export interface ListLoaderOptions extends Omit<EuLoadOptions, 'previous'> {
  /** Reload after this long even if every list is still current. Default 3 hours. */
  refreshAfterMs?: number;
}

const THREE_HOURS = 3 * 60 * 60 * 1000;

/**
 * Loads the EU trusted lists once, with the trust root from the Official Journal, and keeps them in
 * memory. The first call waits for the lists. Later calls answer from memory at once and, when the
 * lists are due for an update, reload them in the background. A failed reload keeps the old lists
 * until they expire.
 */
export function createListLoader(options: ListLoaderOptions = {}): { get: GetLists; warm: () => void } {
  const { refreshAfterMs = THREE_HOURS, ...loadOptions } = options;
  let current: LoadedLists | undefined;
  let loading: Promise<LoadedLists> | undefined;

  const start = (): Promise<LoadedLists> => {
    loading ??= loadEuTrustedLists({ timeoutMs: 20_000, concurrency: 12, ...loadOptions, previous: current?.store })
      .then(({ store, trustRoot }) => (current = { store, trustRoot, loadedAt: new Date() }))
      .finally(() => {
        loading = undefined;
      });
    return loading;
  };

  const stale = (lists: LoadedLists, now: number): boolean => {
    if (now - lists.loadedAt.getTime() > refreshAfterMs) return true;
    const next = lists.store.nextUpdate;
    return next !== null && next.getTime() <= now;
  };

  const get: GetLists = async () => {
    if (!current) return start();
    if (stale(current, Date.now())) start().catch(() => undefined);
    return current;
  };

  return { get, warm: () => void start().catch(() => undefined) };
}

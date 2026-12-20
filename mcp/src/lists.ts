import { loadEuTrustedLists, type EuLoadOptions, type TrustStore } from 'eudi-trust';

/** The EU trusted lists as loaded, with where their trust starts. */
export interface LoadedLists {
  store: TrustStore;
  /** When these lists were loaded and verified. */
  loadedAt: Date;
  trustRoot: { reference: string; url: string; signers: number };
  /** How long that load took, in milliseconds, when known. */
  loadMs?: number;
  /** The last reload that failed after these lists were loaded, if any. */
  refreshError?: { at: Date; message: string };
}

/** Gives the current lists. Hosts that already keep a store (such as a web app) pass their own. */
export type GetLists = () => Promise<LoadedLists>;

export interface ListLoaderOptions extends Omit<EuLoadOptions, 'previous'> {
  /** Reload after this long even if every list is still current. Default 3 hours. */
  refreshAfterMs?: number;
  /** Wait at least this long after a failed load before trying again; doubles up to 30 minutes. Default 1 minute. */
  retryAfterMs?: number;
  /** For tests: the loader to call. Default `loadEuTrustedLists`. */
  load?: typeof loadEuTrustedLists;
  /** For tests: the clock. */
  clock?: () => number;
}

export interface ListLoader {
  /** The current lists: waits for the first load, then answers from memory and reloads in the background when due. */
  get: GetLists;
  /** Start loading now, without waiting. */
  warm: () => void;
  /** The reload in progress, if any, so a serverless host can keep running until it ends. */
  pending: () => Promise<unknown> | undefined;
}

const THREE_HOURS = 3 * 60 * 60 * 1000;
const MAX_RETRY = 30 * 60 * 1000;

const reason = (error: unknown) => (error instanceof Error ? error.message : String(error)).slice(0, 300);

/**
 * Loads the EU trusted lists with the trust root from the Official Journal and keeps them in memory.
 * The first call waits for the lists. Later calls answer from memory at once and reload in the
 * background when the lists are due for an update. A country whose list fails to reload keeps its
 * previous list while that list is still current (eudi-trust's `previous` option). After a failed
 * load, it waits before trying again, starting at one minute and doubling up to 30 minutes, and the
 * failure is reported in `refreshError` until a reload succeeds.
 */
export function createListLoader(options: ListLoaderOptions = {}): ListLoader {
  const { refreshAfterMs = THREE_HOURS, retryAfterMs = 60_000, load = loadEuTrustedLists, clock: now = Date.now, ...loadOptions } = options;
  let current: LoadedLists | undefined;
  let loading: Promise<LoadedLists> | undefined;
  let failures = 0;
  let retryAt = 0;
  let lastError: Error | undefined;

  const start = (): Promise<LoadedLists> => {
    loading ??= (async () => {
      const started = now();
      try {
        const { store, trustRoot } = await load({ timeoutMs: 20_000, concurrency: 12, ...loadOptions, previous: current?.store });
        failures = 0;
        retryAt = 0;
        lastError = undefined;
        current = { store, trustRoot, loadedAt: new Date(now()), loadMs: now() - started };
        return current;
      } catch (error) {
        failures++;
        retryAt = now() + Math.min(retryAfterMs * 2 ** (failures - 1), MAX_RETRY);
        lastError = error instanceof Error ? error : new Error(String(error));
        if (current) current = { ...current, refreshError: { at: new Date(now()), message: reason(error) } };
        throw lastError;
      } finally {
        loading = undefined;
      }
    })();
    return loading;
  };

  const due = (lists: LoadedLists, at: number): boolean => {
    if (at - lists.loadedAt.getTime() > refreshAfterMs) return true;
    const next = lists.store.nextUpdate;
    return next !== null && next.getTime() <= at;
  };

  const get: GetLists = async () => {
    const at = now();
    if (!current) {
      if (loading) return loading;
      // Do not hammer the EU servers while they are failing: repeat the last error until the wait is over.
      if (lastError && at < retryAt) throw lastError;
      return start();
    }
    if (due(current, at) && !loading && at >= retryAt) start().catch(() => undefined);
    return current;
  };

  return {
    get,
    warm: () => void (current || loading ? undefined : start().catch(() => undefined)),
    pending: () => loading,
  };
}

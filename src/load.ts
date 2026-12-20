import { DEFAULTS, EU_LOTL_URL, LIST_TYPE } from './constants.js';
import { TrustError, type TrustErrorCode } from './errors.js';
import { parseCertificate, type CertificateInput } from './certificates.js';
import { verifyEnvelopedSignature } from './signature.js';
import { isXmlPointer, parseTrustedList, type TrustedList, type TrustedListPointer } from './trusted-list.js';
import { TrustStore, type ListMark } from './store.js';

export interface VerifyListOptions {
  /** Largest document accepted, in bytes. Default 32 MiB. */
  maxBytes?: number;
  /** Accept SHA-1 signatures and digests. Default false. */
  allowSha1?: boolean;
  /** The time used to decide whether the list is out of date. Default now. */
  now?: Date;
  /** Accept a list whose NextUpdate has passed. Default false. */
  acceptExpired?: boolean;
}

/**
 * Verify a trusted list's signature against the certificates allowed to sign it,
 * then read it. Throws a `TrustError` when anything is wrong.
 */
export function verifyTrustedList(
  xml: string,
  signers: readonly CertificateInput[],
  options: VerifyListOptions = {},
): TrustedList {
  const maxBytes = positiveInteger(options.maxBytes, DEFAULTS.maxBytes, 'maxBytes', MAX_BYTES_LIMIT);
  if (!Array.isArray(signers)) throw new TrustError('OPTIONS_INVALID', 'signers must be an array of certificates.');
  const now = options.now ?? new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TrustError('OPTIONS_INVALID', 'options.now must be a valid Date.');
  const certificates = signers.map(parseCertificate);
  const signed = verifyEnvelopedSignature(xml, certificates, { maxBytes, allowSha1: options.allowSha1 ?? false });
  const list = parseTrustedList(signed, maxBytes);
  if (!options.acceptExpired && list.nextUpdate && list.nextUpdate.getTime() < now.getTime()) {
    throw new TrustError(
      'LIST_EXPIRED',
      `The trusted list for ${list.territory} was due to be replaced on ${list.nextUpdate.toISOString()}.`,
    );
  }
  return list;
}

export type FetchLike = (url: string, init?: { signal?: AbortSignal; redirect?: 'manual' }) => Promise<Response>;

export interface LoadOptions extends VerifyListOptions {
  /**
   * The certificates allowed to sign the EU List of Trusted Lists. Required: take them
   * from the European Commission's announcement in the Official Journal of the EU,
   * never from the list itself.
   */
  lotlSigners: readonly CertificateInput[];
  /** Where to fetch the list of lists. Default: the EU LOTL. */
  lotlUrl?: string;
  /** Load only these territories (such as `['DE', 'FR']`). Default: all. */
  territories?: readonly string[];
  /** The fetch function to use. Default: the global `fetch`. */
  fetch?: FetchLike;
  /** Per-request timeout in milliseconds. Default 30 s. */
  timeoutMs?: number;
  /** How many national lists to fetch at once. Default 6. */
  concurrency?: number;
  /**
   * The store from your previous load. A list older than the one it holds for the same
   * territory (a lower sequence number) is refused as `LIST_ROLLBACK` and the newer one is
   * kept, so an attacker who replays an old, validly signed list cannot hide a withdrawal.
   * When a country's list cannot be loaded this time for any other reason (its server is down,
   * say), the list from the previous load is kept while it is still current, and the failure
   * is still reported, with `kept: true`.
   */
  previous?: TrustStore;
}

/** A national list that could not be loaded. The rest still load. */
export interface ListFailure {
  territory: string;
  location: string;
  code: TrustErrorCode;
  message: string;
  /** True when the list from the previous load was kept instead, because it is still current. */
  kept?: boolean;
}

const MAX_REDIRECTS = 5;

function httpUrl(url: string, base?: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(url, base);
  } catch {
    throw new TrustError('FETCH_FAILED', `Not a valid URL: "${url}".`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new TrustError('FETCH_FAILED', `Only http and https are fetched, not "${parsed.protocol}".`);
  }
  return parsed;
}

/**
 * Fetch text with a timeout and a hard size limit. Only http and https, also for every
 * redirect, and at most five redirects. Bodies with a UTF-16 byte order mark are decoded as
 * UTF-16; everything else as UTF-8, the encoding ETSI TS 119 612 lists use.
 */
export async function fetchText(url: string, fetchFn: FetchLike, timeoutMs: number, maxBytes: number): Promise<string> {
  let target = httpUrl(url);
  const signal = AbortSignal.timeout(timeoutMs);
  let response: Response;
  for (let redirects = 0; ; redirects++) {
    try {
      response = await fetchFn(target.toString(), { signal, redirect: 'manual' });
    } catch (error) {
      throw new TrustError('FETCH_FAILED', `Could not fetch ${url}: ${describeFetchError(error, timeoutMs)}.`, { cause: error });
    }
    const location = response.headers.get('location');
    if (response.status < 300 || response.status >= 400 || !location) break;
    await response.body?.cancel().catch(() => undefined);
    if (redirects >= MAX_REDIRECTS) throw new TrustError('FETCH_FAILED', `Fetching ${url} was redirected too many times.`);
    target = httpUrl(location, target.toString());
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new TrustError('FETCH_FAILED', `Fetching ${url} returned HTTP ${response.status}.`);
  }
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new TrustError('XML_TOO_LARGE', `${url} is larger than the limit of ${maxBytes} bytes.`);
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new TrustError('XML_TOO_LARGE', `${url} is larger than the limit of ${maxBytes} bytes.`);
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof TrustError) throw error;
    throw new TrustError('FETCH_FAILED', `Reading ${url} failed: ${describeFetchError(error, timeoutMs)}.`, { cause: error });
  }
  const body = Buffer.concat(chunks);
  const utf16 = body[0] === 0xff && body[1] === 0xfe ? 'utf-16le' : body[0] === 0xfe && body[1] === 0xff ? 'utf-16be' : undefined;
  return new TextDecoder(utf16 ?? 'utf-8', { fatal: false }).decode(body);
}

/** A short, readable reason for a failed request, such as a timeout or a refused connection. */
function describeFetchError(error: unknown, timeoutMs: number): string {
  if (error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
    return `no response within ${timeoutMs} ms`;
  }
  const cause = error instanceof Error ? (error.cause as { code?: unknown; message?: unknown } | undefined) : undefined;
  if (cause && typeof cause.code === 'string') return cause.code;
  if (cause && typeof cause.message === 'string' && cause.message) return cause.message;
  if (error instanceof Error && error.message) return error.message;
  return 'unknown network error';
}

export const MAX_BYTES_LIMIT = 1024 * 1024 * 1024;
export const MAX_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_CONCURRENCY = 64;

/** @internal */
export function positiveInteger(value: number | undefined, fallback: number, name: string, max: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value <= 0 || value > max) {
    throw new TrustError('OPTIONS_INVALID', `options.${name} must be a whole number from 1 to ${max}.`);
  }
  return value;
}

/** Why a list is older than, or conflicts with, the newest one seen for its territory; undefined when it is fine. */
function rollback(list: TrustedList, marks: ReadonlyMap<string, ListMark>): string | undefined {
  const mark = marks.get(list.territory.toUpperCase());
  if (!mark) return undefined;
  if (list.sequenceNumber < mark.sequenceNumber) {
    return `has sequence number ${list.sequenceNumber}, older than the ${mark.sequenceNumber} seen before.`;
  }
  if (list.sequenceNumber === mark.sequenceNumber && list.digest !== mark.digest) {
    return `has sequence number ${list.sequenceNumber} like the one seen before, but different content.`;
  }
  return undefined;
}

async function inBatches<T, R>(items: readonly T[], size: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(size, items.length)) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await run(items[index]!);
    }
  });
  await Promise.all(workers);
  return results;
}

function isSelfPointer(pointer: TrustedListPointer, lotl: TrustedList): boolean {
  return pointer.type === LIST_TYPE.euListOfTheLists || (pointer.territory !== undefined && pointer.territory === lotl.territory);
}

/**
 * Load the EU List of Trusted Lists and every national list it points to, verifying
 * each signature along the chain: the LOTL against `lotlSigners`, each national list
 * against the signer certificates the LOTL gives for it.
 *
 * Fails as a whole only when the LOTL itself cannot be loaded. A national list that
 * fails is reported in `store.failures` and left out.
 */
export async function loadTrustedLists(options: LoadOptions): Promise<TrustStore> {
  if (!options || !Array.isArray(options.lotlSigners) || options.lotlSigners.length === 0) {
    throw new TrustError(
      'OPTIONS_INVALID',
      'lotlSigners is required: the LOTL signing certificates published in the Official Journal of the EU.',
    );
  }
  const fetchFn = options.fetch ?? (globalThis.fetch as FetchLike | undefined);
  if (typeof fetchFn !== 'function') throw new TrustError('OPTIONS_INVALID', 'No fetch function is available; pass options.fetch.');
  const maxBytes = positiveInteger(options.maxBytes, DEFAULTS.maxBytes, 'maxBytes', MAX_BYTES_LIMIT);
  const timeoutMs = positiveInteger(options.timeoutMs, DEFAULTS.timeoutMs, 'timeoutMs', MAX_TIMEOUT_MS);
  const concurrency = positiveInteger(options.concurrency, DEFAULTS.concurrency, 'concurrency', MAX_CONCURRENCY);
  const now = options.now ?? new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TrustError('OPTIONS_INVALID', 'options.now must be a valid Date.');
  if (options.territories !== undefined && (!Array.isArray(options.territories) || options.territories.some((t) => typeof t !== 'string'))) {
    throw new TrustError('OPTIONS_INVALID', 'options.territories must be an array of strings.');
  }
  if (options.previous !== undefined && !(options.previous instanceof TrustStore)) {
    throw new TrustError('OPTIONS_INVALID', 'options.previous must be a TrustStore.');
  }
  const verifyOptions: VerifyListOptions = { ...options, maxBytes, now };
  const previousLists = new Map((options.previous?.lists ?? []).map((list) => [list.territory.toUpperCase(), list]));
  const marks = options.previous?.marks ?? new Map<string, ListMark>();

  const lotlUrl = options.lotlUrl ?? EU_LOTL_URL;
  const lotl = verifyTrustedList(await fetchText(lotlUrl, fetchFn, timeoutMs, maxBytes), options.lotlSigners, verifyOptions);
  if (lotl.type !== LIST_TYPE.euListOfTheLists) {
    throw new TrustError('LIST_MISMATCH', `The list at ${lotlUrl} is not a list of trusted lists (TSLType ${lotl.type || 'missing'}).`);
  }
  const lotlProblem = rollback(lotl, marks);
  if (lotlProblem) throw new TrustError('LIST_ROLLBACK', `The list of trusted lists ${lotlProblem}`);

  const wanted = options.territories?.map((t) => t.toUpperCase());
  const pointers = lotl.pointers.filter(
    (p) => isXmlPointer(p) && !isSelfPointer(p, lotl) && (!wanted || (p.territory !== undefined && wanted.includes(p.territory.toUpperCase()))),
  );

  const lists: TrustedList[] = [];
  const failures: ListFailure[] = [];
  type Outcome = { ok: true; list: TrustedList } | { ok: false; failure: ListFailure };
  const outcomes = await inBatches(pointers, concurrency, async (pointer): Promise<Outcome> => {
    try {
      if (!pointer.territory) {
        throw new TrustError('LIST_MISMATCH', 'The LOTL pointer names no territory, so the list cannot be checked against it.');
      }
      if (pointer.signers.length === 0) {
        throw new TrustError('SIGNATURE_UNTRUSTED', 'The LOTL gives no signer certificate for this list.');
      }
      const xml = await fetchText(pointer.location, fetchFn, timeoutMs, maxBytes);
      const list = verifyTrustedList(xml, pointer.signers, verifyOptions);
      if (list.territory.toUpperCase() !== pointer.territory.toUpperCase()) {
        throw new TrustError(
          'LIST_MISMATCH',
          `The LOTL points to a list for ${pointer.territory}, but the list says ${list.territory}.`,
        );
      }
      const problem = rollback(list, marks);
      if (problem) throw new TrustError('LIST_ROLLBACK', `The list ${problem}`);
      return { ok: true, list };
    } catch (error) {
      const trustError =
        error instanceof TrustError ? error : new TrustError('LIST_INVALID', 'The list could not be read.', { cause: error });
      return {
        ok: false,
        failure: {
          territory: pointer.territory ?? '?',
          location: pointer.location,
          code: trustError.code,
          message: trustError.message,
        },
      };
    }
  });
  for (const outcome of outcomes) {
    if (outcome.ok) {
      lists.push(outcome.list);
      continue;
    }
    // Whatever went wrong this time (a server that does not answer, a replayed older list, a
    // broken signature), the list loaded before still stands while it is current: dropping it
    // would make its services look unlisted and could hide a withdrawal.
    const previous = previousLists.get(outcome.failure.territory.toUpperCase());
    const keep = previous && (options.acceptExpired || !previous.nextUpdate || previous.nextUpdate.getTime() >= now.getTime());
    if (keep) lists.push(previous);
    failures.push(keep ? { ...outcome.failure, kept: true } : outcome.failure);
  }
  // The marks carry forward for every territory, also those that failed this time.
  return new TrustStore(lists, { lotl, failures, marks });
}


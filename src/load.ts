import { DEFAULTS, EU_LOTL_URL, LIST_TYPE } from './constants.js';
import { TrustError, type TrustErrorCode } from './errors.js';
import { parseCertificate, type CertificateInput } from './certificates.js';
import { verifyEnvelopedSignature } from './signature.js';
import { isXmlPointer, parseTrustedList, type TrustedList, type TrustedListPointer } from './trusted-list.js';
import { TrustStore } from './store.js';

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
  const maxBytes = options.maxBytes ?? DEFAULTS.maxBytes;
  const certificates = signers.map(parseCertificate);
  const signed = verifyEnvelopedSignature(xml, certificates, { maxBytes, allowSha1: options.allowSha1 ?? false });
  const list = parseTrustedList(signed, maxBytes);
  const now = options.now ?? new Date();
  if (!options.acceptExpired && list.nextUpdate && list.nextUpdate.getTime() < now.getTime()) {
    throw new TrustError(
      'LIST_EXPIRED',
      `The trusted list for ${list.territory} was due to be replaced on ${list.nextUpdate.toISOString()}.`,
    );
  }
  return list;
}

export type FetchLike = (url: string, init?: { signal?: AbortSignal }) => Promise<Response>;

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
}

/** A national list that could not be loaded. The rest still load. */
export interface ListFailure {
  territory: string;
  location: string;
  code: TrustErrorCode;
  message: string;
}

/** Fetch text with a timeout and a hard size limit. Only http and https. */
export async function fetchText(url: string, fetchFn: FetchLike, timeoutMs: number, maxBytes: number): Promise<string> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new TrustError('FETCH_FAILED', `Not a valid URL: "${url}".`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new TrustError('FETCH_FAILED', `Only http and https are fetched, not "${parsed.protocol}".`);
  }
  let response: Response;
  try {
    response = await fetchFn(parsed.toString(), { signal: AbortSignal.timeout(timeoutMs) });
  } catch (error) {
    throw new TrustError('FETCH_FAILED', `Could not fetch ${url}: ${describeFetchError(error, timeoutMs)}.`, { cause: error });
  }
  if (!response.ok) {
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
  return new TextDecoder('utf-8', { fatal: false }).decode(Buffer.concat(chunks));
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
  if (!fetchFn) throw new TrustError('OPTIONS_INVALID', 'No fetch function is available; pass options.fetch.');
  const maxBytes = options.maxBytes ?? DEFAULTS.maxBytes;
  const timeoutMs = options.timeoutMs ?? DEFAULTS.timeoutMs;
  const now = options.now ?? new Date();
  const verifyOptions: VerifyListOptions = { ...options, maxBytes, now };

  const lotlUrl = options.lotlUrl ?? EU_LOTL_URL;
  const lotl = verifyTrustedList(await fetchText(lotlUrl, fetchFn, timeoutMs, maxBytes), options.lotlSigners, verifyOptions);

  const wanted = options.territories?.map((t) => t.toUpperCase());
  const pointers = lotl.pointers.filter(
    (p) => isXmlPointer(p) && !isSelfPointer(p, lotl) && (!wanted || (p.territory !== undefined && wanted.includes(p.territory.toUpperCase()))),
  );

  const lists: TrustedList[] = [];
  const failures: ListFailure[] = [];
  type Outcome = { ok: true; list: TrustedList } | { ok: false; failure: ListFailure };
  const outcomes = await inBatches(pointers, options.concurrency ?? DEFAULTS.concurrency, async (pointer): Promise<Outcome> => {
    try {
      if (pointer.signers.length === 0) {
        throw new TrustError('SIGNATURE_UNTRUSTED', 'The LOTL gives no signer certificate for this list.');
      }
      const xml = await fetchText(pointer.location, fetchFn, timeoutMs, maxBytes);
      const list = verifyTrustedList(xml, pointer.signers, verifyOptions);
      if (pointer.territory && list.territory.toUpperCase() !== pointer.territory.toUpperCase()) {
        throw new TrustError(
          'LIST_MISMATCH',
          `The LOTL points to a list for ${pointer.territory}, but the list says ${list.territory}.`,
        );
      }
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
    if (outcome.ok) lists.push(outcome.list);
    else failures.push(outcome.failure);
  }
  return new TrustStore(lists, { lotl, failures });
}


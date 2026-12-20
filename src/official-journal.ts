import { createHash } from 'node:crypto';
import { DEFAULTS, EU_LOTL_URL, LIST_TYPE } from './constants.js';
import { TrustError } from './errors.js';
import { MAX_BYTES_LIMIT, MAX_TIMEOUT_MS, fetchText, loadTrustedLists, positiveInteger, type FetchLike, type LoadOptions } from './load.js';
import { parseTrustedList } from './trusted-list.js';
import type { TrustStore } from './store.js';

/** A notice in the Official Journal of the EU that names the certificates allowed to sign the LOTL. */
export interface OfficialJournalNotice {
  /** The notice's reference, such as `C/2026/1944`. */
  reference: string;
  /** Where to read the notice. */
  url: string;
  /** SHA-256 fingerprints (hex) of the certificates the notice lists. */
  fingerprints: readonly string[];
}

/**
 * The newest notice this version of eudi-trust knows. The European Commission publishes the
 * certificates allowed to sign the EU List of Trusted Lists in the Official Journal; these are the
 * SHA-256 fingerprints of the six certificates in the annex of notice C/2026/1944 (April 2026),
 * checked by hand against the notice. When the Commission publishes a new notice, a new version of
 * eudi-trust updates this; until then, pass your own notice to `loadEuTrustedLists`.
 */
export const OFFICIAL_JOURNAL: OfficialJournalNotice = Object.freeze({
  reference: 'C/2026/1944',
  url: 'https://eur-lex.europa.eu/eli/C/2026/1944/oj/eng',
  fingerprints: Object.freeze([
    'c0641c4f7d56c431b1c924742db7fce9c1eef7d7fd212113a2768486b3abcdc5',
    'e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1',
    'df7e29360c34b2b8d6d5f40325c1d4d12c9922cecd33b7407674a74b2b3ca1e5',
    'b63d416744e7098bf9ec2caa596a93bc2468e37f8284ba65ecc061711bcbaa18',
    '236103f03a8031ae8f47f9059bf8de38564cdbfebedde4a597d50f8980aa653b',
    'd2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474',
  ]),
});

export interface EuLoadOptions extends Omit<LoadOptions, 'lotlSigners' | 'lotlUrl'> {
  /** The notice whose certificates may sign the LOTL. Default: `OFFICIAL_JOURNAL`. */
  officialJournal?: OfficialJournalNotice;
}

/** A loaded store and the notice its LOTL signature was checked against. */
export interface EuTrustedLists {
  store: TrustStore;
  /** The notice used, and how many of its certificates the LOTL names as its signers. */
  trustRoot: { reference: string; url: string; signers: number };
}

const FINGERPRINT = /^[0-9a-f]{64}$/;

function fingerprintsOf(notice: OfficialJournalNotice): Set<string> {
  if (!notice || typeof notice !== 'object' || !Array.isArray(notice.fingerprints) || notice.fingerprints.length === 0) {
    throw new TrustError('OPTIONS_INVALID', 'officialJournal.fingerprints must be a non-empty array of SHA-256 fingerprints.');
  }
  const set = new Set<string>();
  for (const value of notice.fingerprints) {
    const normal = typeof value === 'string' ? value.replace(/[:\s]/g, '').toLowerCase() : '';
    if (!FINGERPRINT.test(normal)) {
      throw new TrustError('OPTIONS_INVALID', `"${String(value).slice(0, 80)}" is not a SHA-256 fingerprint (64 hex characters).`);
    }
    set.add(normal);
  }
  return set;
}

/**
 * Load the EU trusted lists with the trust root set by the Official Journal: fetch the LOTL, keep
 * only the signer certificates it names that are also in the notice, then verify the LOTL and every
 * national list against them. The LOTL names its own signers, but a forged LOTL would name its
 * forger, so a certificate counts only when its fingerprint is in the notice.
 *
 * Throws `SIGNATURE_UNTRUSTED` when none of the certificates the LOTL names is in the notice, which
 * happens when the Commission has moved to new signing certificates: update eudi-trust, or pass the
 * new notice as `officialJournal`.
 */
export async function loadEuTrustedLists(options: EuLoadOptions = {}): Promise<EuTrustedLists> {
  const notice = options.officialJournal ?? OFFICIAL_JOURNAL;
  const pinned = fingerprintsOf(notice);
  const fetchFn = options.fetch ?? (globalThis.fetch as FetchLike | undefined);
  if (typeof fetchFn !== 'function') throw new TrustError('OPTIONS_INVALID', 'No fetch function is available; pass options.fetch.');
  const maxBytes = positiveInteger(options.maxBytes, DEFAULTS.maxBytes, 'maxBytes', MAX_BYTES_LIMIT);
  const timeoutMs = positiveInteger(options.timeoutMs, DEFAULTS.timeoutMs, 'timeoutMs', MAX_TIMEOUT_MS);

  const lotlXml = await fetchText(EU_LOTL_URL, fetchFn, timeoutMs, maxBytes);
  // Read without checking the signature only to find the certificates it names; loadTrustedLists
  // checks the signature against the ones that are also in the notice.
  const unverified = parseTrustedList(lotlXml, maxBytes);
  const named = unverified.pointers.find((p) => p.type === LIST_TYPE.euListOfTheLists)?.signers ?? [];
  const signers = named.filter((certificate) => pinned.has(createHash('sha256').update(certificate.raw).digest('hex')));
  if (signers.length === 0) {
    throw new TrustError(
      'SIGNATURE_UNTRUSTED',
      `None of the ${named.length} certificates the LOTL names as its signers is in Official Journal notice ${notice.reference}. ` +
        'The Commission may have published new signing certificates: update eudi-trust or pass the new notice as officialJournal.',
    );
  }

  // Serve the LOTL from memory so it is downloaded once.
  const cached: FetchLike = async (url, init) => (url === EU_LOTL_URL ? new Response(lotlXml, { status: 200 }) : fetchFn(url, init));
  // lotlUrl is not an option here, but a JavaScript caller could still pass it; the LOTL whose
  // signers were filtered is the one that must be verified.
  const { officialJournal: _notice, lotlUrl: _url, ...rest } = options as EuLoadOptions & { lotlUrl?: string };
  const store = await loadTrustedLists({ ...rest, lotlSigners: signers, fetch: cached, lotlUrl: EU_LOTL_URL });
  return { store, trustRoot: { reference: notice.reference, url: notice.url, signers: signers.length } };
}

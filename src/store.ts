import { DEFAULTS, SERVICE_STATUS } from './constants.js';
import { TrustError } from './errors.js';
import {
  detailsOf,
  hasStrongSignature,
  isCa,
  issuedBy,
  nameKey,
  parseCertificate,
  sameCertificate,
  selfIssued,
  signedBy,
  subjectOf,
  unknownCriticalExtension,
  validAt,
  type CertificateInput,
  type X509Certificate,
} from './certificates.js';
import type { ServiceState, TrustService, TrustedList } from './trusted-list.js';
import type { ListFailure } from './load.js';

/** What a chain check matched in the trusted lists. */
export interface TrustAnchor {
  territory: string;
  providerName: string;
  serviceName: string;
  serviceType: string;
  status: string;
  /** The listed certificate the chain ends at. */
  certificate: X509Certificate;
  /** Sequence number of the trusted list the service comes from. */
  listSequenceNumber: number;
  /** When that list was due to be replaced; check it against your own freshness policy. */
  listNextUpdate: Date | null;
}

export type ChainFailureCode =
  | 'CHAIN_EMPTY'
  | 'TOO_MANY_CERTIFICATES'
  | 'NO_CANDIDATES'
  | 'CERT_NOT_VALID_AT_TIME'
  | 'ANCHOR_NOT_VALID_AT_TIME'
  | 'WEAK_SIGNATURE'
  | 'UNSUPPORTED_CRITICAL_EXTENSION'
  | 'PATH_LENGTH_EXCEEDED'
  | 'NO_PATH'
  | 'PATH_TOO_LONG';

export type ChainResult =
  | { trusted: true; anchor: TrustAnchor; path: X509Certificate[] }
  | { trusted: false; code: ChainFailureCode; reason: string };

export interface ServiceFilter {
  /** Service type URIs to accept, such as `SERVICE_TYPE.caQc`. Default: any type. */
  serviceTypes?: readonly string[];
  /** Territories to accept, such as `['DE']`. Default: any. */
  territories?: readonly string[];
  /** Statuses that count as trusted. Default: only `granted`. */
  statuses?: readonly string[];
  /** The time the trust question is about, such as a signing time. Default: now. */
  at?: Date;
}

export interface VerifyChainOptions extends ServiceFilter {
  /** Most intermediate certificates allowed between the leaf and the listed certificate. Default 8, at most 16. */
  maxDepth?: number;
  /**
   * Require the listed certificate the chain ends at to be valid at `at`. Default true. Set it
   * to false to follow the trust-anchor model of RFC 5280 section 6.1, where only the listed
   * key and the service status count.
   */
  checkAnchorValidity?: boolean;
  /**
   * Accept certificates signed with SHA-1, MD5 or another algorithm outside the allow-list, and
   * issuers with RSA keys under 2048 bits or DSA keys. Default false.
   */
  allowWeakCertificateSignatures?: boolean;
}

/** Most certificates a chain may contain, so a huge chain cannot tie up the caller. */
const MAX_CHAIN_CERTIFICATES = 32;
/** Most signature checks per call, so crafted chains cannot make path building explode. */
const MAX_LINK_ATTEMPTS = 256;
const MAX_DEPTH_LIMIT = 16;

/**
 * The state of a service at a moment: the newest of its current information and its
 * history entries that had started by then (ETSI TS 119 612 clause 5.6, ServiceHistory).
 */
export function stateAt(service: TrustService, at: Date): ServiceState | undefined {
  const states: ServiceState[] = [service, ...service.history];
  let best: ServiceState | undefined;
  for (const state of states) {
    if (state.since.getTime() <= at.getTime() && (!best || state.since.getTime() > best.since.getTime())) {
      best = state;
    }
  }
  return best;
}

/** A listed certificate and the services that list it. */
interface Listed {
  certificate: X509Certificate;
  services: Array<{ service: TrustService; list: TrustedList }>;
}

/** The newest sequence number and content seen for a territory's list, kept from load to load. */
export interface ListMark {
  sequenceNumber: number;
  digest: string;
}

interface Search {
  at: Date;
  options: VerifyChainOptions;
  maxDepth: number;
  attempts: number;
  /** Results of signature checks already made, by child and issuer fingerprint. */
  verified: Map<string, boolean>;
  failure: { code: ChainFailureCode; reason: string } | undefined;
}

/** Trusted lists you can query, and a chain checker that only trusts what they list. */
export class TrustStore {
  readonly lists: readonly TrustedList[];
  /** The EU list of lists the store was loaded from, when it was loaded with `loadTrustedLists`. */
  readonly lotl: TrustedList | undefined;
  /** National lists that could not be loaded. */
  readonly failures: readonly ListFailure[];
  /**
   * The newest list seen per territory (the LOTL under its own territory, `EU`), including
   * territories that failed to load this time. Passed on through `previous`, so a list that is
   * missing for one load cannot be replaced by an older one at the next.
   */
  readonly marks: ReadonlyMap<string, ListMark>;

  /** Listed certificates by SHA-256 fingerprint. */
  private readonly byFingerprint = new Map<string, Listed>();
  /** Listed certificates by subject name, to find a certificate's issuer without scanning. */
  private readonly bySubject = new Map<string, Listed[]>();

  constructor(
    lists: readonly TrustedList[],
    extra: { lotl?: TrustedList; failures?: readonly ListFailure[]; marks?: ReadonlyMap<string, ListMark> } = {},
  ) {
    this.lists = [...lists];
    this.lotl = extra.lotl;
    this.failures = [...(extra.failures ?? [])];
    const marks = new Map(extra.marks ?? []);
    for (const list of [extra.lotl, ...this.lists]) {
      if (!list) continue;
      const key = list.territory.toUpperCase();
      const known = marks.get(key);
      if (!known || list.sequenceNumber > known.sequenceNumber) {
        marks.set(key, { sequenceNumber: list.sequenceNumber, digest: list.digest });
      }
    }
    this.marks = marks;
    for (const list of this.lists) {
      for (const provider of list.providers) {
        for (const service of provider.services) {
          for (const certificate of [service, ...service.history].flatMap((state) => state.certificates)) {
            this.index(certificate, service, list);
          }
        }
      }
    }
  }

  private index(certificate: X509Certificate, service: TrustService, list: TrustedList): void {
    let fingerprint: string;
    try {
      fingerprint = detailsOf(certificate).fingerprint;
    } catch {
      return;
    }
    let listed = this.byFingerprint.get(fingerprint);
    if (!listed) {
      listed = { certificate, services: [] };
      this.byFingerprint.set(fingerprint, listed);
      const subject = nameKey(certificate.subject);
      const sameName = this.bySubject.get(subject);
      if (sameName) sameName.push(listed);
      else this.bySubject.set(subject, [listed]);
    }
    if (!listed.services.some((entry) => entry.service === service)) listed.services.push({ service, list });
  }

  /** Every service in the store, from every list. */
  allServices(): TrustService[] {
    return this.lists.flatMap((list) => list.providers.flatMap((p) => p.services));
  }

  /** The earliest NextUpdate of the lists in the store: refresh the store before then. */
  get nextUpdate(): Date | null {
    const dates = [this.lotl, ...this.lists]
      .map((list) => list?.nextUpdate)
      .filter((date): date is Date => date instanceof Date);
    return dates.length === 0 ? null : new Date(Math.min(...dates.map((d) => d.getTime())));
  }

  /** Lists in the store whose NextUpdate has passed at `at` (default now). */
  expiredLists(at: Date = new Date()): TrustedList[] {
    checkDate(at, 'at');
    return [this.lotl, ...this.lists].filter(
      (list): list is TrustedList => list !== undefined && list.nextUpdate !== null && list.nextUpdate.getTime() < at.getTime(),
    );
  }

  /** Services whose state at `at` matches the filter (default: granted now). */
  services(filter: ServiceFilter = {}): Array<{ service: TrustService; state: ServiceState }> {
    checkFilter(filter);
    const at = filter.at ?? new Date();
    const found: Array<{ service: TrustService; state: ServiceState }> = [];
    for (const service of this.allServices()) {
      const state = matchingState(service, filter, at);
      if (state) found.push({ service, state });
    }
    return found;
  }

  /**
   * Check that a certificate chain leads to a certificate listed for a trusted service.
   *
   * `chain` starts with the certificate to check (the leaf); any further certificates are
   * possible intermediates, in any order. Path building follows RFC 5280 section 6.1 and
   * tries every possible issuer, within a fixed budget:
   * - each link needs a matching issuer name, the issuer's key verifying the signature, an
   *   issuer that is a CA allowed to sign certificates (cA and keyCertSign), and a path length
   *   within the issuer's pathLenConstraint;
   * - every certificate on the path, including the listed one by default, is valid at `at`;
   * - certificates signed with an algorithm outside the allow-list (such as SHA-1 or MD5),
   *   issuers with weak or abusive keys, and certificates with a critical extension this
   *   library does not process are refused;
   * - the path ends at a certificate that the matching service state lists: either the very
   *   same certificate, byte for byte, or a listed CA certificate that signed the last one.
   *
   * Revocation (CRL, OCSP, status lists) is not checked yet; see the README.
   */
  async verifyChain(chain: readonly CertificateInput[], options: VerifyChainOptions = {}): Promise<ChainResult> {
    if (!Array.isArray(chain) || chain.length === 0) {
      return { trusted: false, code: 'CHAIN_EMPTY', reason: 'No certificate was given.' };
    }
    if (chain.length > MAX_CHAIN_CERTIFICATES) {
      return {
        trusted: false,
        code: 'TOO_MANY_CERTIFICATES',
        reason: `The chain has ${chain.length} certificates; at most ${MAX_CHAIN_CERTIFICATES} are accepted.`,
      };
    }
    checkFilter(options);
    const at = options.at ?? new Date();
    const maxDepth = options.maxDepth ?? DEFAULTS.maxChainDepth;
    if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DEPTH_LIMIT) {
      throw new TrustError('OPTIONS_INVALID', `options.maxDepth must be a whole number from 0 to ${MAX_DEPTH_LIMIT}.`);
    }
    const certs = chain.map(parseCertificate);
    const leaf = certs[0]!;
    if (!validAt(leaf, at)) {
      return { trusted: false, code: 'CERT_NOT_VALID_AT_TIME', reason: `"${subjectOf(leaf)}" is not valid at ${at.toISOString()}.` };
    }
    if (this.services(options).length === 0) {
      return { trusted: false, code: 'NO_CANDIDATES', reason: 'No listed service matches the filter at that time.' };
    }
    // The same certificate given twice is one candidate.
    const seen = new Set([detailsOf(leaf).fingerprint]);
    const pool = certs.slice(1).filter((cert) => {
      const fingerprint = detailsOf(cert).fingerprint;
      if (seen.has(fingerprint)) return false;
      seen.add(fingerprint);
      return true;
    });

    const search: Search = { at, options, maxDepth, attempts: 0, verified: new Map(), failure: undefined };
    const found = this.extend([leaf], pool, search);
    if (found) return found;
    const failure = search.failure ?? { code: 'NO_PATH' as const, reason: `No listed or given CA certificate verifies "${subjectOf(leaf)}".` };
    return { trusted: false, ...failure };
  }

  /** Depth-first path building from the last certificate of `path`. */
  private extend(path: X509Certificate[], pool: X509Certificate[], search: Search): ChainResult | undefined {
    const current = path[path.length - 1]!;

    // The current certificate is itself listed for a matching service.
    const self = this.byFingerprint.get(detailsOf(current).fingerprint);
    const selfService = self && this.matchingService(self, search);
    if (selfService) return { trusted: true, anchor: selfService, path };

    // A listed certificate is a trust anchor (above); any other leaf must not carry a critical
    // extension this library does not process (RFC 5280 section 6.1.3). Intermediates are
    // checked when they are added below.
    if (path.length === 1) {
      const unknown = unknownCriticalExtension(current);
      if (unknown) {
        note(search, 'UNSUPPORTED_CRITICAL_EXTENSION', `"${subjectOf(current)}" has the critical extension ${unknown}, which is not processed.`);
        return undefined;
      }
    }
    if (!search.options.allowWeakCertificateSignatures && !hasStrongSignature(current)) {
      note(search, 'WEAK_SIGNATURE', `"${subjectOf(current)}" is signed with an algorithm that is not accepted, such as SHA-1 or MD5.`);
      return undefined;
    }
    const issuerName = nameKey(current.issuer);
    const intermediates = path.length - 1 - path.slice(1).filter(selfIssued).length;

    // A listed CA certificate issued the current certificate. The cheap checks come first;
    // the signature check, the expensive one, last.
    for (const listed of this.bySubject.get(issuerName) ?? []) {
      const issuer = listed.certificate;
      if (issuer === current || !isCa(issuer) || !this.usableIssuerKey(issuer, search)) continue;
      const anchor = this.matchingService(listed, search);
      if (!anchor || !issuedBy(current, issuer) || !this.verified(current, issuer, search)) continue;
      if (search.options.checkAnchorValidity !== false && !validAt(issuer, search.at)) {
        note(search, 'ANCHOR_NOT_VALID_AT_TIME', `The listed certificate "${subjectOf(issuer)}" is not valid at ${search.at.toISOString()}.`);
        continue;
      }
      const limit = detailsOf(issuer).pathLength;
      if (limit !== undefined && intermediates > limit) {
        note(search, 'PATH_LENGTH_EXCEEDED', `"${subjectOf(issuer)}" allows ${limit} intermediate CA certificate(s) below it.`);
        continue;
      }
      return { trusted: true, anchor, path: [...path, issuer] };
    }

    // An intermediate from the chain issued it; continue from there.
    if (path.length - 1 >= search.maxDepth) {
      if (pool.some((cert) => nameKey(cert.subject) === issuerName)) {
        note(search, 'PATH_TOO_LONG', `The path needs more than ${search.maxDepth} intermediate certificate(s).`);
      }
      return undefined;
    }
    for (const candidate of pool) {
      if (nameKey(candidate.subject) !== issuerName || !isCa(candidate)) continue;
      if (!validAt(candidate, search.at)) {
        note(search, 'CERT_NOT_VALID_AT_TIME', `"${subjectOf(candidate)}" is not valid at ${search.at.toISOString()}.`);
        continue;
      }
      const unknown = unknownCriticalExtension(candidate);
      if (unknown) {
        note(search, 'UNSUPPORTED_CRITICAL_EXTENSION', `"${subjectOf(candidate)}" has the critical extension ${unknown}, which is not processed.`);
        continue;
      }
      const limit = detailsOf(candidate).pathLength;
      if (limit !== undefined && intermediates > limit) {
        note(search, 'PATH_LENGTH_EXCEEDED', `"${subjectOf(candidate)}" allows ${limit} intermediate CA certificate(s) below it.`);
        continue;
      }
      if (!this.usableIssuerKey(candidate, search) || !issuedBy(current, candidate) || !this.verified(current, candidate, search)) {
        continue;
      }
      const found = this.extend([...path, candidate], pool.filter((cert) => cert !== candidate), search);
      if (found) return found;
    }
    return undefined;
  }

  private usableIssuerKey(issuer: X509Certificate, search: Search): boolean {
    const strength = detailsOf(issuer).issuerKey;
    if (strength === 'strong' || (strength === 'weak' && search.options.allowWeakCertificateSignatures)) return true;
    note(search, 'WEAK_SIGNATURE', `The key of "${subjectOf(issuer)}" is weak or of a kind that is not accepted.`);
    return false;
  }

  /** Whether `issuer`'s key verifies `child`'s signature, checked at most once per pair. */
  private verified(child: X509Certificate, issuer: X509Certificate, search: Search): boolean {
    const key = `${detailsOf(child).fingerprint}>${detailsOf(issuer).fingerprint}`;
    const known = search.verified.get(key);
    if (known !== undefined) return known;
    if (search.attempts >= MAX_LINK_ATTEMPTS) {
      note(search, 'NO_PATH', 'Path building gave up after too many signature checks.');
      return false;
    }
    search.attempts++;
    const result = signedBy(child, issuer);
    search.verified.set(key, result);
    return result;
  }

  private matchingService(listed: Listed, search: Search): TrustAnchor | undefined {
    for (const { service, list } of listed.services) {
      const state = matchingState(service, search.options, search.at);
      if (!state) continue;
      // The certificate must belong to the state in force at that time. A state that lists no
      // certificate of its own keeps the identity the service has in its other states.
      if (state.certificates.length > 0 && !state.certificates.some((cert) => sameCertificate(cert, listed.certificate))) continue;
      return {
        territory: service.territory,
        providerName: service.providerName,
        serviceName: state.name,
        serviceType: state.type,
        status: state.status,
        certificate: listed.certificate,
        listSequenceNumber: list.sequenceNumber,
        listNextUpdate: list.nextUpdate,
      };
    }
    return undefined;
  }
}

function checkDate(value: unknown, name: string): void {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TrustError('OPTIONS_INVALID', `options.${name} must be a valid Date.`);
  }
}

function checkStrings(value: unknown, name: string): void {
  if (value !== undefined && (!Array.isArray(value) || value.some((item) => typeof item !== 'string'))) {
    throw new TrustError('OPTIONS_INVALID', `options.${name} must be an array of strings.`);
  }
}

function checkFilter(filter: ServiceFilter): void {
  if (filter.at !== undefined) checkDate(filter.at, 'at');
  checkStrings(filter.serviceTypes, 'serviceTypes');
  checkStrings(filter.territories, 'territories');
  checkStrings(filter.statuses, 'statuses');
}

function matchingState(service: TrustService, filter: ServiceFilter, at: Date): ServiceState | undefined {
  const statuses = filter.statuses ?? [SERVICE_STATUS.granted];
  const territories = filter.territories?.map((t) => t.toUpperCase());
  if (territories && !territories.includes(service.territory.toUpperCase())) return undefined;
  const state = stateAt(service, at);
  if (!state || !statuses.includes(state.status)) return undefined;
  if (filter.serviceTypes && !filter.serviceTypes.includes(state.type)) return undefined;
  return state;
}

/** Keep the first specific reason a path failed, for the result. */
function note(search: Search, code: ChainFailureCode, reason: string): void {
  if (!search.failure) search.failure = { code, reason };
}

import { DEFAULTS, SERVICE_STATUS } from './constants.js';
import { TrustError } from './errors.js';
import {
  detailsOf,
  hasWeakSignature,
  isCa,
  issuedBy,
  nameKey,
  parseCertificate,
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
  /** Accept certificates signed with SHA-1 or MD5. Default false. */
  allowWeakCertificateSignatures?: boolean;
}

/** Most certificates a chain may contain, so a huge chain cannot tie up the caller. */
const MAX_CHAIN_CERTIFICATES = 32;
/** Most issuer candidates tried per check, so crafted chains cannot make path building explode. */
const MAX_LINK_ATTEMPTS = 2000;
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

interface Search {
  at: Date;
  options: VerifyChainOptions;
  maxDepth: number;
  attempts: number;
  failure: { code: ChainFailureCode; reason: string } | undefined;
}

/** Trusted lists you can query, and a chain checker that only trusts what they list. */
export class TrustStore {
  readonly lists: readonly TrustedList[];
  /** The EU list of lists the store was loaded from, when it was loaded with `loadTrustedLists`. */
  readonly lotl: TrustedList | undefined;
  /** National lists that could not be loaded. */
  readonly failures: readonly ListFailure[];

  /** Listed certificates by SHA-256 fingerprint. */
  private readonly byFingerprint = new Map<string, Listed>();
  /** Listed certificates by subject name, to find a certificate's issuer without scanning. */
  private readonly bySubject = new Map<string, Listed[]>();

  constructor(lists: readonly TrustedList[], extra: { lotl?: TrustedList; failures?: readonly ListFailure[] } = {}) {
    this.lists = [...lists];
    this.lotl = extra.lotl;
    this.failures = [...(extra.failures ?? [])];
    for (const list of this.lists) {
      for (const provider of list.providers) {
        for (const service of provider.services) {
          // A service keeps its identity through its history (clause 5.6): every certificate
          // listed in any of its states identifies it in all of them.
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
      this.bySubject.set(subject, [...(this.bySubject.get(subject) ?? []), listed]);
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
    return [this.lotl, ...this.lists].filter(
      (list): list is TrustedList => list !== undefined && list.nextUpdate !== null && list.nextUpdate.getTime() < at.getTime(),
    );
  }

  /** Services whose state at `at` matches the filter (default: granted now). */
  services(filter: ServiceFilter = {}): Array<{ service: TrustService; state: ServiceState }> {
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
   * - certificates signed with SHA-1 or MD5, and certificates with a critical extension this
   *   library does not process, are refused;
   * - the path ends at a certificate that a matching service lists: either the very same
   *   certificate, byte for byte, or a listed CA certificate that signed the last one.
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
    const at = options.at ?? new Date();
    if (!(at instanceof Date) || Number.isNaN(at.getTime())) {
      throw new TrustError('OPTIONS_INVALID', 'options.at is not a valid date.');
    }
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

    const search: Search = { at, options, maxDepth, attempts: 0, failure: undefined };
    const found = this.extend([leaf], certs.slice(1), search);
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
    if (!search.options.allowWeakCertificateSignatures && hasWeakSignature(current)) {
      note(search, 'WEAK_SIGNATURE', `"${subjectOf(current)}" is signed with SHA-1 or MD5.`);
      return undefined;
    }
    const issuerName = nameKey(current.issuer);
    const intermediates = path.length - 1 - path.slice(1).filter(selfIssued).length;

    // A listed CA certificate issued the current certificate.
    for (const listed of this.bySubject.get(issuerName) ?? []) {
      if (listed.certificate === current || !this.spend(search)) continue;
      const issuer = listed.certificate;
      if (!isCa(issuer) || !issuedBy(current, issuer) || !signedBy(current, issuer)) continue;
      const anchor = this.matchingService(listed, search);
      if (!anchor) continue;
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
      if (nameKey(candidate.subject) !== issuerName || !this.spend(search)) continue;
      if (!isCa(candidate) || !issuedBy(current, candidate) || !signedBy(current, candidate)) continue;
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
      const found = this.extend([...path, candidate], pool.filter((cert) => cert !== candidate), search);
      if (found) return found;
    }
    return undefined;
  }

  private spend(search: Search): boolean {
    if (search.attempts >= MAX_LINK_ATTEMPTS) {
      note(search, 'NO_PATH', 'Path building gave up after trying too many possible issuers.');
      return false;
    }
    search.attempts++;
    return true;
  }

  private matchingService(listed: Listed, search: Search): TrustAnchor | undefined {
    for (const { service, list } of listed.services) {
      const state = matchingState(service, search.options, search.at);
      if (!state) continue;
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

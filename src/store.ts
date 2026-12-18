import { DEFAULTS, SERVICE_STATUS } from './constants.js';
import { TrustError } from './errors.js';
import {
  isCa,
  issuedBy,
  parseCertificate,
  sameKey,
  signedBy,
  subjectOf,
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
}

export type ChainResult =
  | { trusted: true; anchor: TrustAnchor; path: X509Certificate[] }
  | {
      trusted: false;
      code: 'CHAIN_EMPTY' | 'NO_CANDIDATES' | 'CERT_NOT_VALID_AT_TIME' | 'NO_PATH' | 'PATH_TOO_LONG';
      reason: string;
    };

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
  /** Most certificates allowed between the leaf and the listed certificate. Default 8. */
  maxDepth?: number;
}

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

interface Candidate {
  service: TrustService;
  state: ServiceState;
  certificate: X509Certificate;
}

/** Trusted lists you can query, and a chain checker that only trusts what they list. */
export class TrustStore {
  readonly lists: readonly TrustedList[];
  /** The EU list of lists the store was loaded from, when it was loaded with `loadTrustedLists`. */
  readonly lotl: TrustedList | undefined;
  /** National lists that could not be loaded. */
  readonly failures: readonly ListFailure[];

  constructor(lists: readonly TrustedList[], extra: { lotl?: TrustedList; failures?: readonly ListFailure[] } = {}) {
    this.lists = [...lists];
    this.lotl = extra.lotl;
    this.failures = [...(extra.failures ?? [])];
  }

  /** Every service in the store, from every list. */
  allServices(): TrustService[] {
    return this.lists.flatMap((list) => list.providers.flatMap((p) => p.services));
  }

  /** Services whose state at `at` matches the filter (default: granted now). */
  services(filter: ServiceFilter = {}): Array<{ service: TrustService; state: ServiceState }> {
    const at = filter.at ?? new Date();
    const statuses = filter.statuses ?? [SERVICE_STATUS.granted];
    const territories = filter.territories?.map((t) => t.toUpperCase());
    const found: Array<{ service: TrustService; state: ServiceState }> = [];
    for (const service of this.allServices()) {
      if (territories && !territories.includes(service.territory.toUpperCase())) continue;
      const state = stateAt(service, at);
      if (!state || !statuses.includes(state.status)) continue;
      if (filter.serviceTypes && !filter.serviceTypes.includes(state.type)) continue;
      found.push({ service, state });
    }
    return found;
  }

  /**
   * Check that a certificate chain leads to a certificate listed for a trusted service.
   *
   * `chain` starts with the certificate to check (the leaf); any further certificates are
   * possible intermediates, in any order. A link counts only when the issuer name matches,
   * the issuer's key verifies the signature and the issuer is a CA (RFC 5280, 6.1). Every
   * certificate on the path must be valid at `at`. The chain ends at a certificate that a
   * matching service lists, either because the current certificate has that key or because
   * that listed certificate signed it.
   *
   * Revocation (CRL, OCSP, status lists) is not checked yet; see the README.
   */
  async verifyChain(chain: readonly CertificateInput[], options: VerifyChainOptions = {}): Promise<ChainResult> {
    if (!Array.isArray(chain) || chain.length === 0) {
      return { trusted: false, code: 'CHAIN_EMPTY', reason: 'No certificate was given.' };
    }
    const certs = chain.map(parseCertificate);
    const at = options.at ?? new Date();
    if (Number.isNaN(at.getTime())) throw new TrustError('OPTIONS_INVALID', 'options.at is not a valid date.');
    const maxDepth = options.maxDepth ?? DEFAULTS.maxChainDepth;

    const candidates: Candidate[] = this.services(options).flatMap(({ service, state }) =>
      state.certificates.map((certificate) => ({ service, state, certificate })),
    );
    if (candidates.length === 0) {
      return { trusted: false, code: 'NO_CANDIDATES', reason: 'No listed service matches the filter at that time.' };
    }

    const anchorFor = (candidate: Candidate): TrustAnchor => ({
      territory: candidate.service.territory,
      providerName: candidate.service.providerName,
      serviceName: candidate.state.name,
      serviceType: candidate.state.type,
      status: candidate.state.status,
      certificate: candidate.certificate,
    });

    const pool = certs.slice(1);
    let current = certs[0]!;
    const path: X509Certificate[] = [current];
    for (let depth = 0; depth <= maxDepth; depth++) {
      if (!validAt(current, at)) {
        return {
          trusted: false,
          code: 'CERT_NOT_VALID_AT_TIME',
          reason: `"${subjectOf(current)}" is not valid at ${at.toISOString()}.`,
        };
      }
      const listed = candidates.find((c) => sameKey(c.certificate, current));
      if (listed) return { trusted: true, anchor: anchorFor(listed), path };

      for (const candidate of candidates) {
        if (issuedBy(current, candidate.certificate) && signedBy(current, candidate.certificate)) {
          return { trusted: true, anchor: anchorFor(candidate), path: [...path, candidate.certificate] };
        }
      }

      let next: X509Certificate | undefined;
      for (const cert of pool) {
        if (isCa(cert) && issuedBy(current, cert) && signedBy(current, cert)) {
          next = cert;
          break;
        }
      }
      if (!next) {
        return {
          trusted: false,
          code: 'NO_PATH',
          reason: `No listed or given CA certificate verifies "${subjectOf(current)}".`,
        };
      }
      pool.splice(pool.indexOf(next), 1);
      path.push(next);
      current = next;
    }
    return { trusted: false, code: 'PATH_TOO_LONG', reason: `The chain is longer than ${maxDepth} certificates.` };
  }
}

import { SERVICE_STATUS, SERVICE_TYPE } from 'eudi-trust';

/** Names for what the EU trusted lists encode as codes and URIs. */

export const COUNTRIES: Record<string, string> = {
  AT: 'Austria', BE: 'Belgium', BG: 'Bulgaria', CY: 'Cyprus', CZ: 'Czechia', DE: 'Germany', DK: 'Denmark',
  EE: 'Estonia', EL: 'Greece', ES: 'Spain', FI: 'Finland', FR: 'France', HR: 'Croatia', HU: 'Hungary',
  IE: 'Ireland', IS: 'Iceland', IT: 'Italy', LI: 'Liechtenstein', LT: 'Lithuania', LU: 'Luxembourg',
  LV: 'Latvia', MT: 'Malta', NL: 'Netherlands', NO: 'Norway', PL: 'Poland', PT: 'Portugal', RO: 'Romania',
  SE: 'Sweden', SI: 'Slovenia', SK: 'Slovakia', UK: 'United Kingdom',
};

export function countryName(code: string): string {
  return COUNTRIES[code.toUpperCase()] ?? code;
}

const SVCTYPE = 'http://uri.etsi.org/TrstSvc/Svctype/';

/** The service types a caller can ask for by name. */
export const SERVICE_TYPES = {
  qualified_ca: { uri: SERVICE_TYPE.caQc, label: 'CA issuing qualified certificates (signatures, seals, website certificates)' },
  ca: { uri: SERVICE_TYPE.caPkc, label: 'CA issuing non-qualified certificates' },
  qualified_timestamp: { uri: SERVICE_TYPE.tsaQtst, label: 'Qualified time-stamping' },
  qualified_delivery: { uri: SERVICE_TYPE.edsQ, label: 'Qualified electronic registered delivery' },
  qualified_validation: { uri: `${SVCTYPE}QESValidation/Q`, label: 'Qualified validation of signatures and seals' },
  qualified_preservation: { uri: `${SVCTYPE}PSES/Q`, label: 'Qualified preservation of signatures and seals' },
} as const;

export type ServiceTypeKey = keyof typeof SERVICE_TYPES;
export const SERVICE_TYPE_KEYS = Object.keys(SERVICE_TYPES) as [ServiceTypeKey, ...ServiceTypeKey[]];

const TYPE_NAMES: Record<string, string> = {
  'CA/QC': 'CA issuing qualified certificates',
  'CA/PKC': 'CA issuing non-qualified certificates',
  'TSA/QTST': 'Qualified time-stamping',
  TSA: 'Time-stamping',
  'EDS/Q': 'Qualified electronic delivery',
  'EDS/REM/Q': 'Qualified registered e-mail',
  'Certstatus/OCSP/QC': 'OCSP for qualified certificates',
  'Certstatus/CRL/QC': 'CRL for qualified certificates',
  'QESValidation/Q': 'Qualified signature validation',
  'PSES/Q': 'Qualified signature preservation',
};

/** "http://uri.etsi.org/TrstSvc/Svctype/CA/QC" → "CA issuing qualified certificates (CA/QC)". */
export function serviceTypeName(uri: string): string {
  const short = uri.startsWith(SVCTYPE) ? uri.slice(SVCTYPE.length) : uri;
  const name = TYPE_NAMES[short];
  return name ? `${name} (${short})` : short;
}

export const STATUSES = {
  granted: SERVICE_STATUS.granted,
  withdrawn: SERVICE_STATUS.withdrawn,
} as const;

/** ".../Svcstatus/granted" → "granted". */
export function statusName(uri: string): string {
  const short = uri.split('/').pop() ?? uri;
  return short === 'recognisedatnationallevel' ? 'recognised at national level' : short === 'deprecatedatnationallevel' ? 'deprecated at national level' : short;
}

/** What each chain failure means, written by this server (never by a certificate). */
export const FAILURE_EXPLANATIONS: Record<string, string> = {
  CHAIN_EMPTY: 'No certificate was given.',
  TOO_MANY_CERTIFICATES: 'The chain has more certificates than eudi-trust accepts.',
  NO_CANDIDATES: 'No trust service on the EU lists matches the service type, country, status and time asked about. Statuses used before eIDAS took effect in July 2016 (such as "under supervision") are not recognised.',
  CERT_NOT_VALID_AT_TIME: 'A certificate in the chain is expired or not yet valid at the time asked about.',
  ANCHOR_NOT_VALID_AT_TIME: 'The listed certificate the chain ends at is expired or not yet valid at the time asked about.',
  WEAK_SIGNATURE: 'A certificate is signed with an algorithm or key that is too weak (such as SHA-1 or RSA under 2048 bits).',
  UNSUPPORTED_CRITICAL_EXTENSION: 'A certificate has a critical extension eudi-trust does not understand, so RFC 5280 says to reject it.',
  PATH_LENGTH_EXCEEDED: 'A CA in the chain allows fewer CAs below it than the chain has.',
  NO_PATH: 'No certificate on the EU lists, and none that was given, signs this certificate. Nothing links it to an EU trust service.',
  PATH_TOO_LONG: 'The path from the certificate to the EU lists is longer than allowed.',
};

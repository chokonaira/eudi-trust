/** Names for what the trusted lists encode as codes and URIs. Safe to import in the browser. */

export const COUNTRIES: Record<string, string> = {
  AT: 'Austria',
  BE: 'Belgium',
  BG: 'Bulgaria',
  CY: 'Cyprus',
  CZ: 'Czechia',
  DE: 'Germany',
  DK: 'Denmark',
  EE: 'Estonia',
  EL: 'Greece',
  ES: 'Spain',
  FI: 'Finland',
  FR: 'France',
  HR: 'Croatia',
  HU: 'Hungary',
  IE: 'Ireland',
  IS: 'Iceland',
  IT: 'Italy',
  LI: 'Liechtenstein',
  LT: 'Lithuania',
  LU: 'Luxembourg',
  LV: 'Latvia',
  MT: 'Malta',
  NL: 'Netherlands',
  NO: 'Norway',
  PL: 'Poland',
  PT: 'Portugal',
  RO: 'Romania',
  SE: 'Sweden',
  SI: 'Slovenia',
  SK: 'Slovakia',
  UK: 'United Kingdom',
};

export function countryName(code: string): string {
  return COUNTRIES[code] ?? code;
}

const SERVICE_TYPE_NAMES: Record<string, string> = {
  'CA/QC': 'CA issuing qualified certificates',
  'CA/PKC': 'CA issuing non-qualified certificates',
  'TSA/QTST': 'Qualified time-stamping',
  'TSA': 'Time-stamping',
  'EDS/Q': 'Qualified electronic delivery',
  'Certstatus/OCSP/QC': 'OCSP for qualified certificates',
  'Certstatus/CRL/QC': 'CRL for qualified certificates',
  'QESValidation/Q': 'Qualified signature validation',
  'PSES/Q': 'Qualified signature preservation',
};

/** "http://uri.etsi.org/TrstSvc/Svctype/CA/QC" → "CA issuing qualified certificates (CA/QC)". */
export function serviceTypeName(uri: string): string {
  const short = uri.replace('http://uri.etsi.org/TrstSvc/Svctype/', '');
  const name = SERVICE_TYPE_NAMES[short];
  return name ? `${name} (${short})` : short;
}

const STATUS_NAMES: Record<string, string> = {
  granted: 'Granted',
  withdrawn: 'Withdrawn',
  recognisedatnationallevel: 'Recognised at national level',
  deprecatedatnationallevel: 'Deprecated at national level',
};

export function statusName(uri: string): string {
  const short = uri.split('/').pop() ?? uri;
  return STATUS_NAMES[short] ?? short;
}

/** What each eudi-trust chain failure code means, in a sentence. */
export const FAILURE_HELP: Record<string, string> = {
  CHAIN_EMPTY: 'No certificate reached the checker.',
  TOO_MANY_CERTIFICATES: 'The chain is longer than eudi-trust accepts.',
  NO_CANDIDATES: 'No trust service on the EU lists matches the type, status and date you asked about.',
  CERT_NOT_VALID_AT_TIME: 'A certificate in the chain is expired or not yet valid at the time you asked about.',
  ANCHOR_NOT_VALID_AT_TIME: 'The listed certificate the chain ends at is expired or not yet valid at that time.',
  WEAK_SIGNATURE: 'A certificate is signed with an algorithm or key that is too weak (SHA-1, RSA under 2048 bits).',
  UNSUPPORTED_CRITICAL_EXTENSION: 'A certificate has a critical extension that eudi-trust does not understand, so RFC 5280 says to reject it.',
  PATH_LENGTH_EXCEEDED: 'A CA in the chain allows fewer CAs below it than the chain has.',
  NO_PATH: 'No certificate on the EU lists, and none you pasted, signs this certificate.',
  PATH_TOO_LONG: 'The path from your certificate to the EU lists is longer than allowed.',
};

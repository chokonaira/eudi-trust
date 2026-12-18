/** Where the European Commission publishes the EU List of Trusted Lists (LOTL). */
export const EU_LOTL_URL = 'https://ec.europa.eu/tools/lotl/eu-lotl.xml';

/** XML namespaces used by ETSI TS 119 612 trusted lists. */
export const NS = {
  tsl: 'http://uri.etsi.org/02231/v2#',
  tslx: 'http://uri.etsi.org/02231/v2/additionaltypes#',
  ds: 'http://www.w3.org/2000/09/xmldsig#',
  xml: 'http://www.w3.org/XML/1998/namespace',
} as const;

/** The MIME type a pointer carries when it points at a machine-readable (XML) trusted list. */
export const TSL_MIME_TYPE = 'application/vnd.etsi.tsl+xml';

/** Trusted list types (ETSI TS 119 612). */
export const LIST_TYPE = {
  euListOfTheLists: 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists',
  euGeneric: 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric',
} as const;

/** Service statuses (ETSI TS 119 612). Only `granted` counts as trusted unless you say otherwise. */
export const SERVICE_STATUS = {
  granted: 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted',
  withdrawn: 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn',
  recognisedAtNationalLevel: 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel',
  deprecatedAtNationalLevel: 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/deprecatedatnationallevel',
} as const;

/** Common service types (ETSI TS 119 612). Any other type URI can be passed as a plain string. */
export const SERVICE_TYPE = {
  /** A certification authority issuing qualified certificates. */
  caQc: 'http://uri.etsi.org/TrstSvc/Svctype/CA/QC',
  /** A certification authority issuing public key certificates that are not qualified. */
  caPkc: 'http://uri.etsi.org/TrstSvc/Svctype/CA/PKC',
  /** A qualified time-stamping service. */
  tsaQtst: 'http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST',
  /** A qualified electronic delivery service. */
  edsQ: 'http://uri.etsi.org/TrstSvc/Svctype/EDS/Q',
} as const;

/** Limits that keep a hostile or broken list from exhausting memory or time. */
export const DEFAULTS = {
  maxBytes: 32 * 1024 * 1024,
  timeoutMs: 30_000,
  concurrency: 6,
  maxChainDepth: 8,
} as const;

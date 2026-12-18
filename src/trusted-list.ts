import { createHash } from 'node:crypto';
import { NS, TSL_MIME_TYPE } from './constants.js';
import { TrustError } from './errors.js';
import { parseCertificate, type X509Certificate } from './certificates.js';
import { child, children, parseXml, text, type Element } from './xml.js';

/** A pointer from one trusted list to another (ETSI TS 119 612, clause 5.3.13). */
export interface TrustedListPointer {
  /** Where the list is published (TSLLocation). */
  location: string;
  /** Country or area code, such as `DE` (SchemeTerritory in AdditionalInformation). */
  territory?: string;
  /** List type URI (TSLType in AdditionalInformation). */
  type?: string;
  /** Format of the list at `location`, such as `application/vnd.etsi.tsl+xml` or `application/pdf`. */
  mimeType?: string;
  /** The certificates allowed to sign that list (ServiceDigitalIdentities). */
  signers: X509Certificate[];
}

/** One state of a trust service: its current information or a history entry (clauses 5.5 and 5.6). */
export interface ServiceState {
  type: string;
  name: string;
  status: string;
  /** When this status started to apply. */
  since: Date;
  /** Certificates that identify the service (X509Certificate in ServiceDigitalIdentity). */
  certificates: X509Certificate[];
  /**
   * AdditionalServiceInformation URIs from the service's extensions (clause 5.5.9.4), such as
   * `http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures`.
   */
  additionalInformation: string[];
}

/** A trust service as listed by a trusted list (TSPService). */
export interface TrustService extends ServiceState {
  /** The trust service provider that runs it. */
  providerName: string;
  /** The territory of the list it comes from. */
  territory: string;
  /** Earlier states of the service, newest first (ServiceHistory). */
  history: ServiceState[];
}

/** A trust service provider (TrustServiceProvider, clause 5.4). */
export interface TrustServiceProvider {
  name: string;
  tradeNames: string[];
  services: TrustService[];
}

/** A parsed, signature-verified trusted list. */
export interface TrustedList {
  /** Country or area code (SchemeTerritory), such as `DE` or `EU`. */
  territory: string;
  /** List type URI (TSLType). */
  type: string;
  /** Sequence number (TSLSequenceNumber); grows with every new issue. */
  sequenceNumber: number;
  /** When this issue was published (ListIssueDateTime). */
  issued: Date;
  /** When the next issue is due (NextUpdate); `null` for a closed list. */
  nextUpdate: Date | null;
  /** Who operates the scheme (SchemeOperatorName). */
  operatorName: string;
  /** Pointers to other lists (PointersToOtherTSL), used by the EU list of lists. */
  pointers: TrustedListPointer[];
  /** Trust service providers (TrustServiceProviderList). */
  providers: TrustServiceProvider[];
  /** Problems that did not stop the list from being read, such as an unreadable certificate. */
  warnings: string[];
  /** SHA-256 of the signed content, hex: two issues with the same sequence number must not differ. */
  digest: string;
}

/** The English text of a multilingual name list, or the first one there is. */
function preferEnglish(parent: Element | undefined, local: string): string {
  if (!parent) return '';
  const names = children(parent, NS.tsl, local);
  const english = names.find((n) => n.getAttributeNS(NS.xml, 'lang') === 'en');
  return text(english ?? names[0]);
}

/** xsd:dateTime with an explicit time zone, as ETSI TS 119 612 requires UTC times (clause 5.1.4). */
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function parseDate(value: string, field: string): Date {
  const date = new Date(value);
  if (!DATE_TIME.test(value) || Number.isNaN(date.getTime())) {
    throw new TrustError('LIST_INVALID', `The trusted list has an invalid ${field}: "${value}".`);
  }
  return date;
}

/** Exactly one child with this name; none or several is an invalid list. */
function required(parent: Element, local: string, where: string): Element {
  const found = children(parent, NS.tsl, local);
  if (found.length === 0) throw new TrustError('LIST_INVALID', `The trusted list has no ${local} in ${where}.`);
  if (found.length > 1) throw new TrustError('LIST_INVALID', `The trusted list has more than one ${local} in ${where}.`);
  return found[0]!;
}

/** Certificates in a ServiceDigitalIdentity / ServiceDigitalIdentities element. */
function certificatesIn(identity: Element | undefined, warnings: string[], context: string): X509Certificate[] {
  if (!identity) return [];
  const certificates: X509Certificate[] = [];
  for (const digitalId of children(identity, NS.tsl, 'DigitalId')) {
    for (const raw of children(digitalId, NS.tsl, 'X509Certificate')) {
      try {
        certificates.push(parseCertificate(text(raw)));
      } catch {
        warnings.push(`Skipped an unreadable certificate in ${context}.`);
      }
    }
  }
  return certificates;
}

function parsePointer(pointer: Element, warnings: string[]): TrustedListPointer {
  const location = text(child(pointer, NS.tsl, 'TSLLocation'));
  const signers: X509Certificate[] = [];
  const identities = child(pointer, NS.tsl, 'ServiceDigitalIdentities');
  for (const identity of identities ? children(identities, NS.tsl, 'ServiceDigitalIdentity') : []) {
    signers.push(...certificatesIn(identity, warnings, `the pointer to ${location || 'a list'}`));
  }
  const result: TrustedListPointer = { location, signers };
  const additional = child(pointer, NS.tsl, 'AdditionalInformation');
  for (const info of additional ? children(additional, NS.tsl, 'OtherInformation') : []) {
    const territory = text(child(info, NS.tsl, 'SchemeTerritory'));
    const type = text(child(info, NS.tsl, 'TSLType'));
    const mimeType = text(child(info, NS.tslx, 'MimeType'));
    if (territory) result.territory = territory;
    if (type) result.type = type;
    if (mimeType) result.mimeType = mimeType;
  }
  return result;
}

function parseState(info: Element, warnings: string[], context: string): ServiceState {
  const type = text(child(info, NS.tsl, 'ServiceTypeIdentifier'));
  const status = text(child(info, NS.tsl, 'ServiceStatus'));
  const since = text(child(info, NS.tsl, 'StatusStartingTime'));
  if (!type || !status) {
    throw new TrustError('LIST_INVALID', `A service in ${context} has no type or no status.`);
  }
  const additionalInformation: string[] = [];
  const extensions = child(info, NS.tsl, 'ServiceInformationExtensions');
  for (const extension of extensions ? children(extensions, NS.tsl, 'Extension') : []) {
    for (const additional of children(extension, NS.tsl, 'AdditionalServiceInformation')) {
      const uri = text(child(additional, NS.tsl, 'URI'));
      if (uri) additionalInformation.push(uri);
    }
  }
  return {
    type,
    name: preferEnglish(child(info, NS.tsl, 'ServiceName'), 'Name'),
    status,
    since: parseDate(since, 'StatusStartingTime'),
    certificates: certificatesIn(child(info, NS.tsl, 'ServiceDigitalIdentity'), warnings, context),
    additionalInformation,
  };
}

/**
 * Read a trusted list (ETSI TS 119 612) from XML that has ALREADY been signature-verified.
 * Use `verifyTrustedList` unless you verified the signature yourself.
 */
export function parseTrustedList(signedXml: string, maxBytes: number): TrustedList {
  const doc = parseXml(signedXml, maxBytes);
  const root = doc.documentElement;
  if (!root || root.namespaceURI !== NS.tsl || root.localName !== 'TrustServiceStatusList') {
    throw new TrustError('LIST_INVALID', 'The document is not an ETSI TS 119 612 TrustServiceStatusList.');
  }
  const warnings: string[] = [];
  const scheme = required(root, 'SchemeInformation', 'the list');

  const sequenceText = text(required(scheme, 'TSLSequenceNumber', 'SchemeInformation'));
  const sequenceNumber = Number(sequenceText);
  if (!/^\d+$/.test(sequenceText) || !Number.isSafeInteger(sequenceNumber)) {
    throw new TrustError('LIST_INVALID', `The trusted list has an invalid TSLSequenceNumber: "${sequenceText}".`);
  }
  const territory = text(required(scheme, 'SchemeTerritory', 'SchemeInformation'));
  const issued = parseDate(text(required(scheme, 'ListIssueDateTime', 'SchemeInformation')), 'ListIssueDateTime');
  // NextUpdate is mandatory; an empty one marks a closed list (clause 5.3.15).
  const nextUpdateElement = required(scheme, 'NextUpdate', 'SchemeInformation');
  const nextUpdateText = text(child(nextUpdateElement, NS.tsl, 'dateTime'));
  const nextUpdate = nextUpdateText ? parseDate(nextUpdateText, 'NextUpdate') : null;
  if (!nextUpdate) warnings.push('The list is closed: its NextUpdate is empty.');

  const pointersElement = child(scheme, NS.tsl, 'PointersToOtherTSL');
  const pointers = pointersElement
    ? children(pointersElement, NS.tsl, 'OtherTSLPointer').map((p) => parsePointer(p, warnings))
    : [];

  const providers: TrustServiceProvider[] = [];
  const providerList = child(root, NS.tsl, 'TrustServiceProviderList');
  for (const provider of providerList ? children(providerList, NS.tsl, 'TrustServiceProvider') : []) {
    const info = required(provider, 'TSPInformation', 'a TrustServiceProvider');
    const name = preferEnglish(child(info, NS.tsl, 'TSPName'), 'Name');
    const tradeNamesElement = child(info, NS.tsl, 'TSPTradeName');
    const tradeNames = tradeNamesElement ? children(tradeNamesElement, NS.tsl, 'Name').map((n) => text(n)) : [];
    const services: TrustService[] = [];
    const serviceList = child(provider, NS.tsl, 'TSPServices');
    for (const service of serviceList ? children(serviceList, NS.tsl, 'TSPService') : []) {
      const context = `"${name}"`;
      const current = parseState(required(service, 'ServiceInformation', 'a TSPService'), warnings, context);
      const historyElement = child(service, NS.tsl, 'ServiceHistory');
      const history = (historyElement ? children(historyElement, NS.tsl, 'ServiceHistoryInstance') : [])
        .map((h) => parseState(h, warnings, context))
        .sort((a, b) => b.since.getTime() - a.since.getTime());
      services.push({ ...current, providerName: name, territory, history });
    }
    providers.push({ name, tradeNames, services });
  }

  return {
    territory,
    type: text(required(scheme, 'TSLType', 'SchemeInformation')),
    sequenceNumber,
    issued,
    nextUpdate,
    operatorName: preferEnglish(child(scheme, NS.tsl, 'SchemeOperatorName'), 'Name'),
    pointers,
    providers,
    warnings,
    digest: createHash('sha256').update(signedXml, 'utf8').digest('hex'),
  };
}

/** True when a pointer leads to a machine-readable XML list (not a PDF copy). */
export function isXmlPointer(pointer: TrustedListPointer): boolean {
  return pointer.mimeType === undefined || pointer.mimeType === TSL_MIME_TYPE;
}

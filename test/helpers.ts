import 'reflect-metadata';
import { webcrypto, X509Certificate as NodeX509 } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { signedXml } from '../src/signature.js';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

export type KeyKind = 'rsa' | 'ec';

const KEY_PARAMS = {
  rsa: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 },
  ec: { name: 'ECDSA', namedCurve: 'P-256' },
} as const;

const SIGNING = {
  rsa: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  ec: { name: 'ECDSA', hash: 'SHA-256' },
} as const;

export interface Identity {
  kind: KeyKind;
  keys: CryptoKeyPair;
  /** The certificate as Node parses it (what the library uses). */
  cert: NodeX509;
  /** The certificate as generated. */
  generated: x509.X509Certificate;
  privatePem: string;
  certPem: string;
  /** Bare base64 DER, as trusted lists carry it. */
  certB64: string;
}

const DAY = 24 * 60 * 60 * 1000;
export const NOW = new Date('2026-12-18T12:00:00Z');

let serial = 1;

export async function identity(options: {
  subject: string;
  kind?: KeyKind;
  issuer?: Identity;
  ca?: boolean;
  notBefore?: Date;
  notAfter?: Date;
  /** basicConstraints pathLenConstraint. */
  pathLength?: number;
  /** Leave out the keyUsage extension. */
  noKeyUsage?: boolean;
  /** Extra extensions. */
  extensions?: x509.Extension[];
  /** Use these keys instead of new ones (to copy another certificate's public key). */
  keys?: CryptoKeyPair;
  /** The hash the issuer signs with. Default SHA-256. */
  hash?: 'SHA-1' | 'SHA-256';
  /** Write this issuer name instead of the issuer's subject (still signed by `issuer`). */
  issuerName?: string;
}): Promise<Identity> {
  const kind = options.kind ?? 'ec';
  const keys = options.keys ?? ((await webcrypto.subtle.generateKey(KEY_PARAMS[kind], true, ['sign', 'verify'])) as CryptoKeyPair);
  const issuer = options.issuer;
  const ca = options.ca ?? false;
  const signing = SIGNING[issuer ? issuer.kind : kind];
  const generated = await x509.X509CertificateGenerator.create({
    serialNumber: (serial++).toString(16).padStart(2, '0'),
    subject: options.subject,
    issuer: options.issuerName ?? (issuer ? issuer.generated.subject : options.subject),
    notBefore: options.notBefore ?? new Date(NOW.getTime() - 365 * DAY),
    notAfter: options.notAfter ?? new Date(NOW.getTime() + 365 * DAY),
    signingAlgorithm: options.hash ? { ...signing, hash: options.hash } : signing,
    publicKey: keys.publicKey,
    signingKey: issuer ? issuer.keys.privateKey : keys.privateKey,
    extensions: [
      new x509.BasicConstraintsExtension(ca, options.pathLength, true),
      ...(options.noKeyUsage
        ? []
        : [
            new x509.KeyUsagesExtension(
              ca ? x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign : x509.KeyUsageFlags.digitalSignature,
              true,
            ),
          ]),
      ...(options.extensions ?? []),
    ],
  });
  const pkcs8 = keys.privateKey ? Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64') : '';
  const privatePem = `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`;
  const certPem = generated.toString('pem');
  return {
    kind,
    keys,
    cert: new NodeX509(certPem),
    generated,
    privatePem,
    certPem,
    certB64: Buffer.from(generated.rawData).toString('base64'),
  };
}

const esc = (value: string) =>
  value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export interface PointerSpec {
  location: string;
  territory?: string;
  type?: string;
  mimeType?: string;
  signers: string[];
}

export interface ServiceSpec {
  type?: string;
  name?: string;
  status?: string;
  since?: string;
  certs: string[];
  history?: Array<{ type?: string; name?: string; status: string; since: string; certs?: string[] }>;
}

export interface ListSpec {
  territory?: string;
  type?: string;
  sequence?: string;
  issued?: string;
  nextUpdate?: string | null;
  pointers?: PointerSpec[];
  providers?: Array<{ name: string; services: ServiceSpec[] }>;
  id?: string;
}

export const CA_QC = 'http://uri.etsi.org/TrstSvc/Svctype/CA/QC';
export const GRANTED = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted';
export const WITHDRAWN = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn';

const identityXml = (certs: string[]) =>
  certs.map((c) => `<tsl:DigitalId><tsl:X509Certificate>${c}</tsl:X509Certificate></tsl:DigitalId>`).join('');

/** An ETSI TS 119 612 trusted list, unsigned. */
export function listXml(spec: ListSpec = {}): string {
  const pointers = (spec.pointers ?? [])
    .map(
      (p) => `<tsl:OtherTSLPointer>
      <tsl:ServiceDigitalIdentities>${p.signers
        .map((s) => `<tsl:ServiceDigitalIdentity>${identityXml([s])}</tsl:ServiceDigitalIdentity>`)
        .join('')}</tsl:ServiceDigitalIdentities>
      <tsl:TSLLocation>${esc(p.location)}</tsl:TSLLocation>
      <tsl:AdditionalInformation>
        <tsl:OtherInformation><tsl:TSLType>${esc(p.type ?? 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric')}</tsl:TSLType></tsl:OtherInformation>
        ${p.territory ? `<tsl:OtherInformation><tsl:SchemeTerritory>${esc(p.territory)}</tsl:SchemeTerritory></tsl:OtherInformation>` : ''}
        <tsl:OtherInformation><tslx:MimeType>${esc(p.mimeType ?? 'application/vnd.etsi.tsl+xml')}</tslx:MimeType></tsl:OtherInformation>
      </tsl:AdditionalInformation>
    </tsl:OtherTSLPointer>`,
    )
    .join('');
  const providers = (spec.providers ?? [])
    .map(
      (p) => `<tsl:TrustServiceProvider>
      <tsl:TSPInformation><tsl:TSPName><tsl:Name xml:lang="de">${esc(p.name)} GmbH</tsl:Name><tsl:Name xml:lang="en">${esc(p.name)}</tsl:Name></tsl:TSPName></tsl:TSPInformation>
      <tsl:TSPServices>${p.services
        .map(
          (s) => `<tsl:TSPService>
        <tsl:ServiceInformation>
          <tsl:ServiceTypeIdentifier>${esc(s.type ?? CA_QC)}</tsl:ServiceTypeIdentifier>
          <tsl:ServiceName><tsl:Name xml:lang="en">${esc(s.name ?? 'Test CA')}</tsl:Name></tsl:ServiceName>
          <tsl:ServiceDigitalIdentity>${identityXml(s.certs)}</tsl:ServiceDigitalIdentity>
          <tsl:ServiceStatus>${esc(s.status ?? GRANTED)}</tsl:ServiceStatus>
          <tsl:StatusStartingTime>${esc(s.since ?? '2020-01-01T00:00:00Z')}</tsl:StatusStartingTime>
        </tsl:ServiceInformation>
        ${
          s.history
            ? `<tsl:ServiceHistory>${s.history
                .map(
                  (h) => `<tsl:ServiceHistoryInstance>
          <tsl:ServiceTypeIdentifier>${esc(h.type ?? s.type ?? CA_QC)}</tsl:ServiceTypeIdentifier>
          <tsl:ServiceName><tsl:Name xml:lang="en">${esc(h.name ?? s.name ?? 'Test CA')}</tsl:Name></tsl:ServiceName>
          <tsl:ServiceDigitalIdentity>${identityXml(h.certs ?? s.certs)}</tsl:ServiceDigitalIdentity>
          <tsl:ServiceStatus>${esc(h.status)}</tsl:ServiceStatus>
          <tsl:StatusStartingTime>${esc(h.since)}</tsl:StatusStartingTime>
        </tsl:ServiceHistoryInstance>`,
                )
                .join('')}</tsl:ServiceHistory>`
            : ''
        }
      </tsl:TSPService>`,
        )
        .join('')}</tsl:TSPServices>
    </tsl:TrustServiceProvider>`,
    )
    .join('');
  const nextUpdate =
    spec.nextUpdate === null
      ? '<tsl:NextUpdate/>'
      : `<tsl:NextUpdate><tsl:dateTime>${esc(spec.nextUpdate ?? '2027-06-01T00:00:00Z')}</tsl:dateTime></tsl:NextUpdate>`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<tsl:TrustServiceStatusList xmlns:tsl="http://uri.etsi.org/02231/v2#" xmlns:tslx="http://uri.etsi.org/02231/v2/additionaltypes#" Id="${esc(spec.id ?? 'tsl-1')}" TSLTag="http://uri.etsi.org/19612/TSLTag">
  <tsl:SchemeInformation>
    <tsl:TSLVersionIdentifier>6</tsl:TSLVersionIdentifier>
    <tsl:TSLSequenceNumber>${esc(spec.sequence ?? '42')}</tsl:TSLSequenceNumber>
    <tsl:TSLType>${esc(spec.type ?? 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric')}</tsl:TSLType>
    <tsl:SchemeOperatorName><tsl:Name xml:lang="en">Test Supervisory Body</tsl:Name></tsl:SchemeOperatorName>
    <tsl:SchemeTerritory>${esc(spec.territory ?? 'DE')}</tsl:SchemeTerritory>
    ${spec.pointers ? `<tsl:PointersToOtherTSL>${pointers}</tsl:PointersToOtherTSL>` : ''}
    <tsl:ListIssueDateTime>${esc(spec.issued ?? '2026-12-01T00:00:00Z')}</tsl:ListIssueDateTime>
    ${nextUpdate}
  </tsl:SchemeInformation>
  ${spec.providers ? `<tsl:TrustServiceProviderList>${providers}</tsl:TrustServiceProviderList>` : ''}
</tsl:TrustServiceStatusList>`;
}

export const ALG = {
  rsaSha256: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  rsaSha1: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
  ecdsaSha256: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
} as const;

/** Sign a document the way trusted lists are signed: one enveloped signature over the whole document. */
export function sign(
  xml: string,
  signer: Identity,
  options: { uri?: 'empty' | 'id'; algorithm?: string; digest?: string; keyInfoCertPem?: string } = {},
): string {
  const sx = signedXml(undefined, true);
  sx.privateKey = signer.privatePem;
  sx.publicCert = options.keyInfoCertPem ?? signer.certPem;
  sx.signatureAlgorithm = (options.algorithm ?? (signer.kind === 'rsa' ? ALG.rsaSha256 : ALG.ecdsaSha256)) as never;
  sx.canonicalizationAlgorithm = 'http://www.w3.org/2001/10/xml-exc-c14n#';
  const uriMode = options.uri ?? 'empty';
  sx.addReference({
    xpath: '/*',
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: (options.digest ?? 'http://www.w3.org/2001/04/xmlenc#sha256') as never,
    ...(uriMode === 'empty' ? { isEmptyUri: true } : { uri: '#tsl-1' }),
  });
  sx.computeSignature(xml, { location: { reference: '/*', action: 'append' } });
  return sx.getSignedXml();
}

/** A fetch that serves fixed documents by URL, and 404 for the rest. */
export function fakeFetch(documents: Record<string, string>, calls: string[] = []) {
  return async (url: string) => {
    calls.push(url);
    const body = documents[url];
    return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
  };
}

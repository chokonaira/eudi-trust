import { after } from 'next/server';
import { isTrustError, parseCertificate, type X509Certificate } from 'eudi-trust';
import { InputError, MAX_INPUT_CHARS, oneLine, shortName, splitCertificates, type CertificateSummary } from '../../../lib/input';
import { SERVICE_TYPES, getStore, sha256, type ServiceTypeKey } from '../../../lib/trust';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

export type VerifyResponse =
  | {
      trusted: true;
      anchor: {
        territory: string;
        providerName: string;
        serviceName: string;
        serviceType: string;
        status: string;
        listSequenceNumber: number;
        listNextUpdate: string | null;
        certificate: CertificateSummary;
      };
      path: CertificateSummary[];
      checkedAt: string;
      ms: number;
    }
  | { trusted: false; code: string; reason: string; certificates: CertificateSummary[]; checkedAt: string; ms: number };

function summary(certificate: X509Certificate): CertificateSummary {
  return {
    name: shortName(certificate.subject),
    subject: oneLine(certificate.subject),
    issuerName: shortName(certificate.issuer),
    issuer: oneLine(certificate.issuer),
    validFrom: new Date(certificate.validFrom).toISOString(),
    validTo: new Date(certificate.validTo).toISOString(),
    fingerprint: sha256(certificate),
  };
}

function bad(message: string, status = 400): Response {
  return Response.json({ error: 'INPUT_INVALID', message }, { status });
}

export async function POST(request: Request): Promise<Response> {
  // Nothing from the request is stored or logged.
  const raw = await request.text();
  if (raw.length > MAX_INPUT_CHARS + 1024) return bad('The request is too large.', 413);

  let body: { pem?: unknown; serviceType?: unknown; at?: unknown };
  try {
    body = JSON.parse(raw);
  } catch {
    return bad('The request is not JSON.');
  }
  if (typeof body.pem !== 'string') return bad('Paste a certificate first.');
  const serviceType = (typeof body.serviceType === 'string' ? body.serviceType : 'caQc') as ServiceTypeKey;
  if (serviceType !== 'any' && !(serviceType in SERVICE_TYPES)) return bad('Unknown service type.');

  let at = new Date();
  if (body.at !== undefined && body.at !== null && body.at !== '') {
    if (typeof body.at !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.at)) return bad('The date must look like 2026-12-18.');
    at = new Date(`${body.at}T12:00:00Z`);
    if (Number.isNaN(at.getTime())) return bad('That date does not exist.');
  }

  let certificates: X509Certificate[];
  try {
    const texts = splitCertificates(body.pem);
    certificates = texts.map((text, i) => {
      try {
        return parseCertificate(text);
      } catch (error) {
        if (!isTrustError(error)) throw error;
        throw new InputError(
          texts.length === 1
            ? 'That is not an X.509 certificate eudi-trust can read. Paste PEM (-----BEGIN CERTIFICATE-----) or base64 DER.'
            : `Certificate ${i + 1} of ${texts.length} is not an X.509 certificate eudi-trust can read.`,
        );
      }
    });
  } catch (error) {
    if (error instanceof InputError) return bad(error.message);
    throw error;
  }

  const { loaded, refresh } = await getStore().catch(() => ({ loaded: undefined, refresh: undefined }));
  if (refresh) after(refresh);
  if (!loaded) return bad('The EU lists could not be loaded right now. Try again in a minute.', 503);

  const started = performance.now();
  const result = await loaded.store.verifyChain(certificates, {
    at,
    ...(serviceType === 'any' ? {} : { serviceTypes: [SERVICE_TYPES[serviceType]] }),
  });
  const ms = Math.round(performance.now() - started);

  const response: VerifyResponse = result.trusted
    ? {
        trusted: true,
        anchor: {
          territory: result.anchor.territory,
          providerName: result.anchor.providerName,
          serviceName: result.anchor.serviceName,
          serviceType: result.anchor.serviceType,
          status: result.anchor.status,
          listSequenceNumber: result.anchor.listSequenceNumber,
          listNextUpdate: result.anchor.listNextUpdate?.toISOString() ?? null,
          certificate: summary(result.anchor.certificate),
        },
        path: result.path.map(summary),
        checkedAt: at.toISOString(),
        ms,
      }
    : { trusted: false, code: result.code, reason: result.reason, certificates: certificates.map(summary), checkedAt: at.toISOString(), ms };
  return Response.json(response, { headers: { 'cache-control': 'no-store' } });
}
